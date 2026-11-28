-- ============================================================================
-- LuxMartDB Migration 03b: Fix current_user vs session_user in SECURITY DEFINER
-- Ensures RLS, Support cancel-only guard, and Audit_Log.db_user attribute the
-- true invoking principal instead of function owner 'postgres' (ADR-008).
-- ============================================================================

CREATE OR REPLACE FUNCTION luxmart.current_app_user_id()
RETURNS INT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
    SELECT u.user_id
    FROM luxmart.users u
    WHERE u.db_username = COALESCE(NULLIF(current_setting('role', true), 'none'), session_user)
      AND u.is_active = TRUE;
$$;
ALTER FUNCTION luxmart.current_app_user_id() OWNER TO postgres;

CREATE OR REPLACE FUNCTION luxmart.fn_orders_before_update()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
DECLARE
    v_actor TEXT := COALESCE(NULLIF(current_setting('role', true), 'none'), session_user);
BEGIN
    -- Block any transition out of terminal states ('delivered', 'cancelled')
    IF OLD.order_status IN ('delivered', 'cancelled')
       AND NEW.order_status IS DISTINCT FROM OLD.order_status
       AND v_actor <> 'postgres' THEN
        RAISE EXCEPTION 'State machine violation: Order % is in terminal status ''%'' and cannot transition to ''%''',
            OLD.order_id, OLD.order_status, NEW.order_status;
    END IF;

    -- Support agents may ONLY cancel non-shipped/non-delivered orders
    IF pg_has_role(v_actor, 'role_support', 'MEMBER')
       AND v_actor NOT IN ('postgres', 'dba_admin') THEN
        IF NEW.order_status <> 'cancelled' THEN
            RAISE EXCEPTION 'Access policy violation: Support agents may only set order_status to ''cancelled'' (attempted ''%'')',
                NEW.order_status;
        END IF;
        IF OLD.order_status IN ('shipped', 'delivered') THEN
            RAISE EXCEPTION 'Business rule violation: Shipped or delivered orders cannot be cancelled';
        END IF;
    END IF;

    -- Payment service may only transition pending orders to paid (with payment_verified=TRUE) or cancelled
    IF v_actor = 'svc_payment' THEN
        IF OLD.order_status <> 'pending' AND NEW.order_status IS DISTINCT FROM OLD.order_status THEN
            RAISE EXCEPTION 'State machine violation: Payment service may only transition pending orders (current ''%'')',
                OLD.order_status;
        END IF;
        IF NEW.order_status NOT IN ('paid', 'cancelled') THEN
            RAISE EXCEPTION 'Access policy violation: Payment service may only set order_status to ''paid'' or ''cancelled''';
        END IF;
        IF NEW.order_status = 'paid' AND NOT NEW.payment_verified THEN
            RAISE EXCEPTION 'Business rule violation: Order % cannot be marked ''paid'' while payment_verified is FALSE',
                OLD.order_id;
        END IF;
        IF OLD.payment_verified AND NOT NEW.payment_verified THEN
            RAISE EXCEPTION 'Business rule violation: Cannot revoke payment_verified on order %', OLD.order_id;
        END IF;
    END IF;

    -- Inventory managers may ONLY advance payment-verified orders along paid -> processing/shipped -> delivered
    IF pg_has_role(v_actor, 'role_inventory', 'MEMBER')
       AND v_actor NOT IN ('postgres', 'dba_admin') THEN
        IF NEW.order_status IS DISTINCT FROM OLD.order_status THEN
            IF NOT OLD.payment_verified THEN
                RAISE EXCEPTION 'Anti-fraud violation: Inventory cannot advance unpaid order % (payment_verified = FALSE)',
                    OLD.order_id;
            END IF;
            IF NOT (
                (OLD.order_status = 'paid'       AND NEW.order_status IN ('processing', 'shipped')) OR
                (OLD.order_status = 'processing' AND NEW.order_status = 'shipped') OR
                (OLD.order_status = 'shipped'    AND NEW.order_status = 'delivered')
            ) THEN
                RAISE EXCEPTION 'State machine violation: Inventory cannot transition order % from ''%'' to ''%''',
                    OLD.order_id, OLD.order_status, NEW.order_status;
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
ALTER FUNCTION luxmart.fn_orders_before_update() OWNER TO postgres;

CREATE OR REPLACE FUNCTION luxmart.fn_write_audit_log()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, ext, pg_catalog
AS $$
DECLARE
    v_actor     TEXT := COALESCE(NULLIF(current_setting('role', true), 'none'), session_user);
    v_record_id INT;
    v_old_json  JSONB;
    v_new_json  JSONB;
    v_payload   JSONB;
    v_prev_hash TEXT;
    v_curr_hash TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(77889901);

    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old_json := to_jsonb(OLD);
        IF v_old_json ? 'password_hash'        THEN v_old_json := v_old_json || '{"password_hash":"[REDACTED_BCRYPT]"}'::jsonb; END IF;
        IF v_old_json ? 'shipping_address_enc' THEN v_old_json := v_old_json || '{"shipping_address_enc":"[REDACTED_AES256]"}'::jsonb; END IF;
        IF v_old_json ? 'card_token_enc'       THEN v_old_json := v_old_json || '{"card_token_enc":"[REDACTED_AES256]"}'::jsonb; END IF;
    END IF;

    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        v_new_json := to_jsonb(NEW);
        IF v_new_json ? 'password_hash'        THEN v_new_json := v_new_json || '{"password_hash":"[REDACTED_BCRYPT]"}'::jsonb; END IF;
        IF v_new_json ? 'shipping_address_enc' THEN v_new_json := v_new_json || '{"shipping_address_enc":"[REDACTED_AES256]"}'::jsonb; END IF;
        IF v_new_json ? 'card_token_enc'       THEN v_new_json := v_new_json || '{"card_token_enc":"[REDACTED_AES256]"}'::jsonb; END IF;
    END IF;

    v_record_id := CASE TG_TABLE_NAME
        WHEN 'users'       THEN COALESCE((to_jsonb(NEW)->>'user_id')::INT,    (to_jsonb(OLD)->>'user_id')::INT)
        WHEN 'products'    THEN COALESCE((to_jsonb(NEW)->>'product_id')::INT, (to_jsonb(OLD)->>'product_id')::INT)
        WHEN 'orders'      THEN COALESCE((to_jsonb(NEW)->>'order_id')::INT,   (to_jsonb(OLD)->>'order_id')::INT)
        WHEN 'order_items' THEN COALESCE((to_jsonb(NEW)->>'order_id')::INT,   (to_jsonb(OLD)->>'order_id')::INT)
        WHEN 'payments'    THEN COALESCE((to_jsonb(NEW)->>'payment_id')::INT, (to_jsonb(OLD)->>'payment_id')::INT)
        ELSE NULL
    END;

    v_payload := jsonb_build_object('old', v_old_json, 'new', v_new_json);

    SELECT details->>'entry_hash'
    INTO v_prev_hash
    FROM luxmart.audit_log
    ORDER BY log_id DESC
    LIMIT 1;

    v_prev_hash := COALESCE(v_prev_hash, 'GENESIS');

    v_curr_hash := encode(
        ext.digest(
            v_prev_hash || '|' || v_actor || '|' || TG_TABLE_NAME || '|' || TG_OP || '|' ||
            COALESCE(v_record_id::TEXT, 'NULL') || '|' || v_payload::TEXT,
            'sha256'
        ),
        'hex'
    );

    INSERT INTO luxmart.audit_log (db_user, table_name, operation, record_id, details)
    VALUES (
        v_actor,
        TG_TABLE_NAME,
        TG_OP,
        v_record_id,
        jsonb_build_object(
            'payload',    v_payload,
            'prev_hash',  v_prev_hash,
            'entry_hash', v_curr_hash
        )
    );

    RETURN NULL;
END;
$$;
ALTER FUNCTION luxmart.fn_write_audit_log() OWNER TO postgres;
