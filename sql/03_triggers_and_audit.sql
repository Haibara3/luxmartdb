-- ============================================================================
-- LuxMartDB Migration 03: Security Triggers & SHA-256 Hash-Chained Audit Log
-- All SECURITY DEFINER functions owned by postgres with locked search_path
-- ============================================================================

-- Helper 1: Resolve authenticated database login to LuxMartDB user_id (for clean RLS)
CREATE OR REPLACE FUNCTION luxmart.current_app_user_id()
RETURNS INT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
    SELECT u.user_id
    FROM luxmart.users u
    WHERE u.db_username = current_user
      AND u.is_active = TRUE;
$$;
ALTER FUNCTION luxmart.current_app_user_id() OWNER TO postgres;
REVOKE ALL ON FUNCTION luxmart.current_app_user_id() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION luxmart.current_app_user_id()
    TO dba_admin, role_customer, role_inventory, role_support, svc_payment;

-- Trigger 1: Order_Items integrity + ACID stock locking (Lecture 2) + total recalculation
CREATE OR REPLACE FUNCTION luxmart.fn_order_items_before_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
DECLARE
    v_order_status VARCHAR(30);
    v_price        NUMERIC(10, 2);
    v_stock        INT;
    v_active       BOOLEAN;
BEGIN
    -- Lock the target order row to prevent concurrent state transitions during item add
    SELECT order_status INTO v_order_status
    FROM luxmart.orders
    WHERE order_id = NEW.order_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Order % does not exist', NEW.order_id;
    END IF;

    IF v_order_status <> 'pending' THEN
        RAISE EXCEPTION 'Cannot add items to order % because status is ''%'' (must be ''pending'')',
            NEW.order_id, v_order_status;
    END IF;

    -- Acquire exclusive tuple lock (FOR UPDATE) on product row to guarantee ACID stock integrity
    SELECT unit_price, stock_quantity, is_active
    INTO v_price, v_stock, v_active
    FROM luxmart.products
    WHERE product_id = NEW.product_id
    FOR UPDATE;

    IF NOT FOUND OR NOT v_active THEN
        RAISE EXCEPTION 'Product % is unavailable or inactive', NEW.product_id;
    END IF;

    IF v_stock < NEW.quantity THEN
        RAISE EXCEPTION 'Insufficient stock for product % (requested %, available %)',
            NEW.product_id, NEW.quantity, v_stock;
    END IF;

    -- Always override unit_price from authoritative Products table (prevents price forging TH-03)
    NEW.unit_price := v_price;

    -- Deduct inventory atomically within the same transaction
    UPDATE luxmart.products
    SET stock_quantity = stock_quantity - NEW.quantity
    WHERE product_id = NEW.product_id;

    RETURN NEW;
END;
$$;
ALTER FUNCTION luxmart.fn_order_items_before_insert() OWNER TO postgres;

CREATE TRIGGER trg_order_items_before_insert
BEFORE INSERT ON luxmart.order_items
FOR EACH ROW EXECUTE FUNCTION luxmart.fn_order_items_before_insert();

CREATE OR REPLACE FUNCTION luxmart.fn_order_items_after_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
DECLARE
    v_oid INT;
BEGIN
    v_oid := COALESCE(NEW.order_id, OLD.order_id);
    UPDATE luxmart.orders
    SET total_amount = COALESCE((
        SELECT SUM(quantity * unit_price)
        FROM luxmart.order_items
        WHERE order_id = v_oid
    ), 0.00)
    WHERE order_id = v_oid;
    RETURN NULL;
END;
$$;
ALTER FUNCTION luxmart.fn_order_items_after_change() OWNER TO postgres;

CREATE TRIGGER trg_order_items_after_change
AFTER INSERT OR UPDATE OR DELETE ON luxmart.order_items
FOR EACH ROW EXECUTE FUNCTION luxmart.fn_order_items_after_change();

-- Trigger 2: Orders Finite State Machine (FSM) guard — Support cancel-only (TH-06),
--            Payment verification integrity & Inventory anti-fraud (blocks unpaid shipping)
CREATE OR REPLACE FUNCTION luxmart.fn_orders_before_update()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
BEGIN
    -- Block any transition out of terminal states ('delivered', 'cancelled')
    IF OLD.order_status IN ('delivered', 'cancelled')
       AND NEW.order_status IS DISTINCT FROM OLD.order_status
       AND current_user <> 'postgres' THEN
        RAISE EXCEPTION 'State machine violation: Order % is in terminal status ''%'' and cannot transition to ''%''',
            OLD.order_id, OLD.order_status, NEW.order_status;
    END IF;

    -- Support agents may ONLY cancel non-shipped/non-delivered orders
    IF pg_has_role(current_user, 'role_support', 'MEMBER')
       AND current_user NOT IN ('postgres', 'dba_admin') THEN
        IF NEW.order_status <> 'cancelled' THEN
            RAISE EXCEPTION 'Access policy violation: Support agents may only set order_status to ''cancelled'' (attempted ''%'')',
                NEW.order_status;
        END IF;
        IF OLD.order_status IN ('shipped', 'delivered') THEN
            RAISE EXCEPTION 'Business rule violation: Shipped or delivered orders cannot be cancelled';
        END IF;
    END IF;

    -- Payment service may only transition pending orders to paid (with payment_verified=TRUE) or cancelled
    IF current_user = 'svc_payment' THEN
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
    IF pg_has_role(current_user, 'role_inventory', 'MEMBER')
       AND current_user NOT IN ('postgres', 'dba_admin') THEN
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

CREATE TRIGGER trg_orders_before_update
BEFORE UPDATE ON luxmart.orders
FOR EACH ROW EXECUTE FUNCTION luxmart.fn_orders_before_update();

-- Trigger 2b: Automatic atomic stock restoration when an order transitions to 'cancelled'
CREATE OR REPLACE FUNCTION luxmart.fn_orders_after_cancel_restock()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
BEGIN
    IF OLD.order_status <> 'cancelled' AND NEW.order_status = 'cancelled' THEN
        UPDATE luxmart.products p
        SET stock_quantity = p.stock_quantity + oi.quantity
        FROM luxmart.order_items oi
        WHERE oi.order_id = NEW.order_id
          AND p.product_id = oi.product_id;
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION luxmart.fn_orders_after_cancel_restock() OWNER TO postgres;

CREATE TRIGGER trg_orders_after_cancel_restock
AFTER UPDATE OF order_status ON luxmart.orders
FOR EACH ROW EXECUTE FUNCTION luxmart.fn_orders_after_cancel_restock();

-- Trigger 3: Payments integrity guard (verify payment amount matches order total & no duplicate capture)
CREATE OR REPLACE FUNCTION luxmart.fn_payments_before_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, pg_catalog
AS $$
DECLARE
    v_total    NUMERIC(12, 2);
    v_verified BOOLEAN;
BEGIN
    SELECT total_amount, payment_verified
    INTO v_total, v_verified
    FROM luxmart.orders
    WHERE order_id = NEW.order_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Order % does not exist', NEW.order_id;
    END IF;

    IF v_total <= 0 THEN
        RAISE EXCEPTION 'Cannot record payment for empty order % (total_amount = 0)', NEW.order_id;
    END IF;

    IF NEW.payment_status = 'captured' AND NEW.amount <> v_total THEN
        RAISE EXCEPTION 'Payment amount (%) does not match order % total (%)',
            NEW.amount, NEW.order_id, v_total;
    END IF;

    IF v_verified AND NEW.payment_status IN ('authorized', 'captured') THEN
        RAISE EXCEPTION 'Order % is already payment_verified', NEW.order_id;
    END IF;

    RETURN NEW;
END;
$$;
ALTER FUNCTION luxmart.fn_payments_before_insert() OWNER TO postgres;

CREATE TRIGGER trg_payments_before_insert
BEFORE INSERT ON luxmart.payments
FOR EACH ROW EXECUTE FUNCTION luxmart.fn_payments_before_insert();

-- Trigger 4: Tamper-Evident SHA-256 Hash-Chained Audit Log (Lecture 6 - ADR-005)
CREATE OR REPLACE FUNCTION luxmart.fn_write_audit_log()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, ext, pg_catalog
AS $$
DECLARE
    v_record_id INT;
    v_old_json  JSONB;
    v_new_json  JSONB;
    v_payload   JSONB;
    v_prev_hash TEXT;
    v_curr_hash TEXT;
BEGIN
    -- Serialize hash-chain writes across concurrent transactions
    PERFORM pg_advisory_xact_lock(77889901);

    -- Redact encrypted/credential columns before writing to Audit_Log (Data Minimization)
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

    -- Extract integer record_id per table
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
            v_prev_hash || '|' || current_user || '|' || TG_TABLE_NAME || '|' || TG_OP || '|' ||
            COALESCE(v_record_id::TEXT, 'NULL') || '|' || v_payload::TEXT,
            'sha256'
        ),
        'hex'
    );

    INSERT INTO luxmart.audit_log (db_user, table_name, operation, record_id, details)
    VALUES (
        current_user,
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

CREATE TRIGGER trg_audit_users       AFTER INSERT OR UPDATE OR DELETE ON luxmart.users       FOR EACH ROW EXECUTE FUNCTION luxmart.fn_write_audit_log();
CREATE TRIGGER trg_audit_products    AFTER INSERT OR UPDATE OR DELETE ON luxmart.products    FOR EACH ROW EXECUTE FUNCTION luxmart.fn_write_audit_log();
CREATE TRIGGER trg_audit_orders      AFTER INSERT OR UPDATE OR DELETE ON luxmart.orders      FOR EACH ROW EXECUTE FUNCTION luxmart.fn_write_audit_log();
CREATE TRIGGER trg_audit_order_items AFTER INSERT OR UPDATE OR DELETE ON luxmart.order_items FOR EACH ROW EXECUTE FUNCTION luxmart.fn_write_audit_log();
CREATE TRIGGER trg_audit_payments    AFTER INSERT OR UPDATE OR DELETE ON luxmart.payments    FOR EACH ROW EXECUTE FUNCTION luxmart.fn_write_audit_log();

-- Audit Chain Integrity Verification Function (Lecture 6: Detect Tampering)
CREATE OR REPLACE FUNCTION luxmart.verify_audit_log_chain()
RETURNS TABLE (
    is_valid         BOOLEAN,
    checked_rows     BIGINT,
    broken_at_log_id BIGINT,
    message          TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = luxmart, ext, pg_catalog
AS $$
DECLARE
    rec           RECORD;
    v_expected_pv TEXT := 'GENESIS';
    v_recomputed  TEXT;
    v_count       BIGINT := 0;
BEGIN
    FOR rec IN
        SELECT log_id, db_user, table_name, operation, record_id, details
        FROM luxmart.audit_log
        ORDER BY log_id ASC
    LOOP
        v_count := v_count + 1;

        IF rec.details->>'prev_hash' IS DISTINCT FROM v_expected_pv THEN
            RETURN QUERY SELECT FALSE, v_count, rec.log_id,
                format('Chain link broken at log_id=%s (expected prev_hash %s, found %s)',
                       rec.log_id, left(v_expected_pv, 12), left(COALESCE(rec.details->>'prev_hash','NULL'), 12));
            RETURN;
        END IF;

        v_recomputed := encode(
            ext.digest(
                v_expected_pv || '|' || rec.db_user || '|' || rec.table_name || '|' || rec.operation || '|' ||
                COALESCE(rec.record_id::TEXT, 'NULL') || '|' || (rec.details->'payload')::TEXT,
                'sha256'
            ),
            'hex'
        );

        IF rec.details->>'entry_hash' IS DISTINCT FROM v_recomputed THEN
            RETURN QUERY SELECT FALSE, v_count, rec.log_id,
                format('Payload tampered at log_id=%s (hash mismatch)', rec.log_id);
            RETURN;
        END IF;

        v_expected_pv := v_recomputed;
    END LOOP;

    RETURN QUERY SELECT TRUE, v_count, NULL::BIGINT,
        format('Audit log hash chain intact (%s entries verified)', v_count);
END;
$$;
ALTER FUNCTION luxmart.verify_audit_log_chain() OWNER TO postgres;
REVOKE ALL ON FUNCTION luxmart.verify_audit_log_chain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION luxmart.verify_audit_log_chain() TO dba_admin;
