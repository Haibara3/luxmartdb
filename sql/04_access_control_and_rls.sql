-- ============================================================================
-- LuxMartDB Migration 04: Constrained RBAC, Column Privileges & Row-Level Security
-- Exact match to Part 1 Access Control Matrix (Section 3.1 & 3.2)
-- ============================================================================

-- 0. Baseline deny-all from PUBLIC on all tables & sequences
REVOKE ALL ON ALL TABLES    IN SCHEMA luxmart FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA luxmart FROM PUBLIC;

-- 1. CUSTOMER (role_customer) — excludes password_hash from SELECT (Least Privilege)
GRANT SELECT (user_id, db_username, email, full_name, shipping_address_enc, role_type, is_active)
    ON luxmart.users TO role_customer;
GRANT UPDATE (email, full_name, shipping_address_enc, password_hash) ON luxmart.users TO role_customer;

GRANT SELECT ON luxmart.products TO role_customer;

GRANT SELECT ON luxmart.orders TO role_customer;
GRANT INSERT (user_id) ON luxmart.orders TO role_customer;
GRANT USAGE, SELECT ON SEQUENCE luxmart.orders_order_id_seq TO role_customer;

GRANT SELECT ON luxmart.order_items TO role_customer;
GRANT INSERT (order_id, product_id, quantity) ON luxmart.order_items TO role_customer;
-- Zero privileges on Payments & Audit_Log

-- 2. INVENTORY MANAGER (role_inventory)
GRANT SELECT, INSERT, UPDATE, DELETE ON luxmart.products TO role_inventory;
GRANT USAGE, SELECT ON SEQUENCE luxmart.products_product_id_seq TO role_inventory;

GRANT SELECT ON luxmart.orders TO role_inventory;
GRANT UPDATE (order_status, shipping_tracking) ON luxmart.orders TO role_inventory;

GRANT SELECT ON luxmart.order_items TO role_inventory;
-- Zero privileges on Users, Payments & Audit_Log

-- 3. PAYMENT SERVICE (svc_payment - automated program)
GRANT SELECT (order_id, total_amount, payment_verified) ON luxmart.orders TO svc_payment;
GRANT UPDATE (payment_verified, order_status)           ON luxmart.orders TO svc_payment;

GRANT SELECT, INSERT ON luxmart.payments TO svc_payment; -- Strictly append-only (no UPDATE/DELETE)
GRANT USAGE, SELECT ON SEQUENCE luxmart.payments_payment_id_seq TO svc_payment;
-- Zero privileges on Users, Products, Order_Items & Audit_Log

-- 4. SUPPORT AGENT (role_support)
GRANT SELECT (user_id, email, full_name, is_active) ON luxmart.users TO role_support;
GRANT UPDATE (email, full_name)                     ON luxmart.users TO role_support;

GRANT SELECT ON luxmart.products    TO role_support;
GRANT SELECT ON luxmart.orders      TO role_support;
GRANT UPDATE (order_status) ON luxmart.orders TO role_support; -- Trigger enforces 'cancelled' only
GRANT SELECT ON luxmart.order_items TO role_support;

-- Support reads all Payments columns EXCEPT card_token_enc
GRANT SELECT (payment_id, order_id, amount, transaction_ref, payment_status, created_at)
    ON luxmart.payments TO role_support;
-- Zero privileges on Audit_Log

-- 5. DATABASE ADMINISTRATOR (dba_admin - non-superuser)
-- Owns Users/Products/Orders/Order_Items/Payments for DDL, GRANT/REVOKE & backups;
-- Audit_Log is owned by postgres -> dba_admin gets read-only SELECT only!
GRANT SELECT ON luxmart.audit_log TO dba_admin;

-- ============================================================================
-- ROW-LEVEL SECURITY (RLS) — Attribute-Based Policies (ABAC/RLS)
-- ============================================================================

-- A) USERS RLS
ALTER TABLE luxmart.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE luxmart.users FORCE  ROW LEVEL SECURITY;

CREATE POLICY pol_users_customer_select ON luxmart.users
    FOR SELECT TO role_customer
    USING (db_username = current_user AND is_active = TRUE);

CREATE POLICY pol_users_customer_update ON luxmart.users
    FOR UPDATE TO role_customer
    USING (db_username = current_user AND is_active = TRUE)
    WITH CHECK (db_username = current_user);

CREATE POLICY pol_users_support_all ON luxmart.users
    FOR ALL TO role_support
    USING (TRUE) WITH CHECK (TRUE);

CREATE POLICY pol_users_dba_all ON luxmart.users
    FOR ALL TO dba_admin
    USING (TRUE) WITH CHECK (TRUE);

-- B) PRODUCTS RLS (Customers see only active products)
ALTER TABLE luxmart.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE luxmart.products FORCE  ROW LEVEL SECURITY;

CREATE POLICY pol_products_customer_active ON luxmart.products
    FOR SELECT TO role_customer
    USING (is_active = TRUE);

CREATE POLICY pol_products_staff_all ON luxmart.products
    FOR ALL TO role_inventory, role_support, dba_admin
    USING (TRUE) WITH CHECK (TRUE);

-- C) ORDERS RLS (Customers see/insert only their own orders)
ALTER TABLE luxmart.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE luxmart.orders FORCE  ROW LEVEL SECURITY;

CREATE POLICY pol_orders_customer_select ON luxmart.orders
    FOR SELECT TO role_customer
    USING (user_id = luxmart.current_app_user_id());

CREATE POLICY pol_orders_customer_insert ON luxmart.orders
    FOR INSERT TO role_customer
    WITH CHECK (user_id = luxmart.current_app_user_id());

CREATE POLICY pol_orders_staff_all ON luxmart.orders
    FOR ALL TO role_inventory, role_support, svc_payment, dba_admin
    USING (TRUE) WITH CHECK (TRUE);

-- D) ORDER_ITEMS RLS (Customers see own items; insert only into own pending orders)
ALTER TABLE luxmart.order_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE luxmart.order_items FORCE  ROW LEVEL SECURITY;

CREATE POLICY pol_order_items_customer_select ON luxmart.order_items
    FOR SELECT TO role_customer
    USING (EXISTS (
        SELECT 1 FROM luxmart.orders o
        WHERE o.order_id = order_items.order_id
          AND o.user_id  = luxmart.current_app_user_id()
    ));

CREATE POLICY pol_order_items_customer_insert ON luxmart.order_items
    FOR INSERT TO role_customer
    WITH CHECK (EXISTS (
        SELECT 1 FROM luxmart.orders o
        WHERE o.order_id     = order_items.order_id
          AND o.user_id      = luxmart.current_app_user_id()
          AND o.order_status = 'pending'
    ));

CREATE POLICY pol_order_items_staff_all ON luxmart.order_items
    FOR ALL TO role_inventory, role_support, dba_admin
    USING (TRUE) WITH CHECK (TRUE);
