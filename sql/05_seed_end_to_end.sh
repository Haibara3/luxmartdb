#!/usr/bin/env bash
set -euo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
CA_CERT="${CERT_DIR}/luxmart-ca.crt"
ENC_KEY="$(cat "${CERT_DIR}/luxmart_data.key")"
CONN_BASE="host=localhost dbname=luxmartdb sslmode=verify-full sslrootcert=${CA_CERT}"
CONN_DBA="${CONN_BASE} user=dba_admin sslcert=${CERT_DIR}/client_dba_admin.crt sslkey=${CERT_DIR}/client_dba_admin.key"
CONN_PAY="${CONN_BASE} user=svc_payment sslcert=${CERT_DIR}/client_svc_payment.crt sslkey=${CERT_DIR}/client_svc_payment.key"

echo "--- [1/6] dba_admin (mTLS): Provisioning user accounts (bcrypt + AES-256 shipping address) ---"
PGPASSWORD='Dba#LuxMart2026!Admin' psql "${CONN_DBA}" -v ON_ERROR_STOP=1 -v enc_key="$ENC_KEY" <<'SQL'
INSERT INTO luxmart.users (db_username, email, password_hash, full_name, shipping_address_enc, role_type, is_active) VALUES
  ('cust_alice', 'alice.muller@uni.lu',
   ext.crypt('AliceAppPass!2026', ext.gen_salt('bf', 12)),
   'Alice Muller',
   ext.pgp_sym_encrypt('2 Avenue de l''Universite, L-4365 Esch-sur-Alzette, Luxembourg', :'enc_key', 'cipher-algo=aes256'),
   'customer', TRUE),
  ('cust_bob', 'bob.schmit@uni.lu',
   ext.crypt('BobAppPass!2026', ext.gen_salt('bf', 12)),
   'Bob Schmit',
   ext.pgp_sym_encrypt('14 Rue de la Gare, L-1610 Luxembourg', :'enc_key', 'cipher-algo=aes256'),
   'customer', TRUE),
  ('inv_erik', 'erik.weber@luxmart.lu',
   ext.crypt('ErikStaffPass!2026', ext.gen_salt('bf', 12)),
   'Erik Weber', NULL, 'inventory', TRUE),
  ('sup_claire', 'claire.dupont@luxmart.lu',
   ext.crypt('ClaireStaffPass!2026', ext.gen_salt('bf', 12)),
   'Claire Dupont', NULL, 'support', TRUE);
SQL

echo "--- [2/6] inv_erik (role_inventory): Populating product catalogue (4 active, 1 discontinued) ---"
PGPASSWORD='Erik#LuxMart2026!Inv' psql "${CONN_BASE} user=inv_erik" -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO luxmart.products (sku, product_name, category, unit_price, stock_quantity, is_active) VALUES
  ('LUX-KB-001',  'Mechanical Security Keyboard', 'Peripherals', 129.90, 25, TRUE),
  ('LUX-YK-002',  'FIDO2 Hardware Security Key',  'Security',     59.50, 50, TRUE),
  ('LUX-MN-003',  '27-inch 4K Privacy Monitor',   'Displays',    399.00, 10, TRUE),
  ('LUX-LIM-004', 'Limited Edition Yubi-Vault',   'Security',    199.00,  1, TRUE),
  ('LUX-OLD-999', 'Discontinued USB Hub v1',      'Legacy',       19.99,  5, FALSE);
SQL

echo "--- [3/6] cust_alice (role_customer): Placing Order #1 (supplying ONLY user_id & items) ---"
PGPASSWORD='Alice#LuxMart2026!C1' psql "${CONN_BASE} user=cust_alice" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO luxmart.orders (user_id)
VALUES (luxmart.current_app_user_id())
RETURNING order_id \gset

INSERT INTO luxmart.order_items (order_id, product_id, quantity)
VALUES (:order_id, 1, 1), (:order_id, 2, 2);
COMMIT;

SELECT order_id, total_amount, order_status, payment_verified FROM luxmart.orders;
SQL

echo "--- [4/6] cust_bob (role_customer): Placing Order #2 (remains pending for support/demo tests) ---"
PGPASSWORD='Bob#LuxMart2026!C2' psql "${CONN_BASE} user=cust_bob" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO luxmart.orders (user_id)
VALUES (luxmart.current_app_user_id())
RETURNING order_id \gset

INSERT INTO luxmart.order_items (order_id, product_id, quantity)
VALUES (:order_id, 3, 1);
COMMIT;

SELECT order_id, total_amount, order_status, payment_verified FROM luxmart.orders;
SQL

echo "--- [5/6] svc_payment (mTLS automated program): Recording AES-256 payment & marking Order #1 paid ---"
PGPASSWORD='Pay#LuxMart2026!Svc99' psql "${CONN_PAY}" -v ON_ERROR_STOP=1 -v enc_key="$ENC_KEY" <<'SQL'
BEGIN;
INSERT INTO luxmart.payments (order_id, card_token_enc, amount, transaction_ref, payment_status)
SELECT
    o.order_id,
    ext.pgp_sym_encrypt('tok_visa_lu_4242_exp1228', :'enc_key', 'cipher-algo=aes256'),
    o.total_amount,
    'TXN-20261121-0001',
    'captured'
FROM luxmart.orders o
WHERE o.order_id = 1;

UPDATE luxmart.orders
SET payment_verified = TRUE, order_status = 'paid'
WHERE order_id = 1;
COMMIT;

SELECT payment_id, order_id, amount, transaction_ref, payment_status,
       left(encode(card_token_enc, 'hex'), 28) || '...' AS card_token_ciphertext_preview
FROM luxmart.payments;
SQL

echo "--- [6/6] inv_erik (role_inventory): Shipping Order #1 with tracking number ---"
PGPASSWORD='Erik#LuxMart2026!Inv' psql "${CONN_BASE} user=inv_erik" -v ON_ERROR_STOP=1 <<'SQL'
UPDATE luxmart.orders
SET order_status = 'shipped', shipping_tracking = 'LU-POST-2026-88412'
WHERE order_id = 1;

SELECT order_id, order_status, shipping_tracking, payment_verified, total_amount FROM luxmart.orders ORDER BY order_id;
SQL
