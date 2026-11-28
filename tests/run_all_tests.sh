#!/usr/bin/env bash
set -uo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
CA_CERT="${CERT_DIR}/luxmart-ca.crt"
ENC_KEY="$(cat "${CERT_DIR}/luxmart_data.key")"
CONN_BASE="host=localhost dbname=luxmartdb sslmode=verify-full sslrootcert=${CA_CERT}"
CONN_DBA="${CONN_BASE} user=dba_admin sslcert=${CERT_DIR}/client_dba_admin.crt sslkey=${CERT_DIR}/client_dba_admin.key"

PASS_COUNT=0
FAIL_COUNT=0

report_result() {
    local tid="$1"
    local desc="$2"
    local status="$3"
    local detail="$4"
    if [ "$status" = "PASS" ]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        printf "[PASS] %-5s | %-55s | %s\n" "$tid" "$desc" "$detail"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        printf "[FAIL] %-5s | %-55s | %s\n" "$tid" "$desc" "$detail"
    fi
}

run_sql() {
    local user="$1"
    local pass="$2"
    local sql="$3"
    local conn="${CONN_BASE} user=${user}"
    if [ "$user" = "dba_admin" ] || [ "$user" = "svc_payment" ]; then
        conn="${conn} sslcert=${CERT_DIR}/client_${user}.crt sslkey=${CERT_DIR}/client_${user}.key"
    fi
    PGPASSWORD="$pass" psql "$conn" -tA -v ON_ERROR_STOP=1 -c "$sql" 2>&1
}

echo "================================================================================"
echo "  LuxMartDB Automated Verification Suite (Structural + Functional + Security)"
echo "================================================================================"

# --- PILLAR 1: STRUCTURAL TESTING (T-14) ---
STRUCT_OUT=$(sudo -u postgres psql -d luxmartdb -tA -c "
SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='luxmart' AND table_type='BASE TABLE')
    || ',' || (SELECT count(*) FROM pg_policies WHERE schemaname='luxmart')
    || ',' || (SELECT count(DISTINCT trigger_name) FROM information_schema.triggers WHERE trigger_schema='luxmart')
    || ',' || (SELECT has_database_privilege('public', 'luxmartdb', 'CONNECT'));")
if [ "$STRUCT_OUT" = "6,12,10,false" ]; then
    report_result "T-14" "Structural: 6 tables, 12 RLS, 10 triggers, PUBLIC=f" "PASS" "Observed=$STRUCT_OUT"
else
    report_result "T-14" "Structural: 6 tables, 12 RLS, 10 triggers, PUBLIC=f" "FAIL" "Observed=$STRUCT_OUT"
fi

# --- PILLAR 3: SECURITY TESTING (T-01 through T-10, T-12) ---

# T-01: Customer RLS isolation (0 foreign users/orders, 0 inactive products, own profile=1, active prods=4)
ALICE_RLS=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "
SELECT (SELECT count(*) FROM luxmart.users WHERE db_username = 'cust_alice')
    || ',' || (SELECT count(*) FROM luxmart.users WHERE db_username <> 'cust_alice')
    || ',' || (SELECT count(*) FROM luxmart.orders WHERE user_id <> luxmart.current_app_user_id())
    || ',' || (SELECT count(*) FROM luxmart.products WHERE is_active = FALSE)
    || ',' || (SELECT count(*) FROM luxmart.products WHERE is_active = TRUE);")
if [ "$ALICE_RLS" = "1,0,0,0,4" ]; then
    report_result "T-01" "Customer RLS: 0 foreign Users/Orders, 0 inactive Prods" "PASS" "own=1, foreign_users=0, foreign_orders=0, inactive=0, active=4"
else
    report_result "T-01" "Customer RLS: 0 foreign Users/Orders, 0 inactive Prods" "FAIL" "Observed=$ALICE_RLS"
fi

# T-02: Customer denied Payments & Audit_Log
OUT_PAY=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "SELECT * FROM luxmart.payments;")
OUT_AUD=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "SELECT * FROM luxmart.audit_log;")
if echo "$OUT_PAY" | grep -qi "permission denied" && echo "$OUT_AUD" | grep -qi "permission denied"; then
    report_result "T-02" "Customer RBAC: denied Payments & Audit_Log" "PASS" "Both blocked with permission denied"
else
    report_result "T-02" "Customer RBAC: denied Payments & Audit_Log" "FAIL" "PAY=$OUT_PAY | AUD=$OUT_AUD"
fi

# T-03: Customer column restriction on Users (cannot escalate role_type or is_active)
OUT_ESC=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "UPDATE luxmart.users SET role_type = 'dba' WHERE db_username = 'cust_alice';")
if echo "$OUT_ESC" | grep -qi "permission denied"; then
    report_result "T-03" "Customer Col-Grant: blocked Users.role_type escalation" "PASS" "$OUT_ESC"
else
    report_result "T-03" "Customer Col-Grant: blocked Users.role_type escalation" "FAIL" "$OUT_ESC"
fi

# T-04: Customer cannot forge unit_price or insert into shipped (non-pending) Order #1
OUT_FORGE=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "INSERT INTO luxmart.order_items (order_id, product_id, quantity, unit_price) VALUES (1, 3, 1, 0.01);")
OUT_NONPEND=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "INSERT INTO luxmart.order_items (order_id, product_id, quantity) VALUES (1, 3, 1);")
if echo "$OUT_FORGE" | grep -qi "permission denied" && echo "$OUT_NONPEND" | grep -qiE "row-level security|pending"; then
    report_result "T-04" "Customer Anti-Fraud: price forge & non-pending insert" "PASS" "Forge=permission denied; Non-pending=RLS blocked"
else
    report_result "T-04" "Customer Anti-Fraud: price forge & non-pending insert" "FAIL" "FORGE=$OUT_FORGE | NONPEND=$OUT_NONPEND"
fi

# T-05: Inventory Manager Static SoD (cannot read Users or Payments)
OUT_INV_U=$(run_sql "inv_erik" "Erik#LuxMart2026!Inv" "SELECT * FROM luxmart.users;")
OUT_INV_P=$(run_sql "inv_erik" "Erik#LuxMart2026!Inv" "SELECT * FROM luxmart.payments;")
if echo "$OUT_INV_U" | grep -qi "permission denied" && echo "$OUT_INV_P" | grep -qi "permission denied"; then
    report_result "T-05" "Inventory SoD: denied Users & Payments" "PASS" "Both blocked with permission denied"
else
    report_result "T-05" "Inventory SoD: denied Users & Payments" "FAIL" "U=$OUT_INV_U | P=$OUT_INV_P"
fi

# T-06: Payment Service append-only Payments (no UPDATE or DELETE)
OUT_PAY_UPD=$(run_sql "svc_payment" "Pay#LuxMart2026!Svc99" "UPDATE luxmart.payments SET amount = 1.00 WHERE payment_id = 1;")
OUT_PAY_DEL=$(run_sql "svc_payment" "Pay#LuxMart2026!Svc99" "DELETE FROM luxmart.payments WHERE payment_id = 1;")
if echo "$OUT_PAY_UPD" | grep -qi "permission denied" && echo "$OUT_PAY_DEL" | grep -qi "permission denied"; then
    report_result "T-06" "Payment Service Integrity: Payments strictly append-only" "PASS" "UPDATE & DELETE both permission denied"
else
    report_result "T-06" "Payment Service Integrity: Payments strictly append-only" "FAIL" "UPD=$OUT_PAY_UPD | DEL=$OUT_PAY_DEL"
fi

# T-07: Support Agent column-level hiding of Payments.card_token_enc & Users.password_hash
OUT_SUP_OK=$(run_sql "sup_claire" "Claire#LuxMart2026!Sup" "SELECT payment_id, order_id, amount, payment_status FROM luxmart.payments WHERE payment_id = 1;")
OUT_SUP_TOK=$(run_sql "sup_claire" "Claire#LuxMart2026!Sup" "SELECT card_token_enc FROM luxmart.payments;")
OUT_SUP_PWD=$(run_sql "sup_claire" "Claire#LuxMart2026!Sup" "SELECT password_hash FROM luxmart.users;")
if [ "$OUT_SUP_OK" = "1|1|248.90|captured" ] && echo "$OUT_SUP_TOK" | grep -qi "permission denied" && echo "$OUT_SUP_PWD" | grep -qi "permission denied"; then
    report_result "T-07" "Support Col-Grant: reads metadata, hides card_token/pwd" "PASS" "Metadata=$OUT_SUP_OK; token & pwd denied"
else
    report_result "T-07" "Support Col-Grant: reads metadata, hides card_token/pwd" "FAIL" "OK=$OUT_SUP_OK | TOK=$OUT_SUP_TOK | PWD=$OUT_SUP_PWD"
fi

# T-08: Support Agent trigger guard (cannot mark order 'paid', CAN cancel Order #2 — tested in rolled-back tx to keep Bob's order intact)
OUT_SUP_PAID=$(run_sql "sup_claire" "Claire#LuxMart2026!Sup" "UPDATE luxmart.orders SET order_status = 'paid' WHERE order_id = 2;")
OUT_SUP_CANCEL=$(run_sql "sup_claire" "Claire#LuxMart2026!Sup" "BEGIN; UPDATE luxmart.orders SET order_status = 'cancelled' WHERE order_id = 2; SELECT order_status FROM luxmart.orders WHERE order_id = 2; ROLLBACK;")
if echo "$OUT_SUP_PAID" | grep -qi "Access policy violation" && echo "$OUT_SUP_CANCEL" | grep -q "cancelled"; then
    report_result "T-08" "Support Trigger Guard: blocks 'paid', allows 'cancelled'" "PASS" "Blocked 'paid'; 'cancelled' allowed (rolled back)"
else
    report_result "T-08" "Support Trigger Guard: blocks 'paid', allows 'cancelled'" "FAIL" "PAID=$OUT_SUP_PAID | CANCEL=$OUT_SUP_CANCEL"
fi

# T-09: DBA non-superuser & Audit_Log immutability
OUT_DBA_DEL=$(run_sql "dba_admin" "Dba#LuxMart2026!Admin" "DELETE FROM luxmart.audit_log WHERE log_id = 1;")
OUT_DBA_SUP=$(run_sql "dba_admin" "Dba#LuxMart2026!Admin" "ALTER ROLE dba_admin WITH SUPERUSER;")
if echo "$OUT_DBA_DEL" | grep -qi "permission denied" && echo "$OUT_DBA_SUP" | grep -qiE "must be superuser|SUPERUSER attribute|permission denied to alter role"; then
    report_result "T-09" "DBA Static SoD: Audit_Log immutable & no SUPERUSER" "PASS" "Audit DELETE denied; SUPERUSER escalation denied"
else
    report_result "T-09" "DBA Static SoD: Audit_Log immutable & no SUPERUSER" "FAIL" "DEL=$OUT_DBA_DEL | SUP=$OUT_DBA_SUP"
fi

# T-10: TLS 1.3 Enforcement (plaintext rejected, verify-full accepted)
OUT_NOTLS=$(PGPASSWORD='Alice#LuxMart2026!C1' psql "host=127.0.0.1 dbname=luxmartdb user=cust_alice sslmode=disable" -tA -c "SELECT 1;" 2>&1)
OUT_TLS13=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "SELECT ext.ssl_version() || ':' || ext.ssl_cipher();")
if echo "$OUT_NOTLS" | grep -qi "no encryption" && echo "$OUT_TLS13" | grep -q "TLSv1.3"; then
    report_result "T-10" "TLS 1.3 In-Transit: rejects plaintext, enforces CA TLS" "PASS" "$OUT_TLS13"
else
    report_result "T-10" "TLS 1.3 In-Transit: rejects plaintext, enforces CA TLS" "FAIL" "NOTLS=$OUT_NOTLS | TLS=$OUT_TLS13"
fi

# T-12: Cryptographic Verification (AES-256 decrypt w/ external key via stdin, fail w/ wrong key, bcrypt match, Audit Chain)
DEC_OK=$(PGPASSWORD='Dba#LuxMart2026!Admin' psql "${CONN_DBA}" -tA -v ON_ERROR_STOP=1 -v enc_key="$ENC_KEY" <<'SQL'
SELECT ext.pgp_sym_decrypt(shipping_address_enc, :'enc_key')
FROM luxmart.users WHERE db_username = 'cust_alice';
SQL
)
DEC_BAD=$(PGPASSWORD='Dba#LuxMart2026!Admin' psql "${CONN_DBA}" -tA -v ON_ERROR_STOP=1 -v bad_key="wrong_key_0000" <<'SQL' 2>&1
SELECT ext.pgp_sym_decrypt(shipping_address_enc, :'bad_key')
FROM luxmart.users WHERE db_username = 'cust_alice';
SQL
)
BCRYPT_OK=$(run_sql "dba_admin" "Dba#LuxMart2026!Admin" "SELECT (password_hash = ext.crypt('AliceAppPass!2026', password_hash)) FROM luxmart.users WHERE db_username='cust_alice';")
CHAIN_OK=$(run_sql "dba_admin" "Dba#LuxMart2026!Admin" "SELECT is_valid || ':' || checked_rows FROM luxmart.verify_audit_log_chain();")
if echo "$DEC_OK" | grep -q "Esch-sur-Alzette" && echo "$DEC_BAD" | grep -qi "Wrong key" && [ "$BCRYPT_OK" = "t" ] && echo "$CHAIN_OK" | grep -qE "^(t|true):"; then
    report_result "T-12" "Crypto & Audit: AES-256 valid/bad key, bcrypt, SHA chain" "PASS" "Decrypt OK, BadKey rejected, bcrypt=t, chain=$CHAIN_OK"
else
    report_result "T-12" "Crypto & Audit: AES-256 valid/bad key, bcrypt, SHA chain" "FAIL" "DEC_OK=$DEC_OK | BAD=$DEC_BAD | BCRYPT=$BCRYPT_OK | CHAIN=$CHAIN_OK"
fi

# --- PILLAR 2: FUNCTIONAL ACID CONCURRENCY RACE TEST (T-11) ---
# Two customers simultaneously try to buy the last 1 unit of LUX-LIM-004 (product_id = 4, stock_quantity = 1)
run_sql "inv_erik" "Erik#LuxMart2026!Inv" "UPDATE luxmart.products SET stock_quantity = 1 WHERE product_id = 4;" >/dev/null
TMP_A=$(mktemp)
TMP_B=$(mktemp)

(
PGPASSWORD='Alice#LuxMart2026!C1' psql "${CONN_BASE} user=cust_alice" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO luxmart.orders (user_id) VALUES (luxmart.current_app_user_id()) RETURNING order_id \gset
INSERT INTO luxmart.order_items (order_id, product_id, quantity) VALUES (:order_id, 4, 1);
SELECT pg_sleep(0.4);
COMMIT;
SQL
) >"$TMP_A" 2>&1 &
PID_A=$!

(
sleep 0.1
PGPASSWORD='Bob#LuxMart2026!C2' psql "${CONN_BASE} user=cust_bob" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO luxmart.orders (user_id) VALUES (luxmart.current_app_user_id()) RETURNING order_id \gset
INSERT INTO luxmart.order_items (order_id, product_id, quantity) VALUES (:order_id, 4, 1);
COMMIT;
SQL
) >"$TMP_B" 2>&1 &
PID_B=$!

wait "$PID_A"; RC_A=$?
wait "$PID_B"; RC_B=$?

STOCK_AFTER=$(run_sql "inv_erik" "Erik#LuxMart2026!Inv" "SELECT stock_quantity FROM luxmart.products WHERE product_id = 4;")
if { [ "$RC_A" -eq 0 ] && [ "$RC_B" -ne 0 ]; } || { [ "$RC_A" -ne 0 ] && [ "$RC_B" -eq 0 ]; }; then
    if [ "$STOCK_AFTER" = "0" ]; then
        report_result "T-11" "ACID Concurrency (FOR UPDATE): 2 buyers vs 1 last item" "PASS" "RC_Alice=$RC_A, RC_Bob=$RC_B, final_stock=$STOCK_AFTER (no oversell)"
    else
        report_result "T-11" "ACID Concurrency (FOR UPDATE): 2 buyers vs 1 last item" "FAIL" "Unexpected final stock=$STOCK_AFTER"
    fi
else
    report_result "T-11" "ACID Concurrency (FOR UPDATE): 2 buyers vs 1 last item" "FAIL" "RC_Alice=$RC_A, RC_Bob=$RC_B, stock=$STOCK_AFTER"
fi
rm -f "$TMP_A" "$TMP_B"

# --- UPGRADE VERIFICATION TESTS (T-15, T-16, T-17) ---

# T-15: Order State Machine (FSM) anti-fraud + automatic atomic stock restoration on cancel
OUT_INV_UNPAID=$(run_sql "inv_erik" "Erik#LuxMart2026!Inv" "UPDATE luxmart.orders SET order_status = 'shipped' WHERE order_id = 2;")
OUT_PAY_NOVER=$(run_sql "svc_payment" "Pay#LuxMart2026!Svc99" "UPDATE luxmart.orders SET order_status = 'paid', payment_verified = FALSE WHERE order_id = 2;")
STOCK_BEFORE=$(run_sql "sup_claire" "Claire#LuxMart2026!Sup" "SELECT stock_quantity FROM luxmart.products WHERE product_id = 3;")
STOCK_ON_CANCEL=$(PGPASSWORD='Claire#LuxMart2026!Sup' psql "${CONN_BASE} user=sup_claire" -tA -v ON_ERROR_STOP=1 <<'SQL' | grep -E '^[0-9]+$' | tail -n 1
BEGIN;
UPDATE luxmart.orders SET order_status = 'cancelled' WHERE order_id = 2;
SELECT stock_quantity FROM luxmart.products WHERE product_id = 3;
ROLLBACK;
SQL
)
EXPECTED_RESTOCK=$((STOCK_BEFORE + 1))
if echo "$OUT_INV_UNPAID" | grep -qi "Anti-fraud violation" \
   && echo "$OUT_PAY_NOVER" | grep -qi "payment_verified is FALSE" \
   && [ "$STOCK_ON_CANCEL" = "$EXPECTED_RESTOCK" ]; then
    report_result "T-15" "Order FSM & Restock: blocks unpaid ship, auto-restocks" "PASS" "Unpaid ship blocked; cancel restocked ${STOCK_BEFORE}->${STOCK_ON_CANCEL} (rolled back)"
else
    report_result "T-15" "Order FSM & Restock: blocks unpaid ship, auto-restocks" "FAIL" "INV=$OUT_INV_UNPAID | PAY=$OUT_PAY_NOVER | STOCK=${STOCK_BEFORE}->${STOCK_ON_CANCEL}"
fi

# T-16: Mutual TLS (mTLS) 2FA enforcement for critical roles (dba_admin & svc_payment)
OUT_DBA_NOCERT=$(PGPASSWORD='Dba#LuxMart2026!Admin' psql "${CONN_BASE} user=dba_admin sslcert=/nonexistent sslkey=/nonexistent" -tA -c "SELECT 1;" 2>&1)
OUT_PAY_NOCERT=$(PGPASSWORD='Pay#LuxMart2026!Svc99' psql "${CONN_BASE} user=svc_payment sslcert=/nonexistent sslkey=/nonexistent" -tA -c "SELECT 1;" 2>&1)
OUT_PAY_MTLS=$(run_sql "svc_payment" "Pay#LuxMart2026!Svc99" "SELECT ext.ssl_client_dn();")
if echo "$OUT_DBA_NOCERT" | grep -qi "client certificate" \
   && echo "$OUT_PAY_NOCERT" | grep -qi "client certificate" \
   && echo "$OUT_PAY_MTLS" | grep -q "CN=svc_payment"; then
    report_result "T-16" "Mutual TLS (mTLS): rejects cert-less DBA & Payment Svc" "PASS" "No-cert rejected; mTLS verified ($OUT_PAY_MTLS)"
else
    report_result "T-16" "Mutual TLS (mTLS): rejects cert-less DBA & Payment Svc" "FAIL" "DBA=$OUT_DBA_NOCERT | PAY=$OUT_PAY_NOCERT | MTLS=$OUT_PAY_MTLS"
fi

# T-17: Anti-DoS timeouts, role CONNECTION LIMIT & customer password_hash column hiding
OUT_CUST_PWD=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "SELECT password_hash FROM luxmart.users;")
OUT_LIMITS=$(sudo -u postgres psql -d luxmartdb -tA -c "
SELECT current_setting('statement_timeout') || ',' || current_setting('lock_timeout') || ',' ||
       current_setting('idle_in_transaction_session_timeout') || ',' ||
       (SELECT rolconnlimit FROM pg_roles WHERE rolname='cust_alice') || ',' ||
       (SELECT rolconnlimit FROM pg_roles WHERE rolname='svc_payment');")
OUT_DOS_TIMEOUT=$(run_sql "cust_alice" "Alice#LuxMart2026!C1" "SELECT pg_sleep(9);")
if echo "$OUT_CUST_PWD" | grep -qi "permission denied" \
   && [ "$OUT_LIMITS" = "8s,4s,30s,5,10" ] \
   && echo "$OUT_DOS_TIMEOUT" | grep -qi "statement timeout"; then
    report_result "T-17" "Anti-DoS & Col-Privacy: timeouts, conn caps, hide pwd" "PASS" "Limits=$OUT_LIMITS; pg_sleep(9) killed; cust password_hash denied"
else
    report_result "T-17" "Anti-DoS & Col-Privacy: timeouts, conn caps, hide pwd" "FAIL" "PWD=$OUT_CUST_PWD | LIM=$OUT_LIMITS | DOS=$OUT_DOS_TIMEOUT"
fi

# Final Audit Chain re-verification after concurrency & security tests
FINAL_CHAIN=$(run_sql "dba_admin" "Dba#LuxMart2026!Admin" "SELECT message FROM luxmart.verify_audit_log_chain();")
echo "--------------------------------------------------------------------------------"
echo "Summary: ${PASS_COUNT} PASSED, ${FAIL_COUNT} FAILED | ${FINAL_CHAIN}"
echo "================================================================================"
[ "$FAIL_COUNT" -eq 0 ]
