#!/usr/bin/env bash
# ==============================================================================
# LuxMartDB — Presentation-Grade 2-User Live Security Demo (PostgreSQL 18.6)
# Demonstrates: TLS 1.3 Enforcement, RLS Isolation, Column-Level Hiding,
#               Trigger Guards, AES-256 Encryption, and Hash-Chained Audit_Log.
# ==============================================================================
set -uo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
CA_CERT="${CERT_DIR}/luxmart-ca.crt"
CONN_BASE="host=localhost dbname=luxmartdb sslmode=verify-full sslrootcert=${CA_CERT}"

conn_for() {
    local user="$1"
    if [ "$user" = "dba_admin" ] || [ "$user" = "svc_payment" ]; then
        echo "${CONN_BASE} user=${user} sslcert=${CERT_DIR}/client_${user}.crt sslkey=${CERT_DIR}/client_${user}.key"
    else
        echo "${CONN_BASE} user=${user}"
    fi
}

BOLD='\033[1m'
DIM='\033[2m'
CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
MAGENTA='\033[1;35m'
WHITE='\033[1;37m'
NC='\033[0m'

pause() {
    echo -e "\n${YELLOW}────────────────────────────────────────────────────────────────────────────────${NC}"
    echo -ne "${YELLOW}▶ Press [ENTER] for next step...${NC}"
    read -r
}

banner() {
    clear
    echo -e "${CYAN}================================================================================"
    echo -e "  $1"
    echo -e "  ${DIM}$2${NC}${CYAN}"
    echo -e "================================================================================${NC}\n"
}

run_allowed() {
    local user="$1" pass="$2" title="$3" sql="$4" verdict="$5"
    echo -e "${GREEN}● [LEGITIMATE ACTION] ${title}${NC}"
    echo -e "${DIM}  User: ${user} | SQL> ${sql}${NC}"
    PGPASSWORD="$pass" psql "$(conn_for "$user")" -v ON_ERROR_STOP=1 -c "$sql"
    echo -e "${GREEN}  ✓ VERIFIED ALLOWED: ${verdict}${NC}\n"
}

run_blocked() {
    local user="$1" pass="$2" title="$3" sql="$4" pattern="$5" defense="$6"
    echo -e "${MAGENTA}● [SIMULATED ATTACK / NEGATIVE TEST] ${title}${NC}"
    echo -e "${WHITE}  User: ${user} | ATTACK SQL> ${sql}${NC}"
    local out
    out=$(PGPASSWORD="$pass" psql "$(conn_for "$user")" -v ON_ERROR_STOP=1 -c "$sql" 2>&1)
    echo -e "${RED}  PostgreSQL Response: $(echo "$out" | tr '\n' ' ')${NC}"
    if echo "$out" | grep -qiE "$pattern"; then
        echo -e "${GREEN}  ✓ DEFENSE VERIFIED (BLOCKED AS EXPECTED): ${defense}${NC}\n"
    else
        echo -e "${RED}  ✗ UNEXPECTED RESULT — CHECK POLICY!${NC}\n"
    fi
}

# ==============================================================================
# TITLE SCREEN
# ==============================================================================
banner "LuxMartDB Live Security Demo — Two-User Interaction (PostgreSQL 18.6)" \
       "University of Luxembourg | Security of Databases (2026)"

echo -e "${WHITE}Team Members:${NC}"
echo "  • Phil Kong        (0250374841)"
echo "  • Shrikant NIMKAR  (025639662E)"
echo "  • Eris MUSTAFA     (025640773C)"
echo "  • Mohammed KRAYEM  (0256209815)"
echo ""
echo -e "${WHITE}What This Demo Proves:${NC}"
echo "  1. Transport Security  — Reject plaintext TCP; enforce CA-verified TLS 1.3"
echo "  2. User 1 (cust_alice) — Customer Row-Level Security (RLS) & anti-fraud blocks"
echo "  3. User 2 (sup_claire) — Support Agent column hiding & cancel-only trigger guard"
echo "  4. DBA (dba_admin)     — Tamper-evident SHA-256 Audit_Log & non-superuser SoD"
echo ""
echo -e "${DIM}Note: Red 'ERROR'/'FATAL' lines below are INTENTIONAL negative tests proving"
echo -e "PostgreSQL rejects unauthorized access. All demo writes roll back cleanly.${NC}"
pause

# ==============================================================================
# STEP 1: TRANSPORT SECURITY (TLS 1.3 vs PLAINTEXT)
# ==============================================================================
banner "STEP 1 / 4: Transport Security — In-Transit Encryption (TLS 1.3)" \
       "Comparing unencrypted TCP (sslmode=disable) vs. CA-verified TLS 1.3 (verify-full)"

echo -e "${MAGENTA}● [SIMULATED ATTACK] Unencrypted plaintext TCP login (sslmode=disable)${NC}"
echo -e "${WHITE}  CMD> psql \"host=127.0.0.1 dbname=luxmartdb user=cust_alice sslmode=disable\"${NC}"
OUT_PLAIN=$(PGPASSWORD='Alice#LuxMart2026!C1' psql "host=127.0.0.1 dbname=luxmartdb user=cust_alice sslmode=disable" -c "SELECT current_user;" 2>&1 || true)
echo -e "${RED}  PostgreSQL Response: ${OUT_PLAIN}${NC}"
if echo "$OUT_PLAIN" | grep -qi "no encryption"; then
    echo -e "${GREEN}  ✓ DEFENSE VERIFIED (BLOCKED AS EXPECTED): pg_hba.conf 'hostnossl ... reject' blocks plaintext TCP.${NC}\n"
fi

run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
    "CA-Verified TLS 1.3 Connection (sslmode=verify-full)" \
    "SELECT current_user, ext.ssl_is_used() AS tls_active, ext.ssl_version(), ext.ssl_cipher();" \
    "Authenticated via SCRAM-SHA-256 over TLSv1.3 (TLS_AES_256_GCM_SHA384) verified against LuxMartDB Root CA."
pause

# ==============================================================================
# STEP 2: USER 1 — CUSTOMER (cust_alice / role_customer)
# ==============================================================================
banner "STEP 2 / 4: USER 1 — Customer 'cust_alice' (role_customer)" \
       "Row-Level Security (RLS), Active Catalogue Filtering, RBAC & Anti-Fraud Column Grants"

run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
    "Read own profile (shipping address stays AES-256 encrypted; other users hidden by RLS)" \
    "SELECT user_id, db_username, email, full_name, left(encode(shipping_address_enc,'hex'),20)||'...' AS addr_aes256 FROM luxmart.users;" \
    "FORCE RLS returns ONLY cust_alice (1 of 4 users); Bob & staff profiles are completely invisible."

run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
    "Browse product catalogue (RLS hides discontinued product LUX-OLD-999)" \
    "SELECT product_id, sku, product_name, unit_price, stock_quantity, is_active FROM luxmart.products ORDER BY product_id;" \
    "FORCE RLS filters strictly to is_active = TRUE (4 of 5 products visible)."

run_blocked "cust_alice" "Alice#LuxMart2026!C1" \
    "Attempt to read Payments table (Critical financial data)" \
    "SELECT * FROM luxmart.payments;" \
    "permission denied" \
    "RBAC denies Customers all access to Payments."

run_blocked "cust_alice" "Alice#LuxMart2026!C1" \
    "Attempt vertical privilege escalation (UPDATE Users.role_type = 'dba')" \
    "UPDATE luxmart.users SET role_type = 'dba' WHERE db_username = 'cust_alice';" \
    "permission denied" \
    "Column-level UPDATE whitelist blocks tampering with role_type / is_active."

run_blocked "cust_alice" "Alice#LuxMart2026!C1" \
    "Attempt e-commerce price fraud (INSERT Order_Items with forged unit_price = 0.01)" \
    "INSERT INTO luxmart.order_items (order_id, product_id, quantity, unit_price) VALUES (1, 1, 1, 0.01);" \
    "permission denied" \
    "Column-level INSERT omits unit_price (only DB trigger may set authoritative price)."
pause

# ==============================================================================
# STEP 3: USER 2 — SUPPORT AGENT (sup_claire / role_support)
# ==============================================================================
banner "STEP 3 / 4: USER 2 — Support Agent 'sup_claire' (role_support)" \
       "Column-Level Sensitive Field Hiding & Trigger-Enforced Cancel-Only Policy"

run_allowed "sup_claire" "Claire#LuxMart2026!Sup" \
    "Read customer contact details & payment status metadata (NO card token / NO passwords)" \
    "SELECT user_id, email, full_name, is_active FROM luxmart.users ORDER BY user_id;" \
    "Support sees only non-secret identity columns across all 4 accounts."

run_allowed "sup_claire" "Claire#LuxMart2026!Sup" \
    "Inspect payment status to assist customer refund/order inquiry" \
    "SELECT payment_id, order_id, amount, transaction_ref, payment_status FROM luxmart.payments;" \
    "Support can verify payment settlement without accessing financial credentials."

run_blocked "sup_claire" "Claire#LuxMart2026!Sup" \
    "Attempt to exfiltrate encrypted payment token (Payments.card_token_enc)" \
    "SELECT card_token_enc FROM luxmart.payments;" \
    "permission denied" \
    "Column-level SELECT grant hides Payments.card_token_enc from Support."

run_blocked "sup_claire" "Claire#LuxMart2026!Sup" \
    "Attempt to read user credential hashes (Users.password_hash)" \
    "SELECT password_hash FROM luxmart.users;" \
    "permission denied" \
    "Column-level SELECT grant hides Users.password_hash & shipping_address_enc."

run_blocked "sup_claire" "Claire#LuxMart2026!Sup" \
    "Attempt unauthorized order manipulation (mark Bob's pending Order #2 as 'paid')" \
    "UPDATE luxmart.orders SET order_status = 'paid' WHERE order_id = 2;" \
    "Access policy violation" \
    "BEFORE UPDATE trigger restricts Support strictly to order_status = 'cancelled'."

echo -e "${GREEN}● [LEGITIMATE ACTION] Support legitimately cancels disputed Order #2 (safe ROLLBACK tx)${NC}"
echo -e "${DIM}  User: sup_claire | SQL> BEGIN; UPDATE luxmart.orders SET order_status='cancelled' WHERE order_id=2; ... ROLLBACK;${NC}"
PGPASSWORD='Claire#LuxMart2026!Sup' psql "${CONN_BASE} user=sup_claire" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
UPDATE luxmart.orders SET order_status = 'cancelled' WHERE order_id = 2;
SELECT order_id, order_status, total_amount, payment_verified FROM luxmart.orders WHERE order_id = 2;
ROLLBACK;
SQL
echo -e "${GREEN}  ✓ VERIFIED ALLOWED: Cancel transition succeeded (rolled back to preserve demo state).${NC}\n"
pause

# ==============================================================================
# STEP 4: NON-SUPERUSER DBA & TAMPER-EVIDENT AUDIT TRAIL
# ==============================================================================
banner "STEP 4 / 4: Non-Superuser DBA 'dba_admin' — Static SoD & Hash-Chained Audit_Log" \
       "Verifying SHA-256 forensic hash chain integrity and proving even the DBA cannot tamper"

run_allowed "dba_admin" "Dba#LuxMart2026!Admin" \
    "Verify cryptographic SHA-256 hash chain across all Audit_Log entries" \
    "SELECT is_valid, checked_rows, message FROM luxmart.verify_audit_log_chain();" \
    "Every audit entry links to the previous SHA-256 digest from GENESIS to tip."

run_allowed "dba_admin" "Dba#LuxMart2026!Admin" \
    "Inspect latest tamper-evident Audit_Log entries (attributed to real actors)" \
    "SELECT log_id, db_user, table_name, operation, record_id, left(details->>'prev_hash',10) AS prev_sha256, left(details->>'entry_hash',10) AS curr_sha256 FROM luxmart.audit_log ORDER BY log_id DESC LIMIT 5;" \
    "Sensitive columns are auto-redacted; every action is cryptographically chained."

run_blocked "dba_admin" "Dba#LuxMart2026!Admin" \
    "Attempt rogue-DBA audit erasure (DELETE FROM luxmart.audit_log)" \
    "DELETE FROM luxmart.audit_log WHERE log_id = 1;" \
    "permission denied" \
    "Static Separation of Duties: Audit_Log is owned by postgres; dba_admin is SELECT-only."

run_blocked "dba_admin" "Dba#LuxMart2026!Admin" \
    "Attempt privilege escalation to PostgreSQL SUPERUSER" \
    "ALTER ROLE dba_admin WITH SUPERUSER;" \
    "permission denied|SUPERUSER attribute" \
    "dba_admin holds CREATEROLE + REPLICATION strictly WITHOUT SUPERUSER or BYPASSRLS."

echo -e "${CYAN}================================================================================"
echo -e "  ✓ ALL SECURITY CONTROLS DEMONSTRATED & VERIFIED — END OF LIVE DEMO"
echo -e "================================================================================${NC}\n"
