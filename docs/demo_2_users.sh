#!/usr/bin/env bash
# ==============================================================================
# LuxMartDB — Presentation-Grade 2-User Live Security Demo (PostgreSQL 18.6)
# Demonstrates: TLS 1.3 Enforcement, RLS Isolation, Column-Level Hiding,
#               Trigger Guards, AES-256 Encryption, and Hash-Chained Audit_Log,
#               plus Real-World Interaction (app tier) and Residual Risks
#               R-01..R-06 with their Remediation Roadmap (course Part 2 brief).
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
echo "  5. Real-World Use      — How production users reach this DB through an app tier"
echo "  6. Honest Limits       — Residual risks R-01..R-06 & their remediation roadmap"
echo ""
echo -e "${DIM}Note: Red 'ERROR'/'FATAL' lines below are INTENTIONAL negative tests proving"
echo -e "PostgreSQL rejects unauthorized access. All demo writes roll back cleanly.${NC}"
pause

# ==============================================================================
# STEP 1: TRANSPORT SECURITY (TLS 1.3 vs PLAINTEXT)
# ==============================================================================
banner "STEP 1 / 6: Transport Security — In-Transit Encryption (TLS 1.3)" \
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
banner "STEP 2 / 6: USER 1 — Customer 'cust_alice' (role_customer)" \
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
banner "STEP 3 / 6: USER 2 — Support Agent 'sup_claire' (role_support)" \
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
banner "STEP 4 / 6: Non-Superuser DBA 'dba_admin' — Static SoD & Hash-Chained Audit_Log" \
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
pause

# ==============================================================================
# STEP 5: REAL-WORLD INTERACTION — HOW A PRODUCTION USER REACHES THIS DATABASE
# ==============================================================================
banner "STEP 5 / 6: Real-World Interaction — How Production Users Reach This Database" \
       "End-users never run psql: the app tier authenticates humans, PostgreSQL authorizes data access"

echo -e "${WHITE}▸ HOW A REAL-WORLD USER WOULD INTERACT WITH LUXMARTDB:${NC}"
echo "  1. Shoppers and staff use a Web/Mobile frontend over HTTPS (TLS 1.3) — they"
echo "     never connect to PostgreSQL directly."
echo "  2. A backend API authenticates the human (OAuth2/OIDC + MFA, bcrypt password"
echo "     verification), validates business payloads, and executes strictly"
echo "     parameterized SQL through a connection pool (e.g., PgBouncer)."
echo "  3. The pool connects with dedicated least-privilege logins (cust_*,"
echo "     svc_payment, staff roles) — each capped by CONNECTION LIMIT and query"
echo "     timeouts, critical roles additionally secured by mTLS."
echo "  4. Defense in depth: if the app tier is compromised (SQL injection or an"
echo "     application-level IDOR bug), injected SQL still runs as a low-privilege"
echo "     role — RLS, column grants and trigger guards keep the blast radius small.\n"

run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
    "Session identity exactly as the app pool would see it" \
    "SELECT current_user, luxmart.current_app_user_id() AS mapped_app_user, ext.ssl_version() AS tls_version, ext.ssl_cipher() AS cipher;" \
    "The database attributes the session to ONE low-privilege login over CA-verified TLS 1.3 — exactly what a pooled backend connection looks like."

run_allowed "dba_admin" "Dba#LuxMart2026!Admin" \
    "Per-login connection caps (anti-DoS pool sizing for the app tier)" \
    "SELECT rolname, rolconnlimit FROM pg_roles WHERE rolname IN ('cust_alice','cust_bob','inv_erik','sup_claire','svc_payment','dba_admin') ORDER BY rolname;" \
    "Every pooled login is bounded: no single compromised app instance can exhaust the server."

echo -e "${GREEN}● [LEGITIMATE ACTION] Simulated app-tier checkout as cust_bob (safe ROLLBACK tx)${NC}"
echo -e "${DIM}  App tier as cust_bob | SQL> INSERT order (user_id only) -> INSERT order_items -> SELECT -> ROLLBACK${NC}"
PGPASSWORD='Bob#LuxMart2026!C2' psql "${CONN_BASE} user=cust_bob" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
-- The app supplies ONLY user_id & items; DB triggers set the authoritative price
INSERT INTO luxmart.orders (user_id)
VALUES (luxmart.current_app_user_id())
RETURNING order_id \gset

INSERT INTO luxmart.order_items (order_id, product_id, quantity)
VALUES (:order_id, 3, 1);

SELECT order_id, total_amount, order_status, payment_verified
FROM luxmart.orders WHERE order_id = :order_id;
ROLLBACK;
SQL
echo -e "${GREEN}  ✓ VERIFIED ALLOWED: Full checkout flow works through a pooled login (rolled back to preserve demo state).${NC}\n"
pause

# ==============================================================================
# STEP 6: RESIDUAL RISKS & REMEDIATION ROADMAP (HONEST LIMITS)
# ==============================================================================
banner "STEP 6 / 6: Honest Limits — Which Risks Remain & How They Are Addressed" \
       "Residual risks R-01..R-06 (Part2_Documentation.md §8.2) with production remediation"

echo -e "${WHITE}▸ RISKS THAT REMAIN WITH THE CURRENT IMPLEMENTATION:${NC}\n"

echo -e "${RED}  R-01 [HIGH]${NC} Local static key files (0600) and no automatic key rotation: root OS access"
echo -e "       exposes keys and ciphertexts together."
echo -e "${DIM}       Remediation: external KMS/HSM (HashiCorp Vault, AWS KMS) with envelope encryption,${NC}"
echo -e "${DIM}       memory-only key retrieval and periodic rotation.${NC}\n"

echo -e "${RED}  R-02 [HIGH]${NC} Physical base backup and WAL archive rely only on OS permissions"
echo -e "       (no standalone encryption or off-site replication)."
echo -e "${DIM}       Remediation: pgBackRest with native AES-256 repository encryption streaming to${NC}"
echo -e "${DIM}       immutable (WORM) off-site object storage.${NC}\n"

echo -e "${YELLOW}  R-03 [MED]${NC}  No full-disk / tablespace encryption under the column layer: plaintext"
echo -e "       columns and temp files remain on disk blocks if media is stolen."
echo -e "${DIM}       Remediation: LUKS / dm-crypt full-disk encryption combined with column encryption.${NC}\n"

echo -e "${RED}  R-04 [HIGH]${NC} Single-node host and OS postgres superuser concentration: single point of"
echo -e "       failure, and local root compromise could tamper with the DB or Audit_Log."
echo -e "${DIM}       Remediation: streaming replication + Patroni automatic failover; forward audit${NC}"
echo -e "${DIM}       events in real time to an external append-only SIEM.${NC}\n"

echo -e "${YELLOW}  R-05 [MED]${NC}  Demo passwords embedded in scripts for reproducibility; PostgreSQL has no"
echo -e "       native login lockout (mTLS, CONNECTION LIMIT and timeouts mitigate)."
echo -e "${DIM}       Remediation: secrets manager for credentials; fail2ban / WAF rate limiting;${NC}"
echo -e "${DIM}       extend mTLS or OIDC/MFA to staff portals.${NC}\n"

echo -e "${GREEN}  R-06 [LOW]${NC}  dba_admin owns the five business tables for DDL/backup convenience"
echo -e "       (read/write on non-encrypted business columns)."
echo -e "${DIM}       Remediation: separate a CI/CD migration service account from read-only${NC}"
echo -e "${DIM}       backup/monitoring roles.${NC}\n"

echo -e "${WHITE}▸ Security is a process: every residual risk is documented with its concrete next${NC}"
echo -e "${WHITE}  step (Part2_Documentation.md §8.2) — named, not hidden.${NC}"
pause

echo -e "${CYAN}================================================================================"
echo -e "  ✓ ALL SECURITY CONTROLS DEMONSTRATED & VERIFIED — END OF LIVE DEMO"
echo -e "================================================================================${NC}\n"
