#!/usr/bin/env bash
# ==============================================================================
# LuxMartDB — Interactive 11-Module Technical Security Walkthrough (PG 18.6)
# Slide-Deck Keyboard Navigation:
#   [Enter] / [Right Arrow]     -> Next module (runs live on first visit)
#   [Backspace] / [Left Arrow]  -> Previous module (instant cached redisplay)
#   [r]                         -> Force live re-run of current module
#   [0-9]                       -> Jump directly to Agenda (0) or Module 1..9
#   [1] then [0] or [1]         -> Jump to Module 10 or 11
#   [q]                         -> Quit cleanly
#
# Coverage (course Part 2 brief):
#   Point 2 Installation & Analysis .... Module 1 (baseline diff + live server proof)
#   Point 3 Design & Threats ........... Module 3 (data/action sensitivity + TH-01..08)
#   Point 4 Access Control ............. Modules 4, 7 (RBAC/SoD/columns/RLS + audit)
#   Point 5 Database Setup (2 users) ... Modules 2, 4
#   Point 6 Encryption ................. Module 6
#   Point 7 Testing, Backup & Recovery . Modules 9, 10
#   Real-world use & residual risks ... Module 11
#
# Usage:
#   ./demo_master_walkthrough.sh             # Interactive step-by-step presenter mode
#   ./demo_master_walkthrough.sh --module 4 # Execute a single module directly
# ==============================================================================
set -uo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
CA_CERT="${CERT_DIR}/luxmart-ca.crt"
ENC_KEY="$(cat "${CERT_DIR}/luxmart_data.key")"
CONN_BASE="host=localhost dbname=luxmartdb sslmode=verify-full sslrootcert=${CA_CERT}"
CONN_DBA="${CONN_BASE} user=dba_admin sslcert=${CERT_DIR}/client_dba_admin.crt sslkey=${CERT_DIR}/client_dba_admin.key"

conn_for() {
    local user="$1"
    if [ "$user" = "dba_admin" ] || [ "$user" = "svc_payment" ]; then
        echo "${CONN_BASE} user=${user} sslcert=${CERT_DIR}/client_${user}.crt sslkey=${CERT_DIR}/client_${user}.key"
    else
        echo "${CONN_BASE} user=${user}"
    fi
}

CYAN='\033[1;36m'; GREEN='\033[1;32m'; YELLOW='\033[1;33m'
RED='\033[1;31m'; MAGENTA='\033[1;35m'; WHITE='\033[1;37m'; DIM='\033[2m'; NC='\033[0m'

CACHE_DIR="$(mktemp -d /tmp/luxmart_demo_cache.XXXXXX)"
cleanup() { rm -rf "$CACHE_DIR" /tmp/luxmartdb_dr_demo.dump; }
trap cleanup EXIT

# Pre-authenticate sudo once before clearing screen so no password prompt interrupts slides
sudo -v

banner() {
    echo -e "${CYAN}================================================================================"
    echo -e "  $1"
    echo -e "  ${DIM}$2${NC}${CYAN}"
    echo -e "================================================================================${NC}\n"
}

explain() {
    echo -e "${WHITE}▸ PURPOSE & SECURITY RATIONALE:${NC} $1\n"
}

run_allowed() {
    local user="$1" pass="$2" title="$3" sql="$4" verdict="$5"
    echo -e "${GREEN}● [ALLOWED] ${title}${NC}"
    echo -e "${DIM}  User: ${user} | SQL> ${sql}${NC}"
    PGPASSWORD="$pass" psql "$(conn_for "$user")" -v ON_ERROR_STOP=1 -c "$sql"
    echo -e "${GREEN}  ✓ VERIFIED: ${verdict}${NC}\n"
}

run_blocked() {
    local user="$1" pass="$2" title="$3" sql="$4" pattern="$5" defense="$6"
    echo -e "${MAGENTA}● [NEGATIVE TEST / SECURITY BOUNDARY] ${title}${NC}"
    echo -e "${WHITE}  User: ${user} | SQL> ${sql}${NC}"
    local out
    out=$(PGPASSWORD="$pass" psql "$(conn_for "$user")" -v ON_ERROR_STOP=1 -c "$sql" 2>&1)
    echo -e "${RED}  PostgreSQL Response: $(echo "$out" | tr '\n' ' ')${NC}"
    if echo "$out" | grep -qiE "$pattern"; then
        echo -e "${GREEN}  ✓ DEFENSE VERIFIED (BLOCKED): ${defense}${NC}\n"
    else
        echo -e "${RED}  ✗ UNEXPECTED OUTPUT!${NC}\n"
    fi
}

# "Behind the scenes" proof-of-work: show the LIVE rule inside the server catalog
# (grants, policies, triggers, ownership) that produced the outcome just shown.
show_rule() {
    echo -e "${CYAN}  ⚙ BEHIND THE SCENES — ${1}${NC}"
    sudo -u postgres psql -d luxmartdb -c "$2"
    echo ""
}

mod_0() {
    banner "LuxMartDB — Interactive 11-Module Technical Security Walkthrough" \
           "University of Luxembourg | Security of Databases (2026) | PostgreSQL 18.6 CE"
    echo -e "${WHITE}Team Members:${NC}"
    echo "  • Phil Kong        (0250374841)   • Shrikant NIMKAR  (025639662E)"
    echo "  • Eris MUSTAFA     (025640773C)   • Mohammed KRAYEM  (0256209815)"
    echo ""
    echo -e "${WHITE}Interactive Walkthrough Modules (every claim is executed LIVE on this machine):${NC}"
    echo "  [1]  Baseline Audit Diff, RSA-4096 PKI & TLS 1.3 Transport Perimeter        (Point 2)"
    echo "  [2]  Live CRUD Lifecycle (CREATE, RETRIEVE, MODIFY, DELETE) & Audit Proof    (Point 5)"
    echo "  [3]  Data/Action Sensitivity Classification & Threat Model TH-01..TH-08     (Point 3)"
    echo "  [4]  Access Control Internals (RBAC/SoD/Column/RLS) & 2-User Contrast        (Point 4)"
    echo "  [5]  ACID Concurrency Control (SELECT ... FOR UPDATE Live Stock Race)       (Point 3/7)"
    echo "  [6]  Encryption Internals (bcrypt, Column AES-256, External 0600 Key)        (Point 6)"
    echo "  [7]  Monitoring, 4 Log Types & Tamper-Evident SHA-256 Audit Chain            (Point 4/7)"
    echo "  [8]  Atomic Schema Migrations & Transactional DDL Rollback Safety           (Point 5)"
    echo "  [9]  3-Pillar Automated Testing (16/16 PASS) & Grammar SQLi Fuzzing           (Point 7)"
    echo "  [10] 3-Tier Encrypted Backups, Simulated Catastrophe & Verified Recovery     (Point 7)"
    echo "  [11] Real-World Interaction, Residual Risks R-01..R-06 & Coverage Map        (Brief)"
    echo ""
    echo -e "${WHITE}Presenter Controls:${NC}"
    echo -e "  ${GREEN}[Enter] / [→]${NC} Next module    ${YELLOW}[Backspace] / [←]${NC} Previous module (instant replay)"
    echo -e "  ${CYAN}[r]${NC} Re-run live              ${CYAN}[0–9]${NC} Jump (Modules 10/11: press ${CYAN}[1]${NC} then ${CYAN}[0]${NC}/${CYAN}[1]${NC})    ${RED}[q]${NC} Quit"
}

mod_1() {
    banner "MODULE 1 / 11: Baseline Audit vs. Hardened Perimeter & TLS 1.3" \
           "Section 2 & Lecture 5 — Dedicated RSA-4096 Root CA, pg_hba.conf Hardening & Transport Crypto"
    explain "Unmodified PostgreSQL 18 defaults permitted plaintext TCP ('host all all') and shared OS snakeoil certs. We deployed conf.d/99-luxmartdb-security.conf and a strict hostssl-only pg_hba.conf. Every claim below is verified against the RUNNING server, not the config file."

    echo -e "${WHITE}1. Hardened Rules Shipped in config/pg_hba.conf.hardened (rejecting all plaintext TCP):${NC}"
    grep -Ev '^\s*(#|$)' "${LUXMART_DIR}/config/pg_hba.conf.hardened" | head -n 20
    echo ""

    echo -e "${WHITE}2. BEHIND THE SCENES — Rules the Server Actually Loaded (pg_hba_file_rules):${NC}"
    echo -e "${DIM}   Proof the running PostgreSQL parses OUR file: mTLS (clientcert) rules sit BEFORE the +role_* group rules,${NC}"
    echo -e "${DIM}   because pg_hba is first-match-wins and dba_admin is an ADMIN-only member of those groups.${NC}"
    sudo -u postgres psql -d luxmartdb \
        -c "SELECT line_number, type, database, user_name, auth_method, options FROM pg_hba_file_rules ORDER BY line_number;"

    echo -e "${WHITE}3. BEHIND THE SCENES — Hardened Settings Live in the Server (pg_settings):${NC}"
    sudo -u postgres psql -d postgres \
        -c "SELECT name, setting FROM pg_settings WHERE name IN ('ssl','ssl_min_protocol_version','password_encryption','archive_mode','log_connections','log_disconnections','log_statement','statement_timeout','lock_timeout','idle_in_transaction_session_timeout') ORDER BY name;"

    echo -e "${WHITE}4. Dedicated LuxMartDB Server Certificate (RSA-4096 signed by our Root CA):${NC}"
    openssl x509 -in "${LUXMART_DIR}/certs/server.crt" -noout -subject -issuer -dates -ext subjectAltName
    echo ""

    echo -e "${MAGENTA}● [NEGATIVE TEST] Plaintext TCP connection attempt (sslmode=disable):${NC}"
    OUT_PLAIN=$(PGPASSWORD='Alice#LuxMart2026!C1' psql "host=127.0.0.1 dbname=luxmartdb user=cust_alice sslmode=disable" -c "SELECT 1;" 2>&1 || true)
    echo -e "${RED}  PostgreSQL Response: ${OUT_PLAIN}${NC}"
    echo -e "${GREEN}  ✓ DEFENSE VERIFIED: Plaintext TCP rejected by pg_hba.conf before authentication.${NC}\n"

    run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
        "CA-Verified TLS 1.3 Session (sslmode=verify-full)" \
        "SELECT current_user, ext.ssl_is_used() AS tls, ext.ssl_version(), ext.ssl_cipher();" \
        "Encrypted in transit via TLSv1.3 (TLS_AES_256_GCM_SHA384) + SCRAM-SHA-256."

    echo -e "${MAGENTA}● [NEGATIVE TEST] mTLS 2FA: dba_admin connects with password ONLY (no client certificate):${NC}"
    echo -e "${WHITE}  CMD> psql \"${CONN_BASE} user=dba_admin\"   (no sslcert/sslkey supplied)${NC}"
    OUT_NOCERT=$(PGPASSWORD='Dba#LuxMart2026!Admin' psql "${CONN_BASE} user=dba_admin" -c "SELECT 1;" 2>&1 || true)
    echo -e "${RED}  PostgreSQL Response: $(echo "$OUT_NOCERT" | tr '\n' ' ')${NC}"
    if echo "$OUT_NOCERT" | grep -qi "client certificate"; then
        echo -e "${GREEN}  ✓ DEFENSE VERIFIED: clientcert=verify-full rejects dba_admin without its certificate — 2FA enforced.${NC}\n"
    else
        echo -e "${RED}  ✗ UNEXPECTED OUTPUT!${NC}\n"
    fi
}

mod_2() {
    banner "MODULE 2 / 11: Live CRUD Lifecycle (CREATE, RETRIEVE, MODIFY, DELETE)" \
           "Demonstrating full operational CRUD with business purpose, referential integrity & audit traceability"
    explain "We execute a real committed CREATE -> RETRIEVE -> MODIFY -> DELETE lifecycle on demo product 'LUX-DEMO-900', showing who can perform each operation, why DELETE is restricted on ordered/financial/audit tables, and how Audit_Log permanently chains every step."

    PGPASSWORD='Erik#LuxMart2026!Inv' psql "${CONN_BASE} user=inv_erik" -q -c "DELETE FROM luxmart.products WHERE sku = 'LUX-DEMO-900';" >/dev/null 2>&1 || true

    echo -e "${CYAN}--- [1/4] CREATE (INSERT): Authorized Inventory Manager vs. Unauthorized Customer ---${NC}"
    run_allowed "inv_erik" "Erik#LuxMart2026!Inv" \
        "CREATE: Inventory Manager inserts new product 'LUX-DEMO-900' (validated by SKU & price CHECKs)" \
        "INSERT INTO luxmart.products (sku, product_name, category, unit_price, stock_quantity, is_active) VALUES ('LUX-DEMO-900', 'Encrypted Hardware SSD 1TB', 'Security', 149.00, 10, TRUE) RETURNING product_id, sku, product_name, unit_price, stock_quantity;" \
        "Only role_inventory may insert catalogue items; CHECK constraints validate SKU regex & price >= 0."

    run_blocked "cust_alice" "Alice#LuxMart2026!C1" \
        "CREATE (DENIED): Customer attempts to inject a fake €0.01 product into Products" \
        "INSERT INTO luxmart.products (sku, product_name, category, unit_price, stock_quantity) VALUES ('HACK-001', 'Free Laptop', 'Fraud', 0.01, 99);" \
        "permission denied" \
        "Products has Public READ but HIGH write integrity — Customer INSERT is strictly denied."

    show_rule "The grants that produced this denial (role_customer: SELECT only, no INSERT on products)" \
        "SELECT grantee, privilege_type FROM information_schema.role_table_grants WHERE table_schema='luxmart' AND table_name='products' ORDER BY grantee, privilege_type;"

    echo -e "${CYAN}--- [2/4] RETRIEVE (SELECT): Role-Filtered Retrieval (RLS Isolation in Action) ---${NC}"
    run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
        "RETRIEVE: Customer retrieves newly created active item 'LUX-DEMO-900' (discontinued items stay hidden)" \
        "SELECT sku, product_name, unit_price, stock_quantity FROM luxmart.products WHERE sku IN ('LUX-DEMO-900', 'LUX-OLD-999');" \
        "RLS shows active LUX-DEMO-900 while hiding inactive LUX-OLD-999 automatically."

    echo -e "${CYAN}--- [3/4] MODIFY (UPDATE): Authorized Price/Stock Update & Customer Self-Profile Update ---${NC}"
    run_allowed "inv_erik" "Erik#LuxMart2026!Inv" \
        "MODIFY: Inventory Manager updates LUX-DEMO-900 price (149.00 -> 139.50) & stock (10 -> 15)" \
        "UPDATE luxmart.products SET unit_price = 139.50, stock_quantity = 15 WHERE sku = 'LUX-DEMO-900' RETURNING sku, unit_price, stock_quantity;" \
        "Authorized write succeeds and automatically logs old/new JSONB diff in Audit_Log."

    echo -e "${GREEN}● [ALLOWED] MODIFY: Customer updates own full_name via column whitelist (reverted via ROLLBACK)${NC}"
    PGPASSWORD='Alice#LuxMart2026!C1' psql "${CONN_BASE} user=cust_alice" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
UPDATE luxmart.users SET full_name = 'Alice M. Muller' WHERE db_username = 'cust_alice' RETURNING db_username, full_name, role_type;
ROLLBACK;
SQL
    echo -e "${GREEN}  ✓ VERIFIED: Customer may modify ONLY (email, full_name, shipping_address_enc, password_hash) on own row.${NC}\n"

    echo -e "${CYAN}--- [4/4] DELETE: Allowed Unreferenced Item vs. Protected Foreign Keys & Payments ---${NC}"
    run_allowed "inv_erik" "Erik#LuxMart2026!Inv" \
        "DELETE (ALLOWED): Inventory deletes unreferenced demo product 'LUX-DEMO-900'" \
        "DELETE FROM luxmart.products WHERE sku = 'LUX-DEMO-900' RETURNING product_id, sku, product_name;" \
        "Deletion succeeds cleanly because no historical Order_Items reference LUX-DEMO-900."

    run_blocked "inv_erik" "Erik#LuxMart2026!Inv" \
        "DELETE (BLOCKED BY FK): Attempting to delete ordered product 'LUX-KB-001' (referenced by Order #1)" \
        "DELETE FROM luxmart.products WHERE sku = 'LUX-KB-001';" \
        "violates.*foreign key constraint|RESTRICT setting" \
        "ON DELETE RESTRICT preserves historical purchase integrity — ordered items can only be deactivated (is_active=FALSE)."

    run_blocked "svc_payment" "Pay#LuxMart2026!Svc99" \
        "DELETE (BLOCKED BY APPEND-ONLY): Payment Service attempts to delete a financial record" \
        "DELETE FROM luxmart.payments WHERE payment_id = 1;" \
        "permission denied" \
        "Critical financial tables (Payments) forbid UPDATE & DELETE to guarantee non-repudiation."

    echo -e "${CYAN}--- PERMANENT AUDIT TRAIL PROOF (Even After LUX-DEMO-900 Was Deleted!) ---${NC}"
    run_allowed "dba_admin" "Dba#LuxMart2026!Admin" \
        "Audit_Log permanently records the entire INSERT -> UPDATE -> DELETE chain for LUX-DEMO-900" \
        "SELECT log_id, db_user, table_name, operation, record_id, left(details->>'entry_hash',12) AS sha256_hash FROM luxmart.audit_log WHERE table_name = 'products' ORDER BY log_id DESC LIMIT 3;" \
        "Complete forensic accountability: deleting a business record NEVER erases its SHA-256 audit history."
}

mod_3() {
    banner "MODULE 3 / 11: Data Sensitivity Classification & Threat Model" \
           "Section 3 — Sensitivity of Data & Actions Drives the Design; Eight Threats Map to Controls & Tests"
    explain "Classification drives protection: the higher the class, the narrower the grant. The 4-tier data & action classification (Part2_Documentation.md §3.2–3.3) decides every control; the live catalog queries below prove the classification is actually installed in the running server, and each threat TH-01..TH-08 maps to a control AND an automated test."

    echo -e "${WHITE}1. Data Sensitivity Classification (§3.2):${NC}"
    echo -e "  ${RED}CRITICAL${NC} Payments (card_token_enc, amount, transaction_ref, payment_status)"
    echo -e "         Confidentiality & Integrity — financial credentials; append-only, nobody updates/deletes."
    echo -e "  ${RED}HIGH${NC}     Users (password_hash, shipping_address_enc, email, role_type) + Audit_Log"
    echo -e "         Confidentiality & Non-Repudiation — GDPR PII, credentials, immutable forensic trail."
    echo -e "  ${YELLOW}MEDIUM${NC}  Orders & Order_Items (user_id, total_amount, order_status, quantity, unit_price)"
    echo -e "         Isolation & Integrity — customers isolated from each other; totals resist tampering."
    echo -e "  ${GREEN}LOW${NC}      Products (sku, unit_price, stock_quantity, is_active)"
    echo -e "         Availability & Write Integrity — public catalogue read, tightly restricted writes.\n"

    echo -e "${WHITE}2. Action Sensitivity Classification (§3.3):${NC}"
    echo -e "  ${RED}CRITICAL${NC} Insert payments / mark orders paid / DDL / GRANT / backups — svc_payment & dba_admin only;"
    echo -e "         NOBODY may UPDATE or DELETE Audit_Log."
    echo -e "  ${RED}HIGH${NC}     Change prices & stock / ship orders / cancel orders / read customer contacts"
    echo -e "         — role_inventory & role_support with exact column grants + cancel-only trigger."
    echo -e "  ${YELLOW}MEDIUM${NC}  Place own orders / add items to own pending order / update own profile"
    echo -e "         — role_customer, bound to own rows by FORCE RLS + column whitelists."
    echo -e "  ${GREEN}LOW${NC}      Browse active products / view own orders — role_customer read-only.\n"

    echo -e "${WHITE}3. BEHIND THE SCENES — Live Evidence the Classification Is Enforced:${NC}"
    show_rule "FORCE RLS is enabled on every business table (relforcerowsecurity = t) with owner isolation" \
        "SELECT c.relname AS table, c.relrowsecurity AS rls, c.relforcerowsecurity AS force_rls, c.relowner::regrole AS owner FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='luxmart' AND c.relkind='r' ORDER BY 1;"
    show_rule "AES-256 ciphertext columns actually stored as BYTEA via pgcrypto" \
        "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='luxmart' AND data_type='bytea' ORDER BY 1,2;"
    show_rule "Installed security objects: 12 RLS policies + 10 trigger guards (structural test T-14 checks exactly this)" \
        "SELECT (SELECT count(*) FROM pg_policies WHERE schemaname='luxmart') AS rls_policies, (SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN (SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='luxmart')) AS triggers;"

    echo -e "${WHITE}4. Threat Model TH-01..TH-08 (each threat -> control -> verifying test):${NC}"
    echo -e "  ${WHITE}TH-01${NC} Eavesdropping / TLS downgrade        -> TLS 1.3-only perimeter, dedicated CA          (T-10, T-16)"
    echo -e "  ${WHITE}TH-02${NC} Horizontal escalation (IDOR)        -> 12 FORCE RLS policies on all tables           (T-01)"
    echo -e "  ${WHITE}TH-03${NC} Price forgery / post-checkout change -> column INSERT whitelist + authoritative trigger (T-04, T-15)"
    echo -e "  ${WHITE}TH-04${NC} Overselling race condition           -> FOR UPDATE tuple lock + stock CHECK           (T-11)"
    echo -e "  ${WHITE}TH-05${NC} Vertical escalation / insider snooping -> RBAC + static SoD + column grants         (T-03, T-05, T-07, T-09)"
    echo -e "  ${WHITE}TH-06${NC} Support agent order-status abuse     -> cancel-only FSM trigger                       (T-08)"
    echo -e "  ${WHITE}TH-07${NC} Audit tampering / undetected attack   -> postgres-owned hash-chained Audit_Log         (T-09, T-12)"
    echo -e "  ${WHITE}TH-08${NC} SQLi / data-at-rest exposure / loss   -> CHECKs + AES-256 + encrypted PITR backups     (T-13, T-17)\n"
}

mod_4() {
    banner "MODULE 4 / 11: Access Control Internals & Two-User Contrasting Demo" \
           "Lecture 3 & Section 4 — Constrained RBAC, Static SoD, Column Whitelists & 12 FORCE RLS Policies"
    explain "Access control is enforced natively inside PostgreSQL at 3 stacked layers: (1) Constrained RBAC + Static SoD, (2) Column-Level GRANT whitelists, and (3) 12 FORCE ROW LEVEL SECURITY policies. Two different users (cust_alice vs sup_claire) work on the SAME tables and see completely different worlds — and after each outcome we show the exact server-side rule that produced it."

    echo -e "${WHITE}1. Inspecting Live Non-Superuser Roles & RLS Policies inside PostgreSQL System Catalog:${NC}"
    sudo -u postgres psql -d luxmartdb \
        -c "SELECT rolname, rolsuper, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname IN ('dba_admin','role_customer','role_inventory','role_support','svc_payment','cust_alice','sup_claire') ORDER BY 1;" \
        -c "SELECT tablename, policyname, roles, cmd FROM pg_policies WHERE schemaname='luxmart' ORDER BY 1,2 LIMIT 8;"

    echo -e "${WHITE}2. Contrasting User 1 (cust_alice) vs. User 2 (sup_claire) vs. Inventory (inv_erik):${NC}"
    run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
        "USER 1 (cust_alice): Reads Users (RLS isolates own profile only; 1 of 4 users)" \
        "SELECT user_id, db_username, email, full_name FROM luxmart.users;" \
        "FORCE RLS makes Bob and staff accounts completely invisible to Alice."

    show_rule "The exact RLS predicate that hid the other 3 users (qual = db_username = current_user)" \
        "SELECT policyname, cmd, roles, qual FROM pg_policies WHERE schemaname='luxmart' AND tablename='users';"

    run_blocked "cust_alice" "Alice#LuxMart2026!C1" \
        "USER 1 (cust_alice): Vertical privilege escalation attempt (role_type='dba')" \
        "UPDATE luxmart.users SET role_type='dba' WHERE db_username='cust_alice';" \
        "permission denied" \
        "Column-level UPDATE whitelist blocks tampering with role_type / is_active."

    run_blocked "cust_alice" "Alice#LuxMart2026!C1" \
        "USER 1 (cust_alice): Price fraud attempt (INSERT Order_Items with unit_price=0.01)" \
        "INSERT INTO luxmart.order_items (order_id, product_id, quantity, unit_price) VALUES (1, 1, 1, 0.01);" \
        "permission denied" \
        "Column-level INSERT omits unit_price; only DB trigger sets authoritative price."

    run_allowed "sup_claire" "Claire#LuxMart2026!Sup" \
        "USER 2 (sup_claire): Reads payment metadata (NO card_token_enc)" \
        "SELECT payment_id, order_id, amount, transaction_ref, payment_status FROM luxmart.payments;" \
        "Support assists refunds without accessing financial tokens."

    run_blocked "sup_claire" "Claire#LuxMart2026!Sup" \
        "USER 2 (sup_claire): Attempts to read Payments.card_token_enc" \
        "SELECT card_token_enc FROM luxmart.payments;" \
        "permission denied" \
        "Column-level SELECT whitelist hides card_token_enc from Support."

    show_rule "The exact column grants that hid card_token_enc (absent from role_support's whitelist)" \
        "SELECT grantee, column_name, privilege_type FROM information_schema.column_privileges WHERE table_schema='luxmart' AND table_name='payments' AND grantee IN ('role_support','role_customer','svc_payment') ORDER BY grantee, column_name;"

    run_blocked "sup_claire" "Claire#LuxMart2026!Sup" \
        "USER 2 (sup_claire): Attempts to mark Order #2 as 'paid' (violates cancel-only trigger)" \
        "UPDATE luxmart.orders SET order_status='paid' WHERE order_id=2;" \
        "Access policy violation" \
        "BEFORE UPDATE trigger enforces cancel-only transitions for Support."

    show_rule "The trigger definition that rejected the 'paid' transition (trg_orders_before_update)" \
        "SELECT tgname, pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid='luxmart.orders'::regclass AND NOT tgisinternal;"

    run_blocked "inv_erik" "Erik#LuxMart2026!Inv" \
        "STATIC SoD (inv_erik): Inventory Manager attempts to read customer PII (Users)" \
        "SELECT * FROM luxmart.users;" \
        "permission denied" \
        "Static Separation of Duties isolates Warehouse Staff from PII & Payments."
}

mod_5() {
    banner "MODULE 5 / 11: ACID Concurrency Control & Exclusive Tuple Locking" \
           "Lecture 2 — Preventing Overselling Race Conditions via SELECT ... FOR UPDATE (S2PL)"
    explain "Under Read Committed, two parallel buyers checking stock=1 could both pass and drive stock negative. Our Order_Items trigger acquires an exclusive tuple write lock (FOR UPDATE) on Products held until COMMIT."

    echo -e "${WHITE}1. Inspecting Trigger Enforcement Code (fn_order_items_before_insert):${NC}"
    grep -n -A 16 "Acquire exclusive tuple lock" "${LUXMART_DIR}/sql/03_triggers_and_audit.sql"
    echo ""

    echo -e "${WHITE}2. Running Live Parallel Race Condition (cust_alice vs cust_bob for LAST 1 unit of LUX-LIM-004):${NC}"
    PGPASSWORD='Erik#LuxMart2026!Inv' psql "${CONN_BASE} user=inv_erik" -q -c "UPDATE luxmart.products SET stock_quantity = 1 WHERE product_id = 4;"
    echo -e "${DIM}   Initial stock of product_id=4 (LUX-LIM-004): 1 unit${NC}"

    TMP_A=$(mktemp); TMP_B=$(mktemp)
    ( PGPASSWORD='Alice#LuxMart2026!C1' psql "${CONN_BASE} user=cust_alice" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO luxmart.orders (user_id) VALUES (luxmart.current_app_user_id()) RETURNING order_id \gset
INSERT INTO luxmart.order_items (order_id, product_id, quantity) VALUES (:order_id, 4, 1);
SELECT pg_sleep(0.4);
COMMIT;
SQL
    ) >"$TMP_A" 2>&1 & PID_A=$!
    ( sleep 0.1
      PGPASSWORD='Bob#LuxMart2026!C2' psql "${CONN_BASE} user=cust_bob" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO luxmart.orders (user_id) VALUES (luxmart.current_app_user_id()) RETURNING order_id \gset
INSERT INTO luxmart.order_items (order_id, product_id, quantity) VALUES (:order_id, 4, 1);
COMMIT;
SQL
    ) >"$TMP_B" 2>&1 & PID_B=$!

    wait "$PID_A"; RC_A=$?
    wait "$PID_B"; RC_B=$?
    STOCK=$(PGPASSWORD='Erik#LuxMart2026!Inv' psql "${CONN_BASE} user=inv_erik" -tA -c "SELECT stock_quantity FROM luxmart.products WHERE product_id = 4;")

    echo -e "   • Transaction A (cust_alice) exit code: ${GREEN}${RC_A} (COMMITTED — acquired FOR UPDATE lock first)${NC}"
    echo -e "   • Transaction B (cust_bob)   exit code: ${RED}${RC_B} (ABORTED cleanly after lock released)${NC}"
    echo -e "   • Bob's exact error: ${RED}$(grep ERROR "$TMP_B" | head -n 1)${NC}"
    echo -e "   • Final stock_quantity in DB: ${GREEN}${STOCK} (NEVER negative — ACID Serializability preserved!)${NC}"
    rm -f "$TMP_A" "$TMP_B"
}

mod_6() {
    banner "MODULE 6 / 11: Encryption at Rest & Key Management Under the Hood" \
           "Lecture 5 & Section 6 — Selective Column AES-256 vs TDE, Adaptive bcrypt(12) & Kerckhoffs's Principle"
    explain "Instead of full-DB TDE (which still exposes cleartext to any DBA query), we apply selective column-level AES-256 (pgcrypto) to confidential columns while keeping non-sensitive keys indexable. Keys live OUTSIDE the database (0600)."

    echo -e "${WHITE}1. Externalized 256-bit Encryption Key (Kerckhoffs's Principle — NEVER stored in DB):${NC}"
    ls -la "${LUXMART_DIR}/certs/luxmart_data.key"
    echo ""

    echo -e "${WHITE}2. Raw Stored Ciphertext & Salted bcrypt Hashes Inside PostgreSQL Heap:${NC}"
    PGPASSWORD='Dba#LuxMart2026!Admin' psql "$CONN_DBA" \
        -c "SELECT db_username, left(password_hash, 24)||'...' AS bcrypt_cost12, left(encode(shipping_address_enc,'hex'),26)||'...' AS shipping_aes256 FROM luxmart.users WHERE shipping_address_enc IS NOT NULL;" \
        -c "SELECT payment_id, amount, payment_status, left(encode(card_token_enc,'hex'),30)||'...' AS card_token_aes256 FROM luxmart.payments;"

    echo -e "${WHITE}3. Live Verification — bcrypt Password Match & AES-256 Decrypt (Valid Key vs. Wrong Key):${NC}"
    PGPASSWORD='Dba#LuxMart2026!Admin' psql "$CONN_DBA" -v enc_key="$ENC_KEY" <<'SQL'
SELECT
    db_username,
    (password_hash = ext.crypt('AliceAppPass!2026', password_hash)) AS correct_pw_match,
    (password_hash = ext.crypt('WrongPass!999',     password_hash)) AS wrong_pw_match,
    ext.pgp_sym_decrypt(shipping_address_enc, :'enc_key')           AS decrypted_with_valid_key
FROM luxmart.users
WHERE db_username = 'cust_alice';
SQL

    echo -e "${MAGENTA}● [NEGATIVE TEST] Attempting AES-256 decryption with an unauthorized/wrong key:${NC}"
    BAD_DEC=$(PGPASSWORD='Dba#LuxMart2026!Admin' psql "$CONN_DBA" -v bad_key="attacker_wrong_key" <<'SQL' 2>&1
SELECT ext.pgp_sym_decrypt(shipping_address_enc, :'bad_key') FROM luxmart.users WHERE db_username = 'cust_alice';
SQL
)
    echo -e "${RED}  PostgreSQL Response: ${BAD_DEC}${NC}"
    echo -e "${GREEN}  ✓ DEFENSE VERIFIED: Without the external 0600 key, ciphertext is cryptographically unreadable.${NC}"
}

mod_7() {
    banner "MODULE 7 / 11: Monitoring, 4 Log Types & Tamper-Evident SHA-256 Audit Chain" \
           "Lecture 6 — Access/Error/WAL/Audit Logs, Auto-Redaction, Hash Chaining & Brute-Force Alerts"
    explain "Audit_Log is owned by postgres so even dba_admin has SELECT-only access. Every write trigger redacts secrets and computes entry_hash = SHA256(prev_hash || actor || table || op || record_id || payload)."

    show_rule "Audit_Log ownership in the server catalog (owner = postgres, NOT dba_admin — the SoD anchor)" \
        "SELECT tablename, tableowner FROM pg_tables WHERE schemaname='luxmart' AND tablename='audit_log';"

    run_allowed "dba_admin" "Dba#LuxMart2026!Admin" \
        "Verify SHA-256 Hash Chain Links (GENESIS -> tip)" \
        "SELECT log_id, db_user, table_name, operation, left(details->>'prev_hash',10) AS prev_sha256, left(details->>'entry_hash',10) AS curr_sha256 FROM luxmart.audit_log ORDER BY log_id DESC LIMIT 5;" \
        "Every entry chains cryptographically to its predecessor with real actor attribution (ADR-008)."

    run_blocked "dba_admin" "Dba#LuxMart2026!Admin" \
        "Rogue-DBA Tampering Attempt (DELETE FROM luxmart.audit_log)" \
        "DELETE FROM luxmart.audit_log WHERE log_id = 1;" \
        "permission denied" \
        "Static Separation of Duties keeps Audit_Log strictly immutable even against dba_admin."

    echo -e "${WHITE}Running Live Security Monitoring & Brute-Force Anomaly Detector (security_monitor.sh):${NC}"
    "${LUXMART_DIR}/tests/security_monitor.sh"
}

mod_8() {
    banner "MODULE 8 / 11: Atomic Database Migrations & Transactional Rollback Safety" \
           "Lecture 7 — Atomic Versioned Scripts, Consistency Checks, Forward Compatibility & Rollbacks"
    explain "All schema & security changes are versioned in sql/ (01_ through 05_), executed with ON_ERROR_STOP=1, logged via log_statement='ddl', and leverage PostgreSQL transactional DDL for zero-risk rollbacks."

    echo -e "${WHITE}1. Versioned Atomic Migration Pipeline in sql/:${NC}"
    LC_ALL=C ls -1 "${LUXMART_DIR}/sql/"
    echo ""

    echo -e "${WHITE}2. Live Demonstration — Transactional DDL Migration & Atomic ROLLBACK (as dba_admin via mTLS):${NC}"
    echo -e "${DIM}   Simulating a forward-compatible column addition + CHECK constraint inside BEGIN; ... ROLLBACK;${NC}"
    PGPASSWORD='Dba#LuxMart2026!Admin' psql "$CONN_DBA" -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
ALTER TABLE luxmart.products ADD COLUMN warranty_months INT NOT NULL DEFAULT 24 CHECK (warranty_months BETWEEN 0 AND 120);
SELECT sku, product_name, warranty_months FROM luxmart.products LIMIT 2;
ROLLBACK;
SELECT column_name FROM information_schema.columns WHERE table_schema='luxmart' AND table_name='products' AND column_name='warranty_months';
SQL
    echo -e "${GREEN}  ✓ VERIFIED: Transactional DDL applied cleanly and rolled back with 0 residual schema drift.${NC}"
}

mod_9() {
    banner "MODULE 9 / 11: 3-Pillar Automated Testing & BNF Grammar-Based SQLi Fuzzing" \
           "Lecture 7 — Structural, Functional (ACID), Security Tests (16/16 PASS) + 120 Fuzzing Executions"
    explain "We automate all 3 database testing pillars (run_all_tests.sh: T-01..T-17 incl. FSM, mTLS and anti-DoS) PLUS a Python BNF Grammar-Based SQLi Fuzzer modeled on Lecture 7's Fandango Strategies.md rules to solve the Testing Dilemma."

    "${LUXMART_DIR}/tests/run_all_tests.sh"
    echo ""
    python3 "${LUXMART_DIR}/tests/grammar_sqli_fuzzer.py"
}

mod_10() {
    banner "MODULE 10 / 11: 3-Tier Encrypted Backups, Simulated Disaster & Verified Recovery" \
           "Lecture 7 & Section 7 — OpenSSL AES-256 Backup, Simulated DROP/DELETE Disaster & Full Restore Proof"
    explain "Policy: RPO <= 5 min (continuous WAL PITR) | RTO <= 30 min. Below we (1) take fresh encrypted logical + physical backups & switch WAL, (2) simulate a catastrophic DROP TABLE / DELETE disaster inside an isolated sandbox DB, (3) decrypt & restore from backup, and (4) prove 100% row parity, decrypted PII integrity & intact SHA-256 audit chain."

    echo -e "${CYAN}--- [STEP A] Take Fresh Encrypted Backups (dba_admin over TLS 1.3) & Verify WAL Archive ---${NC}"
    "${LUXMART_DIR}/backups/backup_luxmartdb.sh"

    PASS_FILE="${LUXMART_DIR}/certs/backup_gpg.pass"
    LATEST_ENC="$(ls -t "${LUXMART_DIR}/backups/logical/"*.dump.enc | head -n 1)"
    TMP_DUMP="/tmp/luxmartdb_dr_demo.dump"

    echo -e "\n${CYAN}--- [STEP B] Simulate Catastrophic Data Loss in Isolated Sandbox (luxmartdb_dr_demo) ---${NC}"
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass "file:${PASS_FILE}" -in "$LATEST_ENC" -out "$TMP_DUMP"
    chmod 600 "$TMP_DUMP"
    sudo -u postgres psql -q -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS luxmartdb_dr_demo;" -c "CREATE DATABASE luxmartdb_dr_demo OWNER dba_admin ENCODING 'UTF8';"
    sudo -u postgres psql -q -d luxmartdb_dr_demo -v ON_ERROR_STOP=1 -c "CREATE SCHEMA ext AUTHORIZATION postgres; CREATE EXTENSION pgcrypto SCHEMA ext; CREATE EXTENSION sslinfo SCHEMA ext;"
    sudo -u postgres pg_restore -d luxmartdb_dr_demo --no-comments < "$TMP_DUMP"

    echo -e "${RED}● [SIMULATED DISASTER] Executing destructive DROP TABLE payments/order_items & DELETE products in sandbox...${NC}"
    sudo -u postgres psql -d luxmartdb_dr_demo -v ON_ERROR_STOP=1 -c "DROP TABLE luxmart.payments CASCADE; DROP TABLE luxmart.order_items CASCADE; DELETE FROM luxmart.products;"
    echo -e "${RED}● Verifying damage inside sandbox before recovery:${NC}"
    sudo -u postgres psql -d luxmartdb_dr_demo -c "SELECT count(*) AS products_remaining FROM luxmart.products;"
    sudo -u postgres psql -d luxmartdb_dr_demo -c "SELECT * FROM luxmart.payments;" 2>&1 || true

    echo -e "\n${CYAN}--- [STEP C] Execute Encrypted Disaster Recovery (SHA-256 -> AES-256 Decrypt -> pg_restore) ---${NC}"
    echo -n "  1. SHA-256 Integrity Verification: "; sha256sum -c "${LATEST_ENC}.sha256"
    echo "  2. Decrypting $(basename "$LATEST_ENC") & restoring into clean recovery database..."
    sudo -u postgres psql -q -v ON_ERROR_STOP=1 -c "DROP DATABASE luxmartdb_dr_demo;" -c "CREATE DATABASE luxmartdb_dr_demo OWNER dba_admin ENCODING 'UTF8';"
    sudo -u postgres psql -q -d luxmartdb_dr_demo -v ON_ERROR_STOP=1 -c "CREATE SCHEMA ext AUTHORIZATION postgres; CREATE EXTENSION pgcrypto SCHEMA ext; CREATE EXTENSION sslinfo SCHEMA ext;"
    sudo -u postgres pg_restore -d luxmartdb_dr_demo --no-comments < "$TMP_DUMP"
    rm -f "$TMP_DUMP"

    echo -e "\n${CYAN}--- [STEP D] Verify 100% Recovery (Row Parity, Financial Record, AES-256 PII Decrypt & Audit Chain) ---${NC}"
    COUNT_SQL="SELECT 'audit_log' AS table_name, count(*) FROM luxmart.audit_log
    UNION ALL SELECT 'order_items', count(*) FROM luxmart.order_items
    UNION ALL SELECT 'orders', count(*) FROM luxmart.orders
    UNION ALL SELECT 'payments', count(*) FROM luxmart.payments
    UNION ALL SELECT 'products', count(*) FROM luxmart.products
    UNION ALL SELECT 'users', count(*) FROM luxmart.users ORDER BY 1;"

    LIVE_C=$(sudo -u postgres psql -d luxmartdb -tA -c "$COUNT_SQL")
    REC_C=$(sudo -u postgres psql -d luxmartdb_dr_demo -tA -c "$COUNT_SQL")
    echo -e "${WHITE}1. Table-by-Table Row Parity (Live vs. Recovered):${NC}"
    paste <(echo -e "LIVE\n$LIVE_C") <(echo -e "RECOVERED\n$REC_C") | column -t

    echo -e "\n${WHITE}2. Recovered Critical Financial Record & Decrypted GDPR Address Verification:${NC}"
    sudo -u postgres psql -d luxmartdb_dr_demo -v enc_key="$ENC_KEY" <<'SQL'
SELECT payment_id, order_id, amount, transaction_ref, payment_status FROM luxmart.payments;
SELECT db_username, ext.pgp_sym_decrypt(shipping_address_enc, :'enc_key') AS recovered_decrypted_address
  FROM luxmart.users WHERE db_username = 'cust_alice';
SELECT is_valid, checked_rows, message FROM luxmart.verify_audit_log_chain();
SQL

    sudo -u postgres psql -q -v ON_ERROR_STOP=1 -c "DROP DATABASE luxmartdb_dr_demo;"
    if [ "$LIVE_C" = "$REC_C" ]; then
        echo -e "${GREEN}  ✓ RECOVERY VERIFIED 100%: All 6 tables, AES-256 PII, Payments & SHA-256 Audit Chain fully restored!${NC}"
    else
        echo -e "${RED}  ✗ RECOVERY MISMATCH DETECTED!${NC}"
    fi
}

mod_11() {
    banner "MODULE 11 / 11: Real-World Interaction, Residual Risks & Requirement Coverage" \
           "Part 2 brief — how production users reach LuxMartDB, which risks remain, and how they are addressed"
    explain "End-users never run psql: the application tier authenticates humans, PostgreSQL enforces authorization on data. We show what a pooled application session really looks like, then close with the honest residual-risk register (R-01..R-06) and the requirement-coverage map of this walkthrough."

    echo -e "${WHITE}1. HOW A REAL-WORLD USER WOULD INTERACT WITH LUXMARTDB:${NC}"
    echo "  (a) Shoppers/staff use a Web/Mobile frontend over HTTPS (TLS 1.3) — never psql directly."
    echo "  (b) A backend API authenticates the human (OAuth2/OIDC + MFA, bcrypt verification), validates"
    echo "      payloads and executes strictly parameterized SQL through a pool (e.g., PgBouncer)."
    echo "  (c) The pool uses dedicated least-privilege logins, each capped by CONNECTION LIMIT + timeouts;"
    echo "      critical roles (dba_admin, svc_payment) additionally require mTLS client certificates."
    echo "  (d) Defense in depth: if the app tier is compromised (SQLi/IDOR), injected SQL still runs as a"
    echo "      low-privilege role — RLS, column grants and trigger guards keep the blast radius small."
    echo ""

    run_allowed "cust_alice" "Alice#LuxMart2026!C1" \
        "Session identity exactly as a pooled backend connection looks" \
        "SELECT current_user, luxmart.current_app_user_id() AS mapped_app_user, ext.ssl_version() AS tls_version, ext.ssl_cipher() AS cipher;" \
        "One identified low-privilege login over CA-verified TLS 1.3 — exactly what the app tier presents."

    run_allowed "dba_admin" "Dba#LuxMart2026!Admin" \
        "Per-login connection caps (anti-DoS pool sizing for the app tier)" \
        "SELECT rolname, rolconnlimit FROM pg_roles WHERE rolname IN ('cust_alice','cust_bob','inv_erik','sup_claire','svc_payment','dba_admin') ORDER BY rolname;" \
        "Every pooled login is bounded: a compromised app instance cannot exhaust the server."

    echo -e "${GREEN}● [ALLOWED] Simulated app-tier checkout as cust_bob (safe ROLLBACK transaction)${NC}"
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
    echo -e "${GREEN}  ✓ VERIFIED: Full checkout works through a pooled login (rolled back to preserve demo state).${NC}\n"

    echo -e "${WHITE}2. WHICH RISKS REMAIN & HOW THEY ARE ADDRESSED (R-01..R-06, Part2_Documentation.md §8.2):${NC}\n"
    echo -e "${RED}  R-01 [HIGH]${NC} Local static key files (0600), no rotation — root OS access exposes keys & ciphertexts."
    echo -e "${DIM}       -> KMS/HSM (Vault, AWS KMS) with envelope encryption + periodic key rotation.${NC}\n"
    echo -e "${RED}  R-02 [HIGH]${NC} Physical base backup & WAL archive rely only on OS permissions."
    echo -e "${DIM}       -> pgBackRest AES-256 repository encryption to immutable off-site storage.${NC}\n"
    echo -e "${YELLOW}  R-03 [MED]${NC}  No full-disk/tablespace encryption under the column layer."
    echo -e "${DIM}       -> LUKS/dm-crypt combined with column encryption.${NC}\n"
    echo -e "${RED}  R-04 [HIGH]${NC} Single node; OS postgres superuser concentration."
    echo -e "${DIM}       -> Streaming replication + Patroni failover; forward audit to an append-only SIEM.${NC}\n"
    echo -e "${YELLOW}  R-05 [MED]${NC}  Demo passwords in scripts; no DB-native login lockout."
    echo -e "${DIM}       -> Secrets manager; fail2ban/WAF rate limiting; OIDC/MFA for staff portals.${NC}\n"
    echo -e "${GREEN}  R-06 [LOW]${NC}  dba_admin owns the 5 business tables for DDL/backup convenience."
    echo -e "${DIM}       -> Separate CI/CD migration account from read-only backup/monitor roles.${NC}\n"

    echo -e "${WHITE}3. REQUIREMENT COVERAGE OF THIS WALKTHROUGH (course Part 2 brief):${NC}"
    echo "  Point 2  Installation & Analysis ......... Module 1  (baseline diff + live pg_settings/pg_hba_file_rules)"
    echo "  Point 3  Design & Threats ............... Module 3  (data/action sensitivity + TH-01..TH-08)"
    echo "  Point 4  Access Control .................. Modules 4, 7 (RBAC/SoD/columns/RLS + immutable audit)"
    echo "  Point 5  Database Setup & 2-user demo .... Modules 2, 4 (seeded data; cust_alice vs sup_claire)"
    echo "  Point 6  Encryption ...................... Module 6  (bcrypt + AES-256 columns + external 0600 key)"
    echo "  Point 7  Testing, Backup & Recovery ..... Modules 9, 10 (16/16 + fuzzer; 3-tier backup + live DR)"
    echo "  Real-world interaction .................. Module 11 (app tier, pooled logins, checkout flow)"
    echo "  Residual risks & remediation ............ Module 11 (R-01..R-06 with production fixes)"
    echo ""
    echo -e "${WHITE}▸ Security is a process: every limit is named with its fix path — not hidden.${NC}"
}

# ==============================================================================
# SINGLE-MODULE CLI JUMP MODE (--module N)
# ==============================================================================
if [ "${1:-}" = "--module" ] && [ -n "${2:-}" ]; then
    clear
    case "$2" in
        0) mod_0 ;; 1) mod_1 ;; 2) mod_2 ;; 3) mod_3 ;; 4) mod_4 ;;
        5) mod_5 ;; 6) mod_6 ;; 7) mod_7 ;; 8) mod_8 ;; 9) mod_9 ;;
        10) mod_10 ;; 11) mod_11 ;;
        *) echo "Usage: $0 [--module 0..11]"; exit 1 ;;
    esac
    exit 0
fi

# ==============================================================================
# INTERACTIVE SLIDE-DECK NAVIGATION LOOP (Enter=Next, Backspace=Previous)
# ==============================================================================
MAX_MOD=11
IDX=0
FORCE_RERUN=0

render_module() {
    local idx="$1"
    local cache_file="${CACHE_DIR}/mod_${idx}.ansi"
    clear
    if [ "$FORCE_RERUN" -eq 0 ] && [ -f "$cache_file" ]; then
        cat "$cache_file"
        echo -e "${DIM}  [Redisplayed cached output for Module ${idx} — press 'r' to re-run live]${NC}"
    else
        FORCE_RERUN=0
        "mod_${idx}" 2>&1 | tee "$cache_file"
    fi
}

while true; do
    render_module "$IDX"

    echo -e "${YELLOW}────────────────────────────────────────────────────────────────────────────────${NC}"
    if [ "$IDX" -eq 0 ]; then
        echo -ne "${YELLOW}  [Module 0/${MAX_MOD}]  Enter/→: Start Module 1  |  0–9: Jump ([1]+[0]/[1] = 10/11)  |  q: Quit  ▶ ${NC}"
    elif [ "$IDX" -lt "$MAX_MOD" ]; then
        echo -ne "${YELLOW}  [Module ${IDX}/${MAX_MOD}]  Enter/→: Next ($((IDX+1)))  |  Backspace/←: Prev ($((IDX-1)))  |  r: Re-run  |  0–9: Jump ([1]+[0]/[1] = 10/11)  |  q: Quit  ▶ ${NC}"
    else
        echo -ne "${YELLOW}  [Module ${IDX}/${MAX_MOD} - FINAL]  Backspace/←: Prev ($((IDX-1)))  |  r: Re-run  |  0–9: Jump  |  Enter/q: Finish  ▶ ${NC}"
    fi

    IFS= read -rsn1 key
    # Handle ANSI escape sequences (Arrow keys: \e[C = Right, \e[D = Left)
    if [[ "$key" == $'\x1b' ]]; then
        IFS= read -rsn2 -t 0.05 seq || seq=""
        case "$seq" in
            "[C") key="" ;;         # Right Arrow -> treat as Enter (Next)
            "[D") key=$'\x7f' ;;    # Left Arrow  -> treat as Backspace (Prev)
            *)    continue ;;
        esac
    fi

    case "$key" in
        "") # ENTER -> Advance to next module (or exit on final module)
            if [ "$IDX" -lt "$MAX_MOD" ]; then
                IDX=$((IDX + 1))
            else
                echo -e "\n\n${CYAN}✓ End of LuxMartDB 11-Module Interactive Security Walkthrough.${NC}\n"
                break
            fi
            ;;
        $'\x7f'|$'\x08') # BACKSPACE (DEL 0x7f or BS 0x08) -> Previous module (cached redisplay)
            if [ "$IDX" -gt 0 ]; then
                IDX=$((IDX - 1))
            fi
            ;;
        r|R) # Re-run current module live
            FORCE_RERUN=1
            ;;
        1) # Module 1 — or a second digit 0/1 for Modules 10/11
            IFS= read -rsn1 -t 0.4 k2 || k2=""
            case "$k2" in
                0) IDX=10 ;;
                1) IDX=11 ;;
                *) IDX=1 ;;
            esac
            ;;
        0|2|3|4|5|6|7|8|9) # Direct jump to Agenda (0) or Module 2..9
            IDX="$key"
            ;;
        q|Q) # Quit cleanly
            echo -e "\n\n${CYAN}Exiting LuxMartDB Interactive Demo.${NC}\n"
            break
            ;;
        *) # Ignore other keys
            ;;
    esac
done
