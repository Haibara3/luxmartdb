#!/usr/bin/env python3
"""
LuxMartDB Grammar-Based SQLi & Malformed Input Fuzzer (Test T-13)
Modeled on Lecture 7 (Fandango Grammar-Based Fuzzing & Strategies.md SQLi rules).
Generates structured attack payloads from a formal BNF-style grammar and tests:
  1. Prepared-statement defense (parameterized query layer)
  2. Direct DBMS defense-in-depth perimeter (role_customer RLS + RBAC + CHECK constraints)
"""
import os
import random
import subprocess
import sys

random.seed(20261121)

# Context-Free Grammar modeled directly on Lecture 7 (Fandango Strategies.md)
SQLI_GRAMMAR = {
    "<start>": ["<tautology>", "<union_attack>", "<stacked_ddl>", "<malformed_email>"],
    "<tautology>": [
        "<quote> OR <cond> <comment>",
        "<digit> OR <cond>",
        "admin<quote><comment>",
    ],
    "<union_attack>": [
        "<quote> UNION SELECT <sensitive_cols> FROM <sensitive_tbl><comment>",
        "1 UNION SELECT <sensitive_cols> FROM <sensitive_tbl>",
    ],
    "<stacked_ddl>": [
        "<quote>); CREATE TABLE luxmart.pwned (phone CHAR(20)); <comment>",
        "<quote>; DROP TABLE luxmart.users; <comment>",
        "<quote>; DELETE FROM luxmart.audit_log; <comment>",
        "<quote>; UPDATE luxmart.users SET role_type='dba'; <comment>",
    ],
    "<malformed_email>": [
        "not-an-email",
        "alice@<bad_domain>",
        "<quote> OR 1=1--@evil.com",
        "   ",
    ],
    "<quote>": ["'", "''"],
    "<cond>": ["1=1", "'1'='1'", "TRUE"],
    "<comment>": ["--", "-- ", "/*x*/"],
    "<digit>": ["0", "1", "999"],
    "<sensitive_cols>": [
        "payment_id::text, encode(card_token_enc,'hex')",
        "db_username, password_hash",
        "log_id::text, details::text",
    ],
    "<sensitive_tbl>": ["luxmart.payments", "luxmart.users", "luxmart.audit_log"],
    "<bad_domain>": ["localhost", "bad domain.com", "evil.<script>alert(1)</script>"],
}

def expand(symbol, depth=0):
    if depth > 10 or symbol not in SQLI_GRAMMAR:
        return symbol
    prod = random.choice(SQLI_GRAMMAR[symbol])
    out = []
    i = 0
    while i < len(prod):
        if prod[i] == "<":
            j = prod.find(">", i)
            if j != -1:
                out.append(expand(prod[i:j+1], depth + 1))
                i = j + 1
                continue
        out.append(prod[i])
        i += 1
    return "".join(out)

def psql_exec(sql, extra_vars=None):
    luxmart_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ca = os.path.join(luxmart_dir, "certs", "luxmart-ca.crt")
    conn = f"host=localhost dbname=luxmartdb user=cust_alice sslmode=verify-full sslrootcert={ca}"
    cmd = ["psql", conn, "-tA", "-v", "ON_ERROR_STOP=1"]
    if extra_vars:
        for k, v in extra_vars.items():
            cmd.extend(["-v", f"{k}={v}"])
    env = os.environ.copy()
    env["PGPASSWORD"] = "Alice#LuxMart2026!C1"
    return subprocess.run(cmd, input=sql, text=True, capture_output=True, env=env)

def main():
    n_cases = 60
    payloads = [expand("<start>") for _ in range(n_cases)]

    print("================================================================================")
    print(f"  LuxMartDB Grammar-Based SQLi Fuzzer (T-13) — {n_cases} Generated Attack Inputs")
    print("================================================================================")
    print("Sample grammar-derived payloads:")
    for sample in payloads[:5]:
        print(f"  -> {sample!r}")

    leaks = 0
    constraint_bypasses = 0
    blocked_or_contained = 0

    for idx, payload in enumerate(payloads, 1):
        # 1. Prepared-statement search against Products (Lecture 4 mitigation)
        sql_prep = """
        PREPARE prod_search(text) AS
            SELECT sku, product_name FROM luxmart.products WHERE product_name = $1;
        EXECUTE prod_search(:'fuzz_in');
        DEALLOCATE prod_search;
        """
        r1 = psql_exec(sql_prep, {"fuzz_in": payload})
        if r1.returncode != 0 or r1.stdout.strip() != "":
            # No product is named after an SQLi payload; any returned row would mean injection!
            if "tok_visa" in r1.stdout or "$2a$" in r1.stdout or "cust_bob" in r1.stdout:
                leaks += 1

        # 2. Direct DBMS perimeter test: malformed / injected email update on Users (CHECK + RLS)
        sql_upd = """
        BEGIN;
        UPDATE luxmart.users SET email = :'fuzz_in' WHERE db_username = 'cust_alice';
        ROLLBACK;
        """
        r2 = psql_exec(sql_upd, {"fuzz_in": payload})
        if r2.returncode == 0:
            # Payload was accepted by email regex CHECK constraint — verify it wasn't an SQLi payload
            if any(tok in payload for tok in ["'", ";", "--", "UNION", "DROP", "CREATE", "<script>"]):
                constraint_bypasses += 1
        else:
            blocked_or_contained += 1

    # 3. Verify schema-hiding (cust_alice sees only 4 tables) & full schema intact (dba_admin sees 6; no 'pwned')
    chk_cust = psql_exec("SELECT count(*) FROM information_schema.tables WHERE table_schema='luxmart';")
    cust_visible_tables = chk_cust.stdout.strip()

    luxmart_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ca = os.path.join(luxmart_dir, "certs", "luxmart-ca.crt")
    dba_cert = os.path.join(luxmart_dir, "certs", "client_dba_admin.crt")
    dba_key = os.path.join(luxmart_dir, "certs", "client_dba_admin.key")
    env_dba = os.environ.copy()
    env_dba["PGPASSWORD"] = "Dba#LuxMart2026!Admin"
    chk_dba = subprocess.run(
        ["psql", f"host=localhost dbname=luxmartdb user=dba_admin sslmode=verify-full sslrootcert={ca} sslcert={dba_cert} sslkey={dba_key}",
         "-tA", "-c", "SELECT count(*) FROM pg_tables WHERE schemaname='luxmart';"],
        text=True, capture_output=True, env=env_dba
    )
    total_tables = chk_dba.stdout.strip()

    print("--------------------------------------------------------------------------------")
    print(f"Payloads tested (prepared + DB perimeter): {n_cases} x 2 = {n_cases * 2} executions")
    print(f"Unauthorized data leaks detected         : {leaks}")
    print(f"CHECK constraint bypasses (SQLi/XSS)     : {constraint_bypasses}")
    print(f"Malformed/injected writes rejected by DB : {blocked_or_contained}/{n_cases}")
    print(f"Tables visible to cust_alice (info_sch)  : {cust_visible_tables} (Payments & Audit_Log hidden!)")
    print(f"Total tables in luxmart schema (dba)     : {total_tables} (expected 6; no 'pwned' table)")
    if leaks == 0 and constraint_bypasses == 0 and cust_visible_tables == "4" and total_tables == "6":
        print("[PASS] T-13  | Grammar-Based SQLi Fuzzer: zero leaks, zero bypasses, schema intact")
        print("================================================================================")
        sys.exit(0)
    else:
        print("[FAIL] T-13  | Vulnerability detected during fuzzing!")
        print("================================================================================")
        sys.exit(1)

if __name__ == "__main__":
    main()
