# LuxMartDB — Secure E-Commerce Database (PostgreSQL 18)

**University of Luxembourg — Database Security (2026)**

| Team Member | Student ID |
| :--- | :--- |
| Phil Kong | `0250374841` |
| Shrikant NIMKAR | `025639662E` |
| Eris MUSTAFA | `025640773C` |
| Mohammed KRAYEM | `0256209815` |

---

## 1. Overview
**LuxMartDB** is a hardened back-end relational database for an e-commerce platform built on **PostgreSQL 18 Community Edition**. Rather than trusting the front-end web application to enforce authorization, LuxMartDB enforces **Defense in Depth**, **Least Privilege**, **Constrained RBAC + Static Separation of Duties**, **Column-Level Security**, **Row-Level Security (FORCE RLS)**, **Order Finite State Machine (FSM) & Automatic Stock Restoration**, **ACID Row-Level Stock Locking (`FOR UPDATE`)**, **Anti-DoS Query/Lock Timeouts & Role Connection Limits**, **Column-Level AES-256 + bcrypt Encryption**, **TLS 1.3 + Mutual TLS (mTLS) 2FA for Critical Roles**, **SHA-256 Hash-Chained Auditing**, and **Encrypted Backups + WAL Point-in-Time Recovery (PITR)** directly inside the DBMS.

For the full technical analysis (default config review `CFG-01`–`CFG-07`, data/action sensitivity, threat model `TH-01`–`TH-08`, access control, encryption rationale, backup policy, and residual risks), see [`docs/Part2_Documentation.md`](docs/Part2_Documentation.md).

---

## 2. Repository Structure
```text
luxmartdb/
├── README.md                              # Reproduction & architecture guide
├── setup_luxmartdb.sh                     # One-shot clean deploy, seed, test & DR script
├── config/
│   ├── postgresql.conf.default            # Unmodified baseline PostgreSQL 18 config
│   ├── pg_hba.conf.default                # Unmodified baseline host-based auth config
│   ├── 99-luxmartdb-security.conf         # Hardened TLS 1.3, logging & WAL PITR drop-in
│   ├── pg_hba.conf.hardened               # Strict hostssl + scram-sha-256 + reject plaintext
│   └── pg_hba.diff                        # Unified diff (default vs. hardened)
├── sql/
│   ├── 01_init_db_and_roles.sql           # Non-superuser dba_admin, 5 subjects, 4 logins, DB
│   ├── 01b_init_schemas_and_ext.sql       # Revoke PUBLIC, isolate luxmart & ext (pgcrypto/sslinfo)
│   ├── 02_schema.sql                      # 6 tables with allow-list CHECK constraints
│   ├── 03_triggers_and_audit.sql          # ACID FOR UPDATE lock, Order FSM + restock, SHA-256 Audit_Log
│   ├── 03b_fix_security_definer_actor.sql # Accurate actor attribution inside SECURITY DEFINER
│   ├── 04_access_control_and_rls.sql      # Exact column grants (pwd hidden) + 12 FORCE RLS policies
│   ├── 04b_grant_audit_seq_select.sql     # Read-only sequence SELECT for dba_admin pg_dump
│   └── 05_seed_end_to_end.sh              # Multi-role TLS 1.3 + mTLS seeding (bcrypt + AES-256)
├── tests/
│   ├── run_all_tests.sh                   # 16 automated tests (T-01..T-12, T-14..T-17: FSM, mTLS, Anti-DoS)
│   ├── grammar_sqli_fuzzer.py             # Grammar-based SQLi & malformed-input fuzzer (T-13)
│   └── security_monitor.sh                # Log metrics, brute-force alerts & hash-chain check
├── backups/
│   ├── backup_luxmartdb.sh                # OpenSSL AES-256 logical dump + pg_basebackup + WAL switch
│   └── restore_drill.sh                   # Live checksum, decrypt, pg_restore & parity verification
├── logs/                                  # Captured execution outputs (tests, fuzzer, monitor, drills)
└── docs/
    ├── DBSec_Project_Part1_Report.docx    # Part 1 report (scenario, ER diagram, access matrix)
    ├── Part2_Documentation.md             # Full Part 2 technical documentation (Sections 2–8)
    ├── demo_2_users.sh                    # Concise 2-user demo script (cust_alice vs sup_claire)
    └── demo_master_walkthrough.sh         # Interactive 9-module walkthrough (full CRUD & DR)
```

---

## 3. Clean Reproduction Steps (PostgreSQL 18 on Linux / WSL2)
> **Security Note:** Private keys (`*.key`, `backup_gpg.pass`, `luxmart_data.key`) and binary backup dumps are intentionally excluded from the submission archive and generated locally during setup. All scripts resolve paths relative to their own directory (no hardcoded `$HOME` path required).

### Option A — One-Shot Automated Setup & Verification (Recommended)
```bash
cd luxmartdb
./setup_luxmartdb.sh
```
This script generates the RSA-4096 Root CA, localhost TLS 1.3 certificate, mTLS client certificates (`dba_admin`, `svc_payment`), and externalized keys, installs hardened PostgreSQL 18 configs (including Anti-DoS timeouts), restarts PostgreSQL, runs all SQL migrations + multi-role seeding, and executes the full 16-test suite, SQLi fuzzer, security monitor, and encrypted backup/restore drill.

### Option B — Manual Step-by-Step Execution
1. **Generate Dedicated LuxMartDB CA, TLS 1.3 Server Cert, mTLS Client Certs & Externalized Keys:**
```bash
mkdir -p ./certs
openssl req -x509 -newkey rsa:4096 -nodes -days 365 \
  -keyout ./certs/luxmart-ca.key -out ./certs/luxmart-ca.crt \
  -subj "/C=LU/O=University of Luxembourg/OU=LuxMartDB/CN=LuxMartDB Root CA"
openssl req -newkey rsa:4096 -nodes \
  -keyout ./certs/server.key -out ./certs/server.csr \
  -subj "/C=LU/O=University of Luxembourg/OU=LuxMartDB/CN=localhost"
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n" > ./certs/server_ext.cnf
openssl x509 -req -in ./certs/server.csr \
  -CA ./certs/luxmart-ca.crt -CAkey ./certs/luxmart-ca.key -CAcreateserial \
  -out ./certs/server.crt -days 365 -sha256 -extfile ./certs/server_ext.cnf
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n" > ./certs/client_ext.cnf
for role in dba_admin svc_payment; do
  openssl req -newkey rsa:4096 -nodes \
    -keyout ./certs/client_${role}.key -out ./certs/client_${role}.csr \
    -subj "/C=LU/O=University of Luxembourg/OU=LuxMartDB/CN=${role}"
  openssl x509 -req -in ./certs/client_${role}.csr \
    -CA ./certs/luxmart-ca.crt -CAkey ./certs/luxmart-ca.key -CAcreateserial \
    -out ./certs/client_${role}.crt -days 365 -sha256 -extfile ./certs/client_ext.cnf
done
openssl rand -hex 32 > ./certs/luxmart_data.key
openssl rand -base64 32 > ./certs/backup_gpg.pass
chmod 600 ./certs/*.key ./certs/backup_gpg.pass
```

2. **Install Certs, WAL Archive & Hardened PostgreSQL 18 Configs:**
```bash
sudo mkdir -p /etc/postgresql/18/main/certs /var/lib/postgresql/18/wal_archive
sudo cp ./certs/{luxmart-ca.crt,server.crt,server.key} /etc/postgresql/18/main/certs/
sudo chown -R postgres:postgres /etc/postgresql/18/main/certs /var/lib/postgresql/18/wal_archive
sudo chmod 700 /etc/postgresql/18/main/certs /var/lib/postgresql/18/wal_archive
sudo chmod 600 /etc/postgresql/18/main/certs/server.key
sudo cp ./config/99-luxmartdb-security.conf /etc/postgresql/18/main/conf.d/
sudo cp ./config/pg_hba.conf.hardened /etc/postgresql/18/main/pg_hba.conf
sudo chown postgres:postgres /etc/postgresql/18/main/conf.d/99-luxmartdb-security.conf /etc/postgresql/18/main/pg_hba.conf
sudo systemctl restart postgresql || sudo service postgresql restart
```

3. **Run Atomic SQL Migrations & Multi-Role Seeding:**
```bash
sudo -u postgres psql -v ON_ERROR_STOP=1 < ./sql/01_init_db_and_roles.sql
for f in 01b_init_schemas_and_ext.sql 02_schema.sql 03_triggers_and_audit.sql \
         03b_fix_security_definer_actor.sql 04_access_control_and_rls.sql 04b_grant_audit_seq_select.sql; do
    sudo -u postgres psql -d luxmartdb -v ON_ERROR_STOP=1 < ./sql/$f
done
./sql/05_seed_end_to_end.sh
```

4. **Execute Automated Verification, Fuzzing, Monitoring & Disaster-Recovery Drill:**
```bash
./tests/run_all_tests.sh
python3 ./tests/grammar_sqli_fuzzer.py
./tests/security_monitor.sh
./backups/backup_luxmartdb.sh
./backups/restore_drill.sh
```

---

## 4. Interactive Demos & Demo Credentials Notice
- **Concise 2-User Video Demo:** `./docs/demo_2_users.sh` (`cust_alice` vs. `sup_claire` + `dba_admin` audit proof)
- **Full 9-Module Technical Walkthrough:** `./docs/demo_master_walkthrough.sh`
- **Demo Credentials Notice:** Passwords inside `sql/` and `tests/` are localhost-only demonstration credentials for automated reproducibility. Cryptographic keys (`*.key`, `backup_gpg.pass`, `luxmart_data.key`) and binary dumps (`*.enc`, `*.gz`) are strictly excluded from the submission archive and generated locally during setup.
