# LuxMartDB — Part 2 Technical Documentation

**Course:** Database Security (2026), University of Luxembourg  
**Project:** LuxMartDB — A Secure E-Commerce Database (PostgreSQL 18 Community Edition)

| Name | Student ID |
| :--- | :--- |
| Phil Kong | `0250374841` |
| Shrikant NIMKAR | `025639662E` |
| Eris MUSTAFA | `025640773C` |
| Mohammed KRAYEM | `0256209815` |

---

## 2. Installation & Baseline Configuration Analysis

### 2.1 Baseline Installation Environment
We performed a baseline installation of **PostgreSQL 18 Community Edition** (`PostgreSQL 18.7` on Ubuntu 24.04 LTS / WSL2 via the official PostgreSQL PGDG repository) using unmodified default settings. Baseline configuration snapshots were preserved prior to hardening:
- `luxmartdb/config/postgresql.conf.default`
- `luxmartdb/config/pg_hba.conf.default`

### 2.2 Review of Default Configurations (`CFG-01` – `CFG-07`)
Auditing the out-of-the-box installation (`postgresql.conf`, `pg_hba.conf`, and default database privileges) identified **seven security weaknesses** alongside two acceptable defaults (`listen_addresses = 'localhost'` and `password_encryption = 'scram-sha-256'`, both explicitly pinned during hardening):

| ID | Default Setting Observed | Security Risk / Exposure | Hardening Applied |
| :---: | :--- | :--- | :--- |
| **CFG-01** | `pg_hba.conf`: `host all all 127.0.0.1/32 scram-sha-256` and `::1/128` | `host` matches both encrypted and **unencrypted (plaintext) TCP connections**. A client connecting with `sslmode=disable` is accepted, exposing traffic to sniffing or TLS downgrade attacks. | Added explicit `hostnossl all all 0.0.0.0/0 reject` and `::/0 reject`; permitted only `hostssl` rules (`pg_hba.conf.hardened`) with **Mutual TLS (`clientcert=verify-full`)** for `svc_payment` and `dba_admin`. |
| **CFG-02** | `ssl = on`, `ssl_cert_file = '/etc/ssl/certs/ssl-cert-snakeoil.pem'`, `ssl_ca_file` unset, `ssl_min_protocol_version = 'TLSv1.2'` | Relies on an OS-shared self-signed "snakeoil" certificate without a dedicated Root CA, preventing strict client certificate verification (`sslmode=verify-full`) and permitting older TLS 1.2 ciphers. | Generated a dedicated **RSA-4096 LuxMartDB Root CA**, localhost server cert, and **mTLS client certificates (`CN=dba_admin`, `CN=svc_payment`)**; enforced `ssl_min_protocol_version = 'TLSv1.3'` (`99-luxmartdb-security.conf`). |
| **CFG-03** | `log_connections = ''` (off), `log_disconnections = off`, `log_statement = 'none'`, `log_line_prefix = '%m [%p] %q%u@%d '` | Authentication failures, session lifecycles, client IP addresses (`%h`), and DDL/privilege changes (`CREATE`, `ALTER`, `DROP`, `GRANT`) are not recorded, preventing forensic investigation and brute-force alerting. | Enabled `log_connections = 'all'`, `log_disconnections = on`, `log_statement = 'ddl'`, and updated `log_line_prefix = '%m [%p] %q%u@%d [%h] '`. |
| **CFG-04** | `archive_mode = off`, `archive_command = ''` | Continuous WAL archiving is disabled; **Point-in-Time Recovery (PITR)** is impossible. Accidental drops or malicious corruption lose all transactions since the last full backup. | Configured `wal_level = replica`, `archive_mode = on`, and safe non-overwriting `archive_command` to `/var/lib/postgresql/18/wal_archive/`. |
| **CFG-05** | `pg_hba.conf`: `local all all peer` and `host all all ...` | Overly broad database and user wildcards (`all`) fail to isolate the `postgres` superuser or restrict application roles exclusively to the `luxmartdb` database. | Restricted `postgres` strictly to local Unix-socket `peer` emergency access; scoped all application roles (`+role_customer`, `+role_inventory`, `+role_support`, `svc_payment`, `dba_admin`) strictly to `luxmartdb` with default-deny `reject` fallback. |
| **CFG-06** | Implicit `PUBLIC` role granted `CONNECT` on new databases and access to default `public` schema | Violates **Least Privilege**; any newly created role automatically gains database connection and `public` schema exposure, creating object-shadowing risks. | Executed `REVOKE ALL ON DATABASE luxmartdb/postgres FROM PUBLIC` and `REVOKE ALL ON SCHEMA public FROM PUBLIC`; isolated objects into `luxmart` (app) and `ext` (extensions) with locked `search_path = luxmart, ext, pg_catalog`. |
| **CFG-07** | `local replication all peer` and `host replication all 127.0.0.1/32 scram-sha-256` | Replication access is scoped to `all` roles and allowed over plaintext TCP, risking unauthorized bulk physical data exfiltration. | Restricted replication strictly to `dba_admin` over `hostssl` with `scram-sha-256` (and local `postgres` `peer`). |

**Configuration Artifacts:**
- Hardened server drop-in: `luxmartdb/config/99-luxmartdb-security.conf`
- Hardened HBA policy & diff: `luxmartdb/config/pg_hba.conf.hardened`, `luxmartdb/config/pg_hba.diff`

---

## 3. Refined Database Design, Sensitivity Classification & Threat Model

### 3.1 Security Refinements Beyond Part 1
Building on the 6-table relational design and 5-subject model defined in Part 1 (`Users`, `Products`, `Orders`, `Order_Items`, `Payments`, `Audit_Log`), we introduced five security-focused structural refinements:
1. **Schema Isolation:** Separated application tables into `luxmart` (owned by `dba_admin`, except `audit_log` owned by `postgres`) and cryptographic extensions (`pgcrypto`, `sslinfo`) into read-only `ext`.
2. **Database-Enforced Input & Referential Integrity:** Added allow-list regex and range `CHECK` constraints (`email`, `db_username`, `sku`, `password_hash`, `unit_price >= 0`, `stock_quantity >= 0`, `quantity BETWEEN 1 AND 1000`, enumerated `role_type`, `order_status`, `payment_status`) and `ON DELETE RESTRICT` foreign keys to protect transactional history.
3. **Sensitive Column Encryption & Hashing:** Stored `Users.shipping_address_enc` and `Payments.card_token_enc` as encrypted `BYTEA` (AES-256) and `Users.password_hash` strictly as `bcrypt` hashes (`$2a$/$2b$/$2y$`).
4. **Authoritative Business-Logic Triggers & Order FSM:** Enforced server-side price lookup from `Products`, atomic `SELECT ... FOR UPDATE` stock locking, automatic `Orders.total_amount` recalculation, payment amount verification, a **strict Order Finite State Machine (FSM)** (blocking unpaid shipping by Inventory, requiring `payment_verified = TRUE` for `'paid'`, locking terminal states `'delivered'`/`'cancelled'`, and restricting Support to non-shipped cancellations), and **automatic atomic stock restoration upon cancellation**.
5. **Availability & Anti-DoS Guardrails:** Configured server-wide timeouts (`statement_timeout = '8s'`, `lock_timeout = '4s'`, `idle_in_transaction_session_timeout = '30s'`) and per-role `CONNECTION LIMIT` caps (`5` per human/DBA account, `10` for `svc_payment`) to prevent slow-query and lock-holding Denial of Service.
6. **Tamper-Evident Hash-Chained Auditing:** `Audit_Log` is owned by `postgres` (read-only for `dba_admin`), written exclusively by `SECURITY DEFINER` triggers that auto-redact sensitive columns and link every record into a **SHA-256 hash chain** from `GENESIS`.

---

### 3.2 Data Sensitivity Classification

| Sensitivity Level | Database Objects & Key Columns | Primary Security Goals (CIA) | Rationale |
| :--- | :--- | :--- | :--- |
| **Critical** | `Payments` (`card_token_enc`, `amount`, `transaction_ref`, `payment_status`) | **Confidentiality & Integrity** | Financial credentials and settlement records; unauthorized disclosure or alteration causes direct financial and compliance harm. Append-only. |
| **High** | `Users` (`password_hash`, `shipping_address_enc`, `email`, `full_name`, `role_type`), `Audit_Log` (`db_user`, `table_name`, `operation`, `details`) | **Confidentiality & Non-Repudiation** | GDPR personal data & authentication credentials must not leak; forensic audit logs must remain immutable and tamper-evident. |
| **Medium** | `Orders` (`user_id`, `total_amount`, `order_status`, `payment_verified`), `Order_Items` (`order_id`, `product_id`, `quantity`, `unit_price`) | **Isolation & Integrity** | Purchase history linked to individuals; customers must be isolated from each other and order totals/statuses must resist tampering. |
| **Low** | `Products` (`sku`, `product_name`, `category`, `unit_price`, `stock_quantity`, `is_active`) | **Availability & Write Integrity** | Publicly readable catalogue (active items only), but unauthorized modification of prices or stock causes direct business loss. |

---

### 3.3 Action Sensitivity Classification

| Sensitivity Level | Database Actions | Authorized Subject(s) | Security Enforcement Mechanism |
| :--- | :--- | :--- | :--- |
| **Critical** | Insert payment records (`Payments`); mark orders `paid` / `payment_verified = TRUE`; execute DDL (`CREATE`/`ALTER`/`DROP`), `GRANT`/`REVOKE`, role creation, and physical/logical backups; attempt to `UPDATE`/`DELETE` `Audit_Log` | `svc_payment` (payments only); `dba_admin` (DDL/roles/backups, non-superuser); **nobody** may alter/delete `Audit_Log` | Strict RBAC separation, `Payments` append-only grants, non-superuser `dba_admin` (Static SoD), `Audit_Log` owned by `postgres` + SHA-256 hash chain |
| **High** | Create/update/delete `Products` (prices & stock); update `Orders` shipping status/tracking; cancel customer orders; read customer contact details and payment metadata | `role_inventory` (catalogue & fulfillment); `role_support` (contact lookup, non-token payment view, cancel-only) | Column-level `SELECT`/`UPDATE` grants; `BEFORE UPDATE` trigger restricting Support strictly to `order_status = 'cancelled'` (and blocking cancellation of `delivered` orders) |
| **Medium** | Create a new order (`Orders`); add items to an own `pending` order (`Order_Items`); update own profile (`email`, `full_name`, `shipping_address_enc`, `password_hash`) | `role_customer` (own records only) | `FORCE RLS` policies bound to `current_app_user_id()`; column-level `INSERT`/`UPDATE` whitelists; `FOR UPDATE` stock lock trigger |
| **Low** | Browse active products (`Products` where `is_active = TRUE`); view own orders and order items | `role_customer` (plus internal staff read roles) | `FORCE RLS` (`is_active = TRUE` on `Products`; owner filter on `Orders`/`Order_Items`) |

---

### 3.4 Threat Model (`TH-01` – `TH-08`)

Combining our refined e-commerce design with the default configuration findings (`CFG-01`–`CFG-07`), we identified eight concrete threats:

| Threat ID | Threat Description | Related Default Config / Design Vector | Implemented Countermeasure(s) |
| :---: | :--- | :--- | :--- |
| **TH-01** | **Eavesdropping & TLS Downgrade:** Sniffing credentials, PII, or payment tokens over plaintext TCP or MITM against a shared self-signed certificate. | `CFG-01`, `CFG-02` | `hostnossl ... reject`, `hostssl` + `scram-sha-256`, dedicated RSA-4096 Root CA, `ssl_min_protocol_version = 'TLSv1.3'`, client `sslmode=verify-full`. |
| **TH-02** | **Horizontal Privilege Escalation (IDOR):** A customer reads or modifies another customer's profile/orders or accesses discontinued products. | Multi-tenant shared tables (`Users`, `Orders`, `Order_Items`, `Products`) | `ENABLE` + `FORCE ROW LEVEL SECURITY` with 12 policies matching `db_username = current_user` / `current_app_user_id()` and `is_active = TRUE`. |
| **TH-03** | **E-Commerce Price Forgery & Post-Checkout Manipulation:** A customer injects a forged `unit_price = 0.01` or adds items to an already paid/shipped order. | Untrusted client input on `Order_Items` / `Orders` | Column-level `INSERT` omits `unit_price` and `total_amount`; `BEFORE INSERT` trigger fetches authoritative price from `Products`, requires `order_status = 'pending'`, and recalculates `total_amount`. |
| **TH-04** | **Inventory Overselling (Race Condition):** Concurrent buyers purchase the last available unit simultaneously, driving `stock_quantity` negative. | Concurrent transactions on `Products.stock_quantity` | ACID transaction + `SELECT ... FOR UPDATE` row lock inside `fn_order_items_before_insert()` + `CHECK (stock_quantity >= 0)`. |
| **TH-05** | **Vertical Privilege Escalation & Insider Snooping:** A customer escalates `Users.role_type = 'dba'`; Inventory reads customer PII/payments; Support exfiltrates `card_token_enc` or `password_hash`. | Overly coarse table-level privileges; `CFG-05`, `CFG-06` | Constrained RBAC, Static Separation of Duties (`INHERIT FALSE, SET FALSE`), exact column-level `SELECT`/`UPDATE` whitelists, `PUBLIC` revoked. |
| **TH-06** | **Support Agent Abuse of Order Status:** A compromised or rogue support agent marks an unpaid order as `'paid'` or `'shipped'` to steal goods. | Support requires `UPDATE (order_status)` on `Orders` to process cancellations | `trg_orders_before_update` enforces that `role_support` may **only** set `order_status = 'cancelled'` and cannot cancel `'delivered'` orders. |
| **TH-07** | **Audit Log Tampering & Undetected Intrusion:** A rogue DBA deletes `Audit_Log` rows to erase tracks, or brute-force/DDL attacks go unnoticed. | `CFG-03`, `CFG-05`; excessive DBA privileges | Non-superuser `dba_admin` (`NOSUPERUSER`, `NOBYPASSRLS`); `Audit_Log` owned by `postgres` (DBA has `SELECT` only); SHA-256 hash chain + `verify_audit_log_chain()`; connection/DDL logging + threshold alert script. |
| **TH-08** | **SQL Injection, Data-at-Rest Exposure & Unrecoverable Data Loss:** Malicious SQL payloads bypass inputs; stolen disks/backups expose PII/cards; accidental drops cannot be rolled back. | `CFG-04`, `CFG-07`; unencrypted storage/backups; unsafe queries | Parameterized queries (`PREPARE`/`EXECUTE`), strict regex/range `CHECK` constraints, AES-256 column encryption + `bcrypt`, OpenSSL AES-256 encrypted dumps + `pg_basebackup` + WAL archiving (PITR). |

---

## 4. Access Control

### 4.1 Model Selection: Constrained RBAC + Column-Level Security + Attribute-Based RLS
An e-commerce database cannot rely on pure **DAC** (error-prone ad-hoc grants), pure **MAC** (rigid military clearances ill-suited to multi-tenant commercial workflows), or **coarse table-level RBAC** alone (which cannot prevent Customer A from reading Customer B's rows or Support from reading `Payments.card_token_enc`).

We therefore selected and implemented a **4-layer hybrid access control model** directly inside PostgreSQL 18:

1. **Constrained RBAC with Static Separation of Duties (SoD):**
   - Functional permissions are assigned to `NOLOGIN` group roles (`role_customer`, `role_inventory`, `role_support`) plus one dedicated service account (`svc_payment`) and one non-superuser DBA (`dba_admin`).
   - Individual accounts (`cust_alice`, `cust_bob`, `inv_erik`, `sup_claire`) inherit privileges exclusively via their assigned group role.
   - **Static SoD for DBA:** `dba_admin` has `CREATEROLE` and `REPLICATION` **without** `SUPERUSER` or `BYPASSRLS`, and manages group memberships via `WITH ADMIN TRUE, INHERIT FALSE, SET FALSE` — allowing user provisioning without inheriting or assuming business roles.
2. **Column-Level Least Privilege (`GRANT SELECT/INSERT/UPDATE (col, ...)`):**
   - `role_customer`: reads only `(user_id, db_username, email, full_name, shipping_address_enc, role_type, is_active)` (**excluding `password_hash`**) and updates only `(email, full_name, shipping_address_enc, password_hash)` on `Users`; inserts only `(user_id)` on `Orders` and `(order_id, product_id, quantity)` on `Order_Items`.
   - `role_inventory`: updates only `(order_status, shipping_tracking)` on `Orders`; zero access to `Users`, `Payments`, `Audit_Log`.
   - `svc_payment`: reads only `(order_id, total_amount, payment_verified)` and updates only `(payment_verified, order_status)` on `Orders`; strictly `SELECT, INSERT` (append-only) on `Payments`.
   - `role_support`: reads only `(user_id, email, full_name, is_active)` and updates only `(email, full_name)` on `Users`; reads all `Payments` columns **except** `card_token_enc`; updates only `(order_status)` on `Orders`.
3. **Attribute-Based Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`):**
   - **12 RLS policies** across `Users`, `Products`, `Orders`, and `Order_Items` enforce multi-tenant isolation inside the DBMS engine itself:
     - Customers see and update **only their own active profile** (`db_username = current_user AND is_active = TRUE`).
     - Customers see **only active products** (`is_active = TRUE`), hiding discontinued SKUs.
     - Customers read/insert **only their own orders** (`user_id = luxmart.current_app_user_id()`).
     - Customers insert order items **only into their own `'pending'` orders** (`EXISTS (... AND o.order_status = 'pending')`).
4. **Value-Level Order State Machine (FSM) & Auto-Restock Triggers:**
   - `trg_orders_before_update` enforces a strict role-aware FSM: terminal states (`'delivered'`, `'cancelled'`) are immutable; `role_support` can only cancel non-shipped orders; `svc_payment` can only transition `'pending'` orders to `'paid'` (strictly requiring `payment_verified = TRUE`) or `'cancelled'`; and `role_inventory` can only advance **payment-verified** orders along `paid -> processing/shipped -> delivered` (blocking unpaid shipping fraud).
   - `trg_orders_after_cancel_restock` automatically restores reserved product `stock_quantity` atomically whenever an order transitions to `'cancelled'`.
   - To ensure accurate actor attribution inside `SECURITY DEFINER` triggers (`ADR-008`), `03b_fix_security_definer_actor.sql` resolves the invoking principal via `COALESCE(NULLIF(current_setting('role', true), 'none'), session_user)`.

### 4.2 Design Trade-Off Note on `dba_admin` Table Ownership
To allow `dba_admin` to execute DDL migrations and logical `pg_dump` backups without `SUPERUSER`, `dba_admin` owns the five business tables (`Users`, `Products`, `Orders`, `Order_Items`, `Payments`) and has a `FOR ALL` RLS policy (`pol_*_dba_all`) plus read-only `SELECT` on `Audit_Log` and its sequence (`04b_grant_audit_seq_select.sql`). While this technically grants `dba_admin` DML access to business tables (slightly broader than "schema management only"), **confidential columns (`shipping_address_enc`, `card_token_enc`) remain cryptographically unreadable without the external key**, `password_hash` is bcrypt-hashed, and `Audit_Log` is owned by `postgres` so any rogue DBA query/modification is permanently hash-chained and cannot be erased.

**Implementation Artifacts:**
- `luxmartdb/sql/01_init_db_and_roles.sql`, `01b_init_schemas_and_ext.sql`
- `luxmartdb/sql/03_triggers_and_audit.sql`, `03b_fix_security_definer_actor.sql`
- `luxmartdb/sql/04_access_control_and_rls.sql`, `04b_grant_audit_seq_select.sql`

---

## 5. Database Setup & Multi-Role Demonstration

### 5.1 Atomic Deployment Pipeline
The database is provisioned reproducibly using versioned, atomic SQL migrations executed with `-v ON_ERROR_STOP=1` (automated in `luxmartdb/setup_luxmartdb.sh`):
1. `01_init_db_and_roles.sql` — Create `dba_admin`, 3 RBAC groups, `svc_payment`, 4 representative login accounts (`cust_alice`, `cust_bob`, `inv_erik`, `sup_claire`), and `luxmartdb` database with `PUBLIC` revoked.
2. `01b_init_schemas_and_ext.sql` — Lock down `public` schema, create `luxmart` & `ext`, install `pgcrypto` and `sslinfo`, pin `search_path`.
3. `02_schema.sql` — Create all 6 tables, `CHECK` constraints, `ON DELETE RESTRICT` foreign keys, and indexes.
4. `03_triggers_and_audit.sql` + `03b_fix_security_definer_actor.sql` — Install ACID stock-locking, price/order/payment guards, and SHA-256 hash-chained auditing.
5. `04_access_control_and_rls.sql` + `04b_grant_audit_seq_select.sql` — Apply exact column-level grants and 12 `FORCE RLS` policies.
6. `05_seed_end_to_end.sh` — Populate representative data using **each subject's own TLS 1.3 login** (proving least privilege works end-to-end without superuser bypass):
   - `dba_admin` registers 4 accounts (`cust_alice`, `cust_bob`, `inv_erik`, `sup_claire`) with `bcrypt` hashes and AES-256 encrypted addresses.
   - `inv_erik` populates 5 products (4 active including 1 limited-edition unit with `stock_quantity = 1` for race testing, plus 1 discontinued SKU `LUX-OLD-999` with `is_active = FALSE`).
   - `cust_alice` places Order #1 (`1× LUX-KB-001` + `2× LUX-YK-002`, trigger auto-computes `total_amount = 248.90` and deducts stock).
   - `cust_bob` places Order #2 (`1× LUX-MN-003`, `total_amount = 399.00`, stays `'pending'`).
   - `svc_payment` records an AES-256 encrypted payment for Order #1 (`TXN-20261121-0001`, `'captured'`) and marks Order #1 `'paid'` + `payment_verified = TRUE`.
   - `inv_erik` ships Order #1 (`order_status = 'shipped'`, `shipping_tracking = 'LU-POST-2026-88412'`).

### 5.2 Two-User Interactive Demonstration
`luxmartdb/docs/demo_2_users.sh` demonstrates live enforcement across two contrasting principals over CA-verified TLS 1.3 (plus DBA audit verification):
- **Transport Perimeter:** Plaintext `sslmode=disable` rejected (`no encryption`) vs. `sslmode=verify-full` accepted (`TLSv1.3:TLS_AES_256_GCM_SHA384`).
- **User 1 (`cust_alice` / `role_customer`):** Sees only her own profile (1/4 rows) and active catalogue (4/5 products); blocked from `Payments`, `Audit_Log`, `Users.role_type` escalation, and forged `unit_price = 0.01`.
- **User 2 (`sup_claire` / `role_support`):** Reads customer contact info and payment settlement metadata across accounts; blocked from `Payments.card_token_enc` and `Users.password_hash`; blocked by trigger from marking Order #2 `'paid'`, while legitimately allowed to set `'cancelled'` (rolled back cleanly).
- **Audit Proof (`dba_admin`):** Verifies the intact SHA-256 `Audit_Log` hash chain and proves even `dba_admin` receives `permission denied` when attempting `DELETE FROM luxmart.audit_log` or `ALTER ROLE dba_admin WITH SUPERUSER`.

---

## 6. Encryption

To protect confidentiality and integrity across every trust boundary (**in transit**, **in authentication**, **at rest in the database**, and **at rest in backups**), we implemented a 4-tier cryptographic architecture:

| Layer | Protected Asset | Mechanism / Algorithm | Justification |
| :--- | :--- | :--- | :--- |
| **1. Data in Transit & mTLS 2FA** | All client–server & replication traffic; critical `svc_payment` & `dba_admin` logins | **TLS 1.3** (`TLS_AES_256_GCM_SHA384`), dedicated **RSA-4096 Root CA**, `hostnossl ... reject`, plus **Mutual TLS (`clientcert=verify-full`)** with dedicated RSA-4096 client certificates for `dba_admin` and `svc_payment` | Eliminates plaintext sniffing and TLS downgrade (`TH-01`); TLS 1.3 provides ECDHE forward secrecy + AEAD integrity; mTLS provides **two-factor authentication** (client private key + SCRAM password) so stolen privileged passwords alone cannot log in. |
| **2. Authentication & Passwords** | DB login credentials; `Users.password_hash` | DB auth: **`scram-sha-256`**; App passwords: **`bcrypt` (`ext.gen_salt('bf', 12)`)** | SCRAM-SHA-256 avoids sending plaintext passwords or weak MD5 hashes; adaptive per-user salted `bcrypt` (cost=12) resists GPU rainbow-table and brute-force cracking even if `Users` leaks. |
| **3. Selective Column-Level Data at Rest** | `Users.shipping_address_enc` (GDPR PII); `Payments.card_token_enc` (Financial) | **`pgcrypto` `ext.pgp_sym_encrypt(..., 'cipher-algo=aes256')`** with an externalized 256-bit key (`certs/luxmart_data.key`, mode `0600`) | **Why selective column encryption instead of TDE alone?** Transparent Data Encryption (TDE) only protects stolen disks — any authorized SQL query or rogue DBA still sees plaintext. Encrypting only confidential columns keeps keys/indexes (`user_id`, `order_id`, `sku`, `email`, `order_status`) fast and queryable while keeping PII and card tokens cryptographically opaque to SQL queries lacking the external key (Kerckhoffs's Principle). |
| **4. Backup Archives at Rest** | Logical `pg_dump` backups | **OpenSSL `aes-256-cbc` + PBKDF2 (`600,000` iterations) + random salt** + **SHA-256 checksum** (`backup_gpg.pass`, mode `0600`) | Prevents offline exposure of full database dumps if backup storage is stolen or leaked; plaintext dump is immediately deleted after encryption; SHA-256 verifies archive integrity prior to restore. |

**Key Management Hygiene:** All private keys (`luxmart-ca.key`, `server.key`), the symmetric data key (`luxmart_data.key`), and the backup passphrase (`backup_gpg.pass`) are stored strictly **outside the database** with `chmod 600` permissions and excluded from version control and submission archives via `.gitignore`.

---

## 7. Testing, Backup & Recovery

### 7.1 Three-Pillar Automated Security Testing & Fuzzing
We implemented an automated verification framework covering **Structural**, **Functional (ACID)**, and **Security** testing plus **Grammar-Based SQLi Fuzzing** and **Log Anomaly Monitoring**:

| Test Suite / ID | Category | What Was Verified | Observed Result |
| :--- | :--- | :--- | :--- |
| **`T-14`** (`run_all_tests.sh`) | Structural | Exact schema topology: 6 tables, 12 RLS policies, **10 triggers** (incl. auto-restock), `PUBLIC` DB connect = `false` | **PASS** (`6,12,10,false`) |
| **`T-01` – `T-04`** (`run_all_tests.sh`) | Security (Customer) | RLS isolation (0 foreign users/orders, 0 inactive products), `Payments`/`Audit_Log` denied, `role_type` escalation denied, forged `unit_price` & non-pending insert blocked | **PASS** (4/4) |
| **`T-05` – `T-08`** (`run_all_tests.sh`) | Security (Staff & Program) | Inventory denied `Users`/`Payments`; `svc_payment` cannot `UPDATE`/`DELETE` `Payments`; Support hidden from `card_token_enc`/`password_hash`, blocked from `'paid'`, allowed `'cancelled'` | **PASS** (4/4) |
| **`T-09`** (`run_all_tests.sh`) | Security (DBA SoD) | `dba_admin` blocked from `DELETE FROM audit_log` and `ALTER ROLE ... WITH SUPERUSER` | **PASS** |
| **`T-10` & `T-12`** (`run_all_tests.sh`) | Crypto & Audit | Plaintext TCP rejected, TLS 1.3 verified; AES-256 decrypt succeeds with valid key and fails with wrong key; `bcrypt` match = `t`; SHA-256 audit chain intact | **PASS** (2/2) |
| **`T-11`** (`run_all_tests.sh`) | Functional (ACID Race) | `cust_alice` and `cust_bob` concurrently attempt to purchase the last 1 unit of `LUX-LIM-004` (`stock_quantity = 1`) | **PASS** (Alice commits `RC=0`, Bob cleanly aborts `RC=3`, `final_stock = 0`, no oversell) |
| **`T-15`** (`run_all_tests.sh`) | Security & Business Integrity (FSM) | `inv_erik` blocked from shipping unpaid Order #2 (`payment_verified = FALSE`); `svc_payment` blocked from setting `'paid'` without `payment_verified = TRUE`; cancelling Order #2 atomically restocks `product_id = 3` by `+1` | **PASS** |
| **`T-16`** (`run_all_tests.sh`) | Transport Auth (mTLS 2FA) | `dba_admin` and `svc_payment` rejected with valid password when client cert is missing; accepted with CA-signed client cert (`CN=svc_payment`) | **PASS** |
| **`T-17`** (`run_all_tests.sh`) | Availability (Anti-DoS) & Privacy | Verified `8s/4s/30s` timeouts, role `CONNECTION LIMIT` (`5`/`10`), `cust_alice` denied `Users.password_hash`, and runaway `pg_sleep(9)` killed by `statement_timeout` | **PASS** |
| **`T-13`** (`grammar_sqli_fuzzer.py`) | Fuzzing / SQLi | Context-free BNF grammar generates 60 structured attack payloads (tautologies, `UNION SELECT`, stacked DDL `DROP`/`CREATE`, malformed emails/XSS) × 2 paths (prepared statement + direct DB perimeter) = **120 executions** | **PASS** (`0` leaks, `0` CHECK bypasses, `60/60` malformed writes rejected, schema intact) |
| **Monitoring** (`security_monitor.sh`) | Detection & Forensics | Parses `/var/log/postgresql/postgresql-18-main.log` for failed logins (brute-force threshold `>= 3`), rejected non-TLS attempts, permission denials, DDL count, and live `verify_audit_log_chain()` | **PASS** (Alerts triggered accurately; 100% intact hash chain) |

### 7.2 Backup Strategy (Tailored to Sensitivity, Update Frequency & Availability)

| Factor | LuxMartDB Profile | Implication for Backup Strategy |
| :--- | :--- | :--- |
| **Data Sensitivity** | High/Critical (GDPR PII, financial payment records, forensic audit chain) | Backups must be **encrypted at rest**, integrity-verified (`SHA-256`), and taken by non-superuser `dba_admin` over **TLS 1.3** (`hostssl`). |
| **Update Frequency** | Continuous transactional writes (orders, inventory deductions, payments, audit entries) | Daily dumps alone risk up to 24h of lost orders; **continuous WAL archiving** is essential to minimize RPO. |
| **System Availability** | Online e-commerce shop requiring low downtime without blocking live shoppers | Online non-blocking backups (`pg_dump` MVCC snapshot + `pg_basebackup` streaming) with fast recovery targets. |

**Target SLA & 3-Tier Backup Schedule:**
- **RPO (Recovery Point Objective):** `<= 5 minutes` (via continuous WAL segment archiving for Point-in-Time Recovery).
- **RTO (Recovery Time Objective):** `<= 30 minutes` (via fast restore from encrypted logical dump or physical base backup + WAL replay).
- **Retention & 3-2-1 Rule:** 3 copies, 2 distinct media types, 1 encrypted off-site copy (e.g., object storage with immutability/WORM lock in production).

| Tier | Backup Type | Tool & Encryption | Schedule / Frequency | Retention | Primary Use Case |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1** | **Encrypted Logical Full Backup** | `pg_dump --format=custom --compress=6 --enable-row-security` + OpenSSL `AES-256-CBC` (PBKDF2 600k) + `SHA-256` | **Daily** at 02:00 UTC | 30 days | Granular table/schema recovery, cross-version migration, verifiable DR drills |
| **Tier 2** | **Physical Base Backup** | `pg_basebackup -Ft -z -X stream -c fast` (over TLS 1.3 replication as `dba_admin`) | **Weekly** (Sunday 01:00 UTC) | 4 weeks | Full cluster rebuild & baseline anchor for PITR |
| **Tier 3** | **Continuous WAL Archiving (Incremental / PITR)** | PostgreSQL `wal_level = replica`, `archive_mode = on`, `archive_command` | **Continuous** (per 16 MB segment / `pg_switch_wal()`) | 14 days | Exact timestamp recovery prior to accidental `DROP` or malicious corruption |

### 7.3 Live Backup & Disaster-Recovery Verification
- `luxmartdb/backups/backup_luxmartdb.sh` executes all three tiers end-to-end (`pg_dump` + OpenSSL AES-256 encryption + SHA-256 checksum, `pg_basebackup`, and `pg_switch_wal()`).
- `luxmartdb/backups/restore_drill.sh` automates recovery verification: validates the SHA-256 checksum → decrypts the AES-256 archive → provisions an isolated `luxmartdb_restore_test` database → runs `pg_restore` → verifies **100% row-count parity across all 6 tables** (`users`, `products`, `orders`, `order_items`, `payments`, `audit_log`) → re-runs `luxmart.verify_audit_log_chain()` inside the restored DB → drops the temporary test DB.

---

## 8. Real-World Interaction, Residual Risks & Future Hardening

### 8.1 How Real-World Users Interact with LuxMartDB
In production, **end-users never connect directly via `psql`**. Instead:
1. **Shoppers & Staff** interact through a **Web / Mobile Frontend → HTTPS (TLS 1.3) → Backend API Server**.
2. The backend authenticates users (e.g., via OAuth2/OIDC + MFA + `bcrypt` verification), validates business payloads, and executes **strictly parameterized SQL queries** through a connection pool (e.g., **PgBouncer**).
3. To preserve PostgreSQL's database-layer Defense in Depth (RBAC + RLS), the backend either connects using dedicated per-service credentials (e.g., `svc_payment`, `role_inventory`, `role_support`) or executes transaction-scoped `SET LOCAL ROLE` / session context bindings (`SET LOCAL app.current_user_id = ...`) so that even if an API endpoint has an application-level authorization bug (IDOR) or SQL injection vulnerability, **PostgreSQL's own RLS, column grants, and triggers still block unauthorized access**.

### 8.2 Residual Risks in the Current Implementation & Remediation Roadmap

| # | Residual Risk in Current Lab Implementation | Impact | Production Remediation |
| :---: | :--- | :--- | :--- |
| **R-01** | **Local Static Key Files (`0600`) & No Automatic Key Rotation:** `luxmart_data.key` and `backup_gpg.pass` reside on the same host filesystem as PostgreSQL; compromising root OS access exposes both ciphertexts and keys. | High | Migrate to an external **KMS / HSM** (e.g., HashiCorp Vault, AWS KMS) with envelope encryption, memory-only key retrieval, and periodic key rotation. |
| **R-02** | **Unencrypted Physical Backups & WAL Archive:** Logical dumps are AES-256 encrypted, but `pg_basebackup` tarballs (`base.tar.gz`) and `/var/lib/postgresql/18/wal_archive/` rely only on OS `0700`/`0600` permissions (no standalone encryption or off-site replication). | High | Adopt **pgBackRest** with native AES-256-CBC repository encryption for both physical backups and WAL segments, streaming to immutable (WORM) off-site object storage. |
| **R-03** | **No Full-Disk / Tablespace Encryption (TDE):** Non-encrypted columns (`email`, `full_name`, `Orders`, WAL buffers, temp files) remain plaintext on disk blocks if physical media is stolen. | Medium | Combine our column-level encryption with OS-level **LUKS / dm-crypt** full-disk encryption (defense in depth for both storage media theft and SQL-level insider threats). |
| **R-04** | **Single-Node Architecture & OS `postgres` Superuser Concentration:** A single PostgreSQL host is a single point of failure (availability), and an attacker who gains OS `root`/`postgres` access could still tamper with the DB or `Audit_Log` locally. | High | Deploy **streaming replication + automatic failover (Patroni)** across availability zones; forward PostgreSQL & `Audit_Log` events in real time to an external **append-only SIEM** so local root compromise cannot hide tampering. |
| **R-05** | **Demo Passwords & No DB-Native Login Rate Limiting:** Lab scripts embed localhost demo passwords for reproducibility, and while `dba_admin`/`svc_payment` enforce mTLS (`clientcert=verify-full`) and all roles have `CONNECTION LIMIT` + query timeouts, PostgreSQL lacks native brute-force account lockout. | Medium | Eliminate hardcoded credentials via Secrets Manager; extend mTLS or OIDC/MFA to staff portals; enforce `fail2ban` / WAF login rate limiting and lockout at the identity provider. |
| **R-06** | **DBA Business-Table Ownership Scope:** `dba_admin` owns the 5 business tables for DDL/backup convenience, allowing read/write on non-encrypted business columns. | Low–Med | In high-security environments, separate schema-migration pipelines (CI/CD service account) from operational read-only monitoring/backup roles (`pg_read_all_data` or dedicated backup agent). |
