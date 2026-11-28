#!/usr/bin/env bash
# ==============================================================================
# LuxMartDB One-Shot Deployment & Verification Script (PostgreSQL 18 on Linux/WSL2)
# Generates RSA-4096 CA/TLS certs + keys, deploys hardened PG 18 config,
# runs atomic SQL migrations + multi-role seeding, and executes all test/DR drills.
# ==============================================================================
set -euo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
LOG_DIR="${LUXMART_DIR}/logs"

echo "=== [1/6] Generating RSA-4096 CA, TLS 1.3 Server Cert & External Encryption Keys ==="
mkdir -p "${CERT_DIR}" "${LOG_DIR}"
openssl req -x509 -newkey rsa:4096 -nodes -days 365 \
  -keyout "${CERT_DIR}/luxmart-ca.key" -out "${CERT_DIR}/luxmart-ca.crt" \
  -subj "/C=LU/O=University of Luxembourg/OU=LuxMartDB/CN=LuxMartDB Root CA" 2>/dev/null

openssl req -newkey rsa:4096 -nodes \
  -keyout "${CERT_DIR}/server.key" -out "${CERT_DIR}/server.csr" \
  -subj "/C=LU/O=University of Luxembourg/OU=LuxMartDB/CN=localhost" 2>/dev/null

printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n" \
  > "${CERT_DIR}/server_ext.cnf"

openssl x509 -req -in "${CERT_DIR}/server.csr" \
  -CA "${CERT_DIR}/luxmart-ca.crt" -CAkey "${CERT_DIR}/luxmart-ca.key" -CAcreateserial \
  -out "${CERT_DIR}/server.crt" -days 365 -sha256 -extfile "${CERT_DIR}/server_ext.cnf" 2>/dev/null

# Mutual TLS (mTLS) client certificates for critical roles (dba_admin & svc_payment)
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n" \
  > "${CERT_DIR}/client_ext.cnf"
for role in dba_admin svc_payment; do
    openssl req -newkey rsa:4096 -nodes \
      -keyout "${CERT_DIR}/client_${role}.key" -out "${CERT_DIR}/client_${role}.csr" \
      -subj "/C=LU/O=University of Luxembourg/OU=LuxMartDB/CN=${role}" 2>/dev/null
    openssl x509 -req -in "${CERT_DIR}/client_${role}.csr" \
      -CA "${CERT_DIR}/luxmart-ca.crt" -CAkey "${CERT_DIR}/luxmart-ca.key" -CAcreateserial \
      -out "${CERT_DIR}/client_${role}.crt" -days 365 -sha256 -extfile "${CERT_DIR}/client_ext.cnf" 2>/dev/null
done

openssl rand -hex 32 > "${CERT_DIR}/luxmart_data.key"
openssl rand -base64 32 > "${CERT_DIR}/backup_gpg.pass"
chmod 600 "${CERT_DIR}/"*.key "${CERT_DIR}/backup_gpg.pass"
echo "Server cert, mTLS client certs (dba_admin, svc_payment) & keys generated in ${CERT_DIR}"

echo "=== [2/6] Installing Certs, WAL Archive & Hardened PostgreSQL 18 Configuration ==="
sudo mkdir -p /etc/postgresql/18/main/certs /var/lib/postgresql/18/wal_archive
sudo cp "${CERT_DIR}/luxmart-ca.crt" "${CERT_DIR}/server.crt" "${CERT_DIR}/server.key" /etc/postgresql/18/main/certs/
sudo chown -R postgres:postgres /etc/postgresql/18/main/certs /var/lib/postgresql/18/wal_archive
sudo chmod 700 /etc/postgresql/18/main/certs /var/lib/postgresql/18/wal_archive
sudo chmod 600 /etc/postgresql/18/main/certs/server.key

sudo cp "${LUXMART_DIR}/config/99-luxmartdb-security.conf" /etc/postgresql/18/main/conf.d/
sudo cp "${LUXMART_DIR}/config/pg_hba.conf.hardened" /etc/postgresql/18/main/pg_hba.conf
sudo chown postgres:postgres /etc/postgresql/18/main/conf.d/99-luxmartdb-security.conf /etc/postgresql/18/main/pg_hba.conf

sudo systemctl restart postgresql 2>/dev/null || sudo service postgresql restart
echo "PostgreSQL 18 restarted with hardened TLS 1.3 + WAL archiving config."

echo "=== [3/6] Resetting (if re-run) & Executing Atomic SQL Migrations ==="
sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'luxmartdb' AND pid <> pg_backend_pid();
DROP DATABASE IF EXISTS luxmartdb;
DROP ROLE IF EXISTS cust_alice, cust_bob, inv_erik, sup_claire, svc_payment, role_customer, role_inventory, role_support, dba_admin;
SQL

sudo -u postgres psql -v ON_ERROR_STOP=1 < "${LUXMART_DIR}/sql/01_init_db_and_roles.sql"
for f in 01b_init_schemas_and_ext.sql 02_schema.sql 03_triggers_and_audit.sql \
         03b_fix_security_definer_actor.sql 04_access_control_and_rls.sql 04b_grant_audit_seq_select.sql; do
    sudo -u postgres psql -d luxmartdb -v ON_ERROR_STOP=1 < "${LUXMART_DIR}/sql/${f}"
done

echo "=== [4/6] Running Multi-Role TLS 1.3 End-to-End Seeding ==="
chmod +x "${LUXMART_DIR}/sql/05_seed_end_to_end.sh" \
         "${LUXMART_DIR}/tests/run_all_tests.sh" \
         "${LUXMART_DIR}/tests/security_monitor.sh" \
         "${LUXMART_DIR}/backups/backup_luxmartdb.sh" \
         "${LUXMART_DIR}/backups/restore_drill.sh" \
         "${LUXMART_DIR}/docs/demo_2_users.sh" \
         "${LUXMART_DIR}/docs/demo_master_walkthrough.sh"

"${LUXMART_DIR}/sql/05_seed_end_to_end.sh"

echo "=== [5/6] Running Full Verification Suite, SQLi Fuzzer & Security Monitor ==="
"${LUXMART_DIR}/tests/run_all_tests.sh" | tee "${LOG_DIR}/test_suite_results.log"
python3 "${LUXMART_DIR}/tests/grammar_sqli_fuzzer.py" | tee "${LOG_DIR}/fuzzer_results.log"
"${LUXMART_DIR}/tests/security_monitor.sh" | tee "${LOG_DIR}/security_monitor.log"

echo "=== [6/6] Running 3-Tier Encrypted Backup & Live Disaster-Recovery Drill ==="
"${LUXMART_DIR}/backups/backup_luxmartdb.sh" | tee "${LOG_DIR}/backup_run.log"
"${LUXMART_DIR}/backups/restore_drill.sh" | tee "${LOG_DIR}/restore_drill.log"

echo ""
echo "================================================================================"
echo "  ALL LUXMARTDB DEPLOYMENT, TESTS, FUZZING, MONITOR & DR DRILLS COMPLETED!"
echo "  Next step for video recording: ${LUXMART_DIR}/docs/demo_2_users.sh"
echo "================================================================================"
