#!/usr/bin/env bash
set -euo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
TS="$(date +%Y%m%d_%H%M%S)"
CA_CERT="${CERT_DIR}/luxmart-ca.crt"
DBA_MTLS="sslcert=${CERT_DIR}/client_dba_admin.crt sslkey=${CERT_DIR}/client_dba_admin.key"
PASS_FILE="${CERT_DIR}/backup_gpg.pass"
LOGICAL_DIR="${LUXMART_DIR}/backups/logical"
PHYS_DIR="${LUXMART_DIR}/backups/physical/base_${TS}"

echo "=== [A] Logical Backup (pg_dump as non-superuser dba_admin over mTLS TLS 1.3) ==="
mkdir -p "${LOGICAL_DIR}"
DUMP_RAW="${LOGICAL_DIR}/luxmartdb_${TS}.dump"
DUMP_ENC="${DUMP_RAW}.enc"

PGPASSWORD='Dba#LuxMart2026!Admin' pg_dump \
    "host=localhost dbname=luxmartdb user=dba_admin sslmode=verify-full sslrootcert=${CA_CERT} ${DBA_MTLS}" \
    --schema=luxmart --format=custom --compress=6 --enable-row-security \
    --file="${DUMP_RAW}"

# Encrypt logical dump at rest with OpenSSL AES-256-CBC + PBKDF2 (600,000 iterations) & remove plaintext
openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
    -pass "file:${PASS_FILE}" \
    -in "${DUMP_RAW}" -out "${DUMP_ENC}"
rm -f "${DUMP_RAW}"
chmod 600 "${DUMP_ENC}"
sha256sum "${DUMP_ENC}" > "${DUMP_ENC}.sha256"
echo "Encrypted logical backup created: $(basename "${DUMP_ENC}") ($(du -h "${DUMP_ENC}" | cut -f1))"
cat "${DUMP_ENC}.sha256"

echo "=== [B] Physical Base Backup (pg_basebackup as dba_admin over mTLS TLS 1.3 replication) ==="
mkdir -p "${PHYS_DIR}"
PGPASSWORD='Dba#LuxMart2026!Admin' pg_basebackup \
    -d "host=localhost user=dba_admin sslmode=verify-full sslrootcert=${CA_CERT} ${DBA_MTLS}" \
    -D "${PHYS_DIR}" -Ft -z -X stream -c fast
chmod 700 "${PHYS_DIR}"
ls -lh "${PHYS_DIR}"

echo "=== [C] Force WAL Segment Switch & Verify Continuous PITR Archive ==="
sudo -u postgres psql -d luxmartdb -tA -c "SELECT pg_switch_wal();"
sleep 1
sudo ls -lh /var/lib/postgresql/18/wal_archive/ | tail -n 10
