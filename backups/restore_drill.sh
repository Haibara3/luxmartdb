#!/usr/bin/env bash
set -euo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS_FILE="${LUXMART_DIR}/certs/backup_gpg.pass"
LATEST_ENC="$(ls -t "${LUXMART_DIR}/backups/logical/"*.dump.enc | head -n 1)"
TMP_DUMP="/tmp/luxmartdb_restore_verify.dump"

echo "================================================================================"
echo "  LuxMartDB Live Disaster-Recovery Verification Drill"
echo "================================================================================"
echo "1. Verifying SHA-256 checksum of encrypted backup archive..."
sha256sum -c "${LATEST_ENC}.sha256"

echo "2. Decrypting OpenSSL AES-256-CBC backup archive..."
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
    -pass "file:${PASS_FILE}" \
    -in "${LATEST_ENC}" -out "${TMP_DUMP}"
chmod 600 "${TMP_DUMP}"

echo "3. Provisioning isolated recovery database (luxmartdb_restore_test)..."
sudo -u postgres psql -v ON_ERROR_STOP=1 <<'SQL'
DROP DATABASE IF EXISTS luxmartdb_restore_test;
CREATE DATABASE luxmartdb_restore_test OWNER dba_admin ENCODING 'UTF8';
SQL
sudo -u postgres psql -d luxmartdb_restore_test -v ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA ext AUTHORIZATION postgres;
CREATE EXTENSION pgcrypto SCHEMA ext;
CREATE EXTENSION sslinfo  SCHEMA ext;
SQL

echo "4. Restoring schema, data, triggers, RLS & Audit_Log via pg_restore..."
sudo -u postgres pg_restore -d luxmartdb_restore_test --no-comments < "${TMP_DUMP}"
rm -f "${TMP_DUMP}"

echo "5. Comparing row counts (Live luxmartdb vs. Restored luxmartdb_restore_test):"
COUNT_SQL="SELECT 'users' AS tbl, count(*) FROM luxmart.users
UNION ALL SELECT 'products', count(*) FROM luxmart.products
UNION ALL SELECT 'orders', count(*) FROM luxmart.orders
UNION ALL SELECT 'order_items', count(*) FROM luxmart.order_items
UNION ALL SELECT 'payments', count(*) FROM luxmart.payments
UNION ALL SELECT 'audit_log', count(*) FROM luxmart.audit_log
ORDER BY 1;"

LIVE_COUNTS=$(sudo -u postgres psql -d luxmartdb -tA -c "$COUNT_SQL")
REST_COUNTS=$(sudo -u postgres psql -d luxmartdb_restore_test -tA -c "$COUNT_SQL")
echo "--- Live luxmartdb ---"
echo "$LIVE_COUNTS"
echo "--- Restored luxmartdb_restore_test ---"
echo "$REST_COUNTS"

echo "6. Verifying SHA-256 Audit_Log hash chain inside restored database:"
REST_CHAIN=$(sudo -u postgres psql -d luxmartdb_restore_test -tA -c "SELECT is_valid || ' | ' || message FROM luxmart.verify_audit_log_chain();")
echo "   Restored Audit Chain: ${REST_CHAIN}"

echo "7. Cleaning up temporary verification database..."
sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DROP DATABASE luxmartdb_restore_test;"

if [ "$LIVE_COUNTS" = "$REST_COUNTS" ] && echo "$REST_CHAIN" | grep -qE "^(t|true) \|"; then
    echo "[PASS] DISASTER RECOVERY DRILL: 100% row parity & intact SHA-256 audit chain verified!"
else
    echo "[FAIL] DISASTER RECOVERY DRILL: Mismatch detected!"
    exit 1
fi
echo "================================================================================"
