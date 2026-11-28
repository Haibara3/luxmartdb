#!/usr/bin/env bash
set -uo pipefail

LUXMART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${LUXMART_DIR}/certs"
LOG_FILE="/var/log/postgresql/postgresql-18-main.log"
CA_CERT="${CERT_DIR}/luxmart-ca.crt"

echo "================================================================================"
echo "  LuxMartDB Security Monitoring & Anomaly Detection Report"
echo "================================================================================"

FAILED_AUTH=$(sudo grep -c "password authentication failed" "$LOG_FILE" 2>/dev/null || true)
REJECTED_TLS=$(sudo grep -c "no encryption" "$LOG_FILE" 2>/dev/null || true)
PERM_DENIED=$(sudo grep -c "permission denied" "$LOG_FILE" 2>/dev/null || true)
DDL_EVENTS=$(sudo grep -cE "statement: (CREATE|ALTER|DROP|GRANT|REVOKE)" "$LOG_FILE" 2>/dev/null || true)

echo "1. Server Log Security Metrics ($LOG_FILE):"
echo "   - Failed authentication attempts : ${FAILED_AUTH}"
echo "   - Rejected non-TLS attempts      : ${REJECTED_TLS}"
echo "   - Permission denied errors       : ${PERM_DENIED}"
echo "   - Logged DDL/privilege statements: ${DDL_EVENTS}"

echo "2. Threshold-Based Anomaly Alerts:"
if [ "${FAILED_AUTH:-0}" -ge 3 ]; then
    echo "   [ALERT - HIGH] Possible credential brute-force detected (${FAILED_AUTH} failed logins >= threshold 3)!"
else
    echo "   [OK] Failed logins below alert threshold (${FAILED_AUTH} < 3)."
fi
if [ "${REJECTED_TLS:-0}" -ge 1 ]; then
    echo "   [ALERT - MED ] Unencrypted connection attempts blocked by pg_hba.conf (${REJECTED_TLS} events)."
fi

echo "3. Tamper-Evident Audit_Log Hash-Chain Integrity:"
PGPASSWORD='Dba#LuxMart2026!Admin' psql "host=localhost dbname=luxmartdb user=dba_admin sslmode=verify-full sslrootcert=${CA_CERT} sslcert=${CERT_DIR}/client_dba_admin.crt sslkey=${CERT_DIR}/client_dba_admin.key" \
  -c "SELECT is_valid, checked_rows, message FROM luxmart.verify_audit_log_chain();" \
  -c "SELECT db_user, table_name, operation, count(*) AS events FROM luxmart.audit_log GROUP BY 1,2,3 ORDER BY 4 DESC, 1 LIMIT 8;"
echo "================================================================================"
