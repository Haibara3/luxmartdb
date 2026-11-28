-- ============================================================================
-- LuxMartDB Migration 04b: Allow non-superuser dba_admin to serialize Audit_Log
-- sequence state during pg_dump WITHOUT granting UPDATE/USAGE (ERR-005).
-- ============================================================================
GRANT SELECT ON SEQUENCE luxmart.audit_log_log_id_seq TO dba_admin;
