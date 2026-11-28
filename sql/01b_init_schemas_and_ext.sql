-- ============================================================================
-- LuxMartDB Migration 01b: Isolated Schemas & Cryptographic Extensions
-- Run inside luxmartdb as postgres
-- ============================================================================

-- Lock down default public schema completely
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- Dedicated application schema owned by dba_admin
CREATE SCHEMA luxmart AUTHORIZATION dba_admin;
REVOKE ALL ON SCHEMA luxmart FROM PUBLIC;
GRANT USAGE ON SCHEMA luxmart TO role_customer, role_inventory, role_support, svc_payment;

-- Dedicated read-only extensions schema owned by postgres (prevents object shadowing)
CREATE SCHEMA ext AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA ext FROM PUBLIC;
GRANT USAGE ON SCHEMA ext TO dba_admin, role_customer, role_inventory, role_support, svc_payment;

CREATE EXTENSION pgcrypto SCHEMA ext;
CREATE EXTENSION sslinfo  SCHEMA ext;

-- Fix database search_path so objects resolve deterministically without public schema
ALTER DATABASE luxmartdb SET search_path = luxmart, ext, pg_catalog;
