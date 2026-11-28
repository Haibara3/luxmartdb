-- ============================================================================
-- LuxMartDB Migration 01: Roles, Database, Schemas & Extensions
-- PostgreSQL 18 Community Edition
-- Note: Demo credentials below are for local lab reproducibility only.
-- ============================================================================

-- 1. Create non-superuser DBA role (CREATEROLE + REPLICATION for backups, NO SUPERUSER, NO BYPASSRLS)
CREATE ROLE dba_admin WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    CREATEROLE
    REPLICATION
    NOBYPASSRLS
    CONNECTION LIMIT 5
    PASSWORD 'Dba#LuxMart2026!Admin';

-- 2. Create functional RBAC group roles (NOLOGIN)
CREATE ROLE role_customer  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE role_inventory NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE role_support   NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

-- Allow dba_admin to manage role memberships WITHOUT inheriting or assuming those roles (Static SoD)
GRANT role_customer  TO dba_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT role_inventory TO dba_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT role_support   TO dba_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

-- 3. Create automated program role (Payment Service) with connection cap
CREATE ROLE svc_payment WITH
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOBYPASSRLS
    CONNECTION LIMIT 10
    PASSWORD 'Pay#LuxMart2026!Svc99';

-- 4. Create representative individual login accounts (2 customers for RLS isolation + 1 inventory + 1 support)
CREATE ROLE cust_alice WITH LOGIN CONNECTION LIMIT 5 IN ROLE role_customer  PASSWORD 'Alice#LuxMart2026!C1';
CREATE ROLE cust_bob   WITH LOGIN CONNECTION LIMIT 5 IN ROLE role_customer  PASSWORD 'Bob#LuxMart2026!C2';
CREATE ROLE inv_erik   WITH LOGIN CONNECTION LIMIT 5 IN ROLE role_inventory PASSWORD 'Erik#LuxMart2026!Inv';
CREATE ROLE sup_claire WITH LOGIN CONNECTION LIMIT 5 IN ROLE role_support   PASSWORD 'Claire#LuxMart2026!Sup';

-- 5. Create database owned by dba_admin and revoke implicit PUBLIC access (CFG-06)
CREATE DATABASE luxmartdb OWNER dba_admin ENCODING 'UTF8';
REVOKE ALL ON DATABASE luxmartdb FROM PUBLIC;
REVOKE ALL ON DATABASE postgres  FROM PUBLIC;

GRANT CONNECT ON DATABASE luxmartdb TO dba_admin, role_customer, role_inventory, role_support, svc_payment;
