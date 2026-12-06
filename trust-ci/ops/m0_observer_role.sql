-- GZDEV-343 owner step: let Trust CI append M0 authority observations.
--
-- Run once against the Factory PostgreSQL database (the database that owns the
-- factory schema), as a superuser or the factory schema owner:
--
--   psql -h <factory-db-host> -d <factory-db> \
--     -f trust-ci/ops/m0_observer_role.sql
--
-- This file is deliberately NOT a migration:
--   * it lives outside trust-ci/sql/NNN_*.sql, so `adaptive-trust-ci migrate`
--     (Trust CI database) never applies it;
--   * it lives outside factory/src/getzilla_factory/resources/, so the Factory
--     schema and its migration history stay untouched;
--   * it changes no existing role: factory_runtime keeps its SELECT-only
--     access, and the new m0_observer role receives exactly one privilege
--     (INSERT on factory.m0_authority_observations) with no SELECT, UPDATE,
--     DELETE or schema management.
--
-- The role is created LOGIN without a password. The owner sets the password
-- after this file, in an interactive psql on the same database:
--
--   \password m0_observer
--
-- psql asks for it twice and sends to the server only the SCRAM verifier.
-- The password stays out of the shell history, of the process list and of the
-- server log. Do not pass it with psql -v or ALTER ROLE ... PASSWORD.

BEGIN;

DO $do$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'm0_observer') THEN
    CREATE ROLE m0_observer LOGIN;
  END IF;
END
$do$;

ALTER ROLE m0_observer NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

REVOKE ALL ON SCHEMA factory FROM m0_observer;
GRANT USAGE ON SCHEMA factory TO m0_observer;

REVOKE ALL ON TABLE factory.m0_authority_observations FROM m0_observer;
GRANT INSERT ON TABLE factory.m0_authority_observations TO m0_observer;

COMMIT;

-- Verify the grant surface (expect exactly one INSERT row and nothing else):
--   SELECT privilege_type, table_name FROM information_schema.role_table_grants
--   WHERE grantee = 'm0_observer' AND table_schema = 'factory';
