-- ==============================================================================
-- SecureFlow — First-Time PostgreSQL 17 Cluster Initialization
-- ==============================================================================
-- Executed automatically by official postgres:17-alpine entrypoint ONLY when
-- PGDATA is empty (first-time volume creation in CI or fresh developer clones).
-- Existing initialized developer volumes are never modified.
--
-- Creates:
--   1. 'keycloak'        — backing store for Keycloak 26.8.2 IAM container
--   2. 'secureflow_test' — isolated PostgreSQL 17 integration test database
-- ==============================================================================

CREATE DATABASE keycloak;
CREATE DATABASE secureflow_test;
