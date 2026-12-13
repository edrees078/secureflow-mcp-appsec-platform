-- ==============================================================================
-- SecureFlow — Disposable OWASP ZAP Assessment PostgreSQL 17 Initialization
-- ==============================================================================
-- Executed only inside the isolated `secureflow-zap-test` Compose project
-- (`secureflow-zap-postgres` on port 15433) with a dedicated ephemeral volume.
-- `POSTGRES_DB` already creates `secureflow_zap_test`; this initializes `keycloak`.
-- Never touches `secureflow_dev` or historical `secureflow_test`.
-- ==============================================================================

CREATE DATABASE keycloak;
