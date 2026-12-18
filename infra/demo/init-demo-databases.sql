-- ==============================================================================
-- SecureFlow — Isolated Production-Like Demo PostgreSQL 17 Initialization (8B.1)
-- ==============================================================================
-- Executed only inside the isolated `secureflow-demo` Compose project
-- (`secureflow-demo-postgres`) backed by the dedicated `demo_postgres_data` volume.
-- `POSTGRES_DB` initializes `secureflow_demo`; this creates `keycloak_demo`.
-- Never touches developer `secureflow_dev` or canonical `secureflow_test`.
-- ==============================================================================

CREATE DATABASE keycloak_demo;
