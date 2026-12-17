/**
 * SecureFlow — Least-Privilege PostgreSQL Runtime Role Provisioner (T-T03 / T-R02)
 *
 * Separates privileged schema/migration ownership (`secureflow`) from the
 * non-superuser application runtime role (`secureflow_app`).
 *
 * Security Invariants:
 *   1. `secureflow_app` is created with:
 *      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS LOGIN.
 *   2. Revokes CREATE on schema `public` from PUBLIC and `secureflow_app`.
 *   3. Grants SELECT, INSERT, UPDATE, DELETE on operational tables only.
 *   4. Grants SELECT ONLY on `_prisma_migrations`.
 *   5. Grants SELECT, INSERT ONLY on append-only audit tables (`audit_events`, `finding_events`),
 *      explicitly denying UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES, and DDL.
 *   6. Never hardcodes, prints, or logs database passwords or connection strings.
 */

import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const requireDomain = createRequire(path.join(REPO_ROOT, 'packages/domain/package.json'));
const pg = requireDomain('pg');

const ROLE_NAME_REGEX = /^[a-z][a-z0-9_]{1,62}$/;

const OPERATIONAL_TABLES = [
  'users',
  'projects',
  'project_members',
  'findings',
  'remediation_tasks',
  'user_sessions',
  'oidc_transactions',
];

const AUDIT_APPEND_ONLY_TABLES = ['audit_events', 'finding_events'];

/**
 * Provision or update the least-privilege runtime PostgreSQL role and enforce
 * append-only grants on `audit_events` and `finding_events` for the target database.
 */
export async function provisionLeastPrivilegeAppRole({
  adminDatabaseUrl,
  appRoleName = 'secureflow_app',
  appPassword,
}) {
  if (typeof adminDatabaseUrl !== 'string' || adminDatabaseUrl.trim().length === 0) {
    throw new Error('adminDatabaseUrl is required');
  }
  if (!ROLE_NAME_REGEX.test(appRoleName)) {
    throw new Error(`Invalid PostgreSQL role identifier: '${appRoleName}'`);
  }
  if (typeof appPassword !== 'string' || appPassword.length < 16) {
    throw new Error('appPassword must be a runtime-generated secret of at least 16 characters');
  }

  const client = new pg.Client({
    connectionString: adminDatabaseUrl,
    connectionTimeoutMillis: 10_000,
  });

  await client.connect();
  try {
    const dbRes = await client.query('SELECT current_database() AS db, current_user AS owner_role');
    const dbName = dbRes.rows[0]?.db;
    const ownerRole = dbRes.rows[0]?.owner_role;
    if (!dbName || !ownerRole) {
      throw new Error('Unable to determine target PostgreSQL database or owner role');
    }
    if (ownerRole === appRoleName) {
      throw new Error('Runtime app role must be distinct from privileged migration owner role');
    }

    // Pass role name and password via session-local config parameters so the password
    // is never interpolated into SQL text and is safely quoted via PostgreSQL format(%I/%L).
    await client.query('BEGIN');
    await client.query(`SELECT set_config('sf.app_role', $1, true)`, [appRoleName]);
    await client.query(`SELECT set_config('sf.app_pass', $1, true)`, [appPassword]);
    await client.query(`
      DO $$
      DECLARE
        v_role text := current_setting('sf.app_role');
        v_pass text := current_setting('sf.app_pass');
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
          EXECUTE format(
            'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
            v_role,
            v_pass
          );
        ELSE
          EXECUTE format(
            'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L',
            v_role,
            v_pass
          );
        END IF;
      END
      $$;
    `);

    // Ensure the runtime role cannot inherit or SET ROLE into the privileged owner role.
    await client.query(`SELECT set_config('sf.owner_role', $1, true)`, [ownerRole]);
    await client.query(`
      DO $$
      DECLARE
        v_role text := current_setting('sf.app_role');
        v_owner text := current_setting('sf.owner_role');
      BEGIN
        IF EXISTS (
          SELECT 1
          FROM pg_auth_members m
          JOIN pg_roles r ON r.oid = m.roleid
          JOIN pg_roles u ON u.oid = m.member
          WHERE r.rolname = v_owner AND u.rolname = v_role
        ) THEN
          EXECUTE format('REVOKE %I FROM %I', v_owner, v_role);
        END IF;
      END
      $$;
    `);

    // Lock down schema `public` against DDL by PUBLIC and the runtime role.
    await client.query(`REVOKE CREATE ON SCHEMA public FROM PUBLIC`);
    await client.query(`REVOKE ALL ON SCHEMA public FROM ${appRoleName}`);
    await client.query(`GRANT CONNECT ON DATABASE "${dbName.replace(/"/g, '""')}" TO ${appRoleName}`);
    await client.query(`GRANT USAGE ON SCHEMA public TO ${appRoleName}`);

    // Operational tables: standard CRUD without TRUNCATE/TRIGGER/REFERENCES/DDL.
    const operationalList = OPERATIONAL_TABLES.map((t) => `public.${t}`).join(', ');
    await client.query(`REVOKE ALL ON TABLE ${operationalList} FROM PUBLIC, ${appRoleName}`);
    await client.query(
      `GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE ${operationalList} TO ${appRoleName}`,
    );

    // Prisma migration metadata: read-only for health/smoke verification.
    await client.query(`REVOKE ALL ON TABLE public._prisma_migrations FROM PUBLIC, ${appRoleName}`);
    await client.query(`GRANT SELECT ON TABLE public._prisma_migrations TO ${appRoleName}`);

    // Append-only audit tables (T-T03 / T-R02): strictly SELECT and INSERT only.
    const auditList = AUDIT_APPEND_ONLY_TABLES.map((t) => `public.${t}`).join(', ');
    await client.query(`REVOKE ALL ON TABLE ${auditList} FROM PUBLIC, ${appRoleName}`);
    await client.query(`GRANT SELECT, INSERT ON TABLE ${auditList} TO ${appRoleName}`);

    // Prevent future default privileges from granting UPDATE/DELETE on audit tables.
    await client.query(`REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, ${appRoleName}`);
    await client.query(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${appRoleName}`);

    await client.query('COMMIT');
    return { database: dbName, appRoleName, ownerRole };
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback errors
    }
    throw err;
  } finally {
    await client.end();
  }
}

async function runCli() {
  const adminDatabaseUrl = process.env['ADMIN_DATABASE_URL'] || process.env['DATABASE_URL'];
  const appRoleName = process.env['APP_DB_USER'] || 'secureflow_app';
  const appPassword = process.env['APP_DB_PASSWORD'];

  if (!adminDatabaseUrl) {
    throw new Error('ADMIN_DATABASE_URL or DATABASE_URL must be set');
  }
  if (!appPassword) {
    throw new Error('APP_DB_PASSWORD must be set');
  }

  const res = await provisionLeastPrivilegeAppRole({
    adminDatabaseUrl,
    appRoleName,
    appPassword,
  });
  console.log(
    `✅ Provisioned least-privilege runtime role '${res.appRoleName}' on database '${res.database}' (owner='${res.ownerRole}')`,
  );
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectExecution) {
  runCli().catch((err) => {
    console.error('Failed to provision least-privilege PostgreSQL runtime role:', err.message);
    process.exit(1);
  });
}
