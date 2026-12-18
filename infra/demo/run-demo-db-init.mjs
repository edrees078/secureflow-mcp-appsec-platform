/**
 * SecureFlow — One-Shot Privileged Demo DB Migrator & `secureflow_app` Provisioner (8B.1)
 *
 * Runs exclusively inside the ephemeral `secureflow-demo-db-init` container (`USER node`)
 * before `demo-api` and `demo-mcp` start:
 *   1. Enforces `validateDemoDatabaseInitConfig` safety checks (refuses `secureflow_dev`
 *      and `secureflow_test`).
 *   2. Applies Prisma ORM 7 migrations (`prisma migrate deploy`) using the owner connection.
 *   3. Provisions the restricted `secureflow_app` runtime role via the proven Phase 7
 *      `provisionLeastPrivilegeAppRole` mechanism (`T-T03` / `T-R02`).
 *   4. Optionally seeds disposable synthetic demo fixtures (`DEMO_SEED_SYNTHETIC=true`)
 *      aligned with the synthetic Keycloak realm users (`ON CONFLICT DO NOTHING`).
 *   5. Exits cleanly without printing passwords, tokens, or connection URIs.
 */

import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { provisionLeastPrivilegeAppRole } from '../../scripts/provision-app-db-role.mjs';
import {
  DEMO_SYNTHETIC_IDS,
  FORBIDDEN_DEMO_DATABASE_NAMES,
  validateDemoDatabaseInitConfig,
} from './demo-db-safety.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');
const DOMAIN_DIR = path.join(REPO_ROOT, 'packages/domain');
const requireDomain = createRequire(path.join(DOMAIN_DIR, 'package.json'));
const pg = requireDomain('pg');

async function verifyTargetDatabaseEngine(adminDatabaseUrl, expectedDbName) {
  const client = new pg.Client({
    connectionString: adminDatabaseUrl,
    connectionTimeoutMillis: 10_000,
  });
  await client.connect();
  try {
    const res = await client.query(
      'SELECT current_database() AS db, current_user AS usr, version() AS ver',
    );
    const row = res.rows[0];
    if (!row || row.db !== expectedDbName) {
      throw new Error(
        `Connected database mismatch: expected '${expectedDbName}', got '${String(row?.db)}'`,
      );
    }
    if (FORBIDDEN_DEMO_DATABASE_NAMES.has(String(row.db).toLowerCase())) {
      throw new Error(`Refusing forbidden database target '${row.db}'`);
    }
    if (!/PostgreSQL 17\b/i.test(String(row.ver))) {
      throw new Error(`Expected PostgreSQL 17 engine, got '${String(row.ver)}'`);
    }
    return { database: row.db, ownerUser: row.usr };
  } finally {
    await client.end();
  }
}

function runPrismaMigrateDeploy(adminDatabaseUrl) {
  const prismaPkgPath = requireDomain.resolve('prisma/package.json');
  const prismaCliPath = path.join(path.dirname(prismaPkgPath), 'build/index.js');

  execFileSync(process.execPath, [prismaCliPath, 'migrate', 'deploy'], {
    cwd: DOMAIN_DIR,
    env: {
      PATH: process.env['PATH'] ?? '/usr/local/bin:/usr/bin:/bin',
      HOME: '/tmp',
      NODE_ENV: 'production',
      DATABASE_URL: adminDatabaseUrl,
    },
    stdio: ['ignore', 'inherit', 'inherit'],
    timeout: 60_000,
  });
}

async function seedSyntheticDemoFixtures(adminDatabaseUrl, expectedDbName) {
  const client = new pg.Client({
    connectionString: adminDatabaseUrl,
    connectionTimeoutMillis: 10_000,
  });
  await client.connect();
  try {
    const check = await client.query('SELECT current_database() AS db');
    if (check.rows[0]?.db !== expectedDbName) {
      throw new Error('Database identity check failed prior to synthetic demo seeding');
    }

    await client.query('BEGIN');

    await client.query(
      `INSERT INTO public.users (id, sub, email, display_name, global_role, is_active, created_at, updated_at)
       VALUES
         ($1::uuid, $1, 'admin@secureflow.example', 'System Administrator (Synthetic Demo)', 'ADMIN'::global_role, true, NOW(), NOW()),
         ($2::uuid, $2, 'analyst@secureflow.example', 'Alice Analyst (Synthetic Demo)', 'ANALYST'::global_role, true, NOW(), NOW()),
         ($3::uuid, $3, 'dev@secureflow.example', 'Bob Developer (Synthetic Demo)', 'DEVELOPER'::global_role, true, NOW(), NOW()),
         ($4::uuid, $4, 'foreign-analyst@secureflow.example', 'Foreign Project Analyst (Synthetic Demo)', 'ANALYST'::global_role, true, NOW(), NOW())
       ON CONFLICT (id) DO NOTHING;`,
      [
        DEMO_SYNTHETIC_IDS.adminUserId,
        DEMO_SYNTHETIC_IDS.analystUserId,
        DEMO_SYNTHETIC_IDS.developerUserId,
        DEMO_SYNTHETIC_IDS.foreignAnalystUserId,
      ],
    );

    await client.query(
      `INSERT INTO public.projects (id, name, slug, description, is_active, created_by_id, created_at, updated_at)
       VALUES
         ($1::uuid, 'SecureFlow Alpha Demo Service', 'secureflow-alpha-demo', 'Synthetic authorized application project for local containerized demonstration.', true, $3::uuid, NOW(), NOW()),
         ($2::uuid, 'SecureFlow Beta Restricted Service', 'secureflow-beta-restricted', 'Synthetic isolated project verifying cross-project BOLA existence hiding.', true, $3::uuid, NOW(), NOW())
       ON CONFLICT (id) DO NOTHING;`,
      [
        DEMO_SYNTHETIC_IDS.alphaProjectId,
        DEMO_SYNTHETIC_IDS.betaProjectId,
        DEMO_SYNTHETIC_IDS.adminUserId,
      ],
    );

    await client.query(
      `INSERT INTO public.project_members (id, project_id, user_id, role, added_by_id, created_at, updated_at)
       VALUES
         ('eeeeeeee-eeee-4eee-8eee-eeeeeeeeee01'::uuid, $1::uuid, $3::uuid, 'ANALYST'::project_role, $6::uuid, NOW(), NOW()),
         ('eeeeeeee-eeee-4eee-8eee-eeeeeeeeee02'::uuid, $1::uuid, $4::uuid, 'DEVELOPER'::project_role, $6::uuid, NOW(), NOW()),
         ('eeeeeeee-eeee-4eee-8eee-eeeeeeeeee03'::uuid, $2::uuid, $5::uuid, 'ANALYST'::project_role, $6::uuid, NOW(), NOW())
       ON CONFLICT (project_id, user_id) DO NOTHING;`,
      [
        DEMO_SYNTHETIC_IDS.alphaProjectId,
        DEMO_SYNTHETIC_IDS.betaProjectId,
        DEMO_SYNTHETIC_IDS.analystUserId,
        DEMO_SYNTHETIC_IDS.developerUserId,
        DEMO_SYNTHETIC_IDS.foreignAnalystUserId,
        DEMO_SYNTHETIC_IDS.adminUserId,
      ],
    );

    await client.query(
      `INSERT INTO public.findings (
         id, project_id, title, description, severity, category, status,
         created_by_id, assigned_to_id, is_deleted, version, created_at, updated_at
       )
       VALUES
         (
           $1::uuid,
           $3::uuid,
           'Synthetic Demo Finding: Missing Cache-Control Header on Export Route',
           'Synthetic demonstration finding record containing no real vulnerability payload.',
           'MEDIUM'::finding_severity,
           'CONFIG_EXPOSURE'::finding_category,
           'IN_PROGRESS'::finding_status,
           $5::uuid,
           $6::uuid,
           false,
           1,
           NOW(),
           NOW()
         ),
         (
           $2::uuid,
           $4::uuid,
           'Synthetic Restricted Cross-Project Finding',
           'Synthetic unauthorized project finding that must remain hidden via 404 / RESOURCE_NOT_FOUND.',
           'HIGH'::finding_severity,
           'ACCESS_CONTROL'::finding_category,
           'OPEN'::finding_status,
           $7::uuid,
           NULL,
           false,
           1,
           NOW(),
           NOW()
         )
       ON CONFLICT (id) DO NOTHING;`,
      [
        DEMO_SYNTHETIC_IDS.alphaFindingId,
        DEMO_SYNTHETIC_IDS.betaFindingId,
        DEMO_SYNTHETIC_IDS.alphaProjectId,
        DEMO_SYNTHETIC_IDS.betaProjectId,
        DEMO_SYNTHETIC_IDS.analystUserId,
        DEMO_SYNTHETIC_IDS.developerUserId,
        DEMO_SYNTHETIC_IDS.foreignAnalystUserId,
      ],
    );

    await client.query(
      `INSERT INTO public.remediation_tasks (
         id, finding_id, assigned_to_id, assigned_by_id, description, notes, status, created_at, updated_at
       )
       VALUES (
         $1::uuid,
         $2::uuid,
         $3::uuid,
         $4::uuid,
         'Add Cache-Control: no-store to synthetic export response handler.',
         'Synthetic remediation task in progress for demo verification.',
         'IN_PROGRESS'::remediation_task_status,
         NOW(),
         NOW()
       )
       ON CONFLICT (id) DO NOTHING;`,
      [
        DEMO_SYNTHETIC_IDS.alphaTaskId,
        DEMO_SYNTHETIC_IDS.alphaFindingId,
        DEMO_SYNTHETIC_IDS.developerUserId,
        DEMO_SYNTHETIC_IDS.analystUserId,
      ],
    );

    await client.query('COMMIT');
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

async function main() {
  const adminDatabaseUrl = process.env['ADMIN_DATABASE_URL'] ?? '';
  const appRoleName = process.env['APP_DB_USER'] || 'secureflow_app';
  const appPassword = process.env['APP_DB_PASSWORD'] ?? '';
  const seedSynthetic = (process.env['DEMO_SEED_SYNTHETIC'] ?? 'true') === 'true';

  const validated = validateDemoDatabaseInitConfig({
    adminDatabaseUrl,
    appRoleName,
    appPassword,
  });

  await verifyTargetDatabaseEngine(adminDatabaseUrl, validated.database);
  console.log(
    `[demo-db-init] Verified isolated PostgreSQL 17 database '${validated.database}' (owner='${validated.ownerRole}')`,
  );

  runPrismaMigrateDeploy(adminDatabaseUrl);
  console.log(`[demo-db-init] Applied Prisma ORM 7 migrations on '${validated.database}'`);

  const provisioned = await provisionLeastPrivilegeAppRole({
    adminDatabaseUrl,
    appRoleName: validated.appRoleName,
    appPassword,
  });
  console.log(
    `[demo-db-init] Provisioned least-privilege runtime role '${provisioned.appRoleName}' on '${provisioned.database}'`,
  );

  if (seedSynthetic) {
    await seedSyntheticDemoFixtures(adminDatabaseUrl, validated.database);
    console.log(`[demo-db-init] Ensured disposable synthetic demo fixtures on '${validated.database}'`);
  }
}

main().catch((err) => {
  console.error('[demo-db-init] Initialization failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
