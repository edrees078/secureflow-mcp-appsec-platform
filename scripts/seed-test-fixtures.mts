/**
 * SecureFlow — Idempotent Test Database Base Fixture Bootstrap (`secureflow_test`)
 *
 * Ensures the 5 deterministic synthetic user records and 1 baseline fixture project
 * referenced by `@secureflow/api` and `@secureflow/mcp-server` integration suites
 * exist in `secureflow_test`.
 *
 * Safety Guarantees:
 * 1. Strictly gated by `validateTestDatabaseUrl(process.env.TEST_DATABASE_URL)` and
 *    `createTestDatabaseClient()` — refuses to run against `secureflow_dev`, port 5432,
 *    non-loopback hosts, or non-PostgreSQL-17 instances.
 * 2. Fails fast if Prisma ORM 7 migrations (`prisma migrate deploy`) have not been applied.
 * 3. Uses `INSERT ... ON CONFLICT (id) DO NOTHING` so existing rows in a developer's
 *    local `secureflow_test` database are never overwritten or mutated (0 rows touched).
 */

import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createTestDatabaseClient,
  validateTestDatabaseUrl,
} from '../packages/domain/src/testing/index.js';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const requireDomain = createRequire(path.join(REPO_ROOT, 'packages/domain/package.json'));
const dotenv = requireDomain('dotenv') as { config: (opts: { path: string }) => unknown };

dotenv.config({ path: path.join(REPO_ROOT, '.env') });

interface SeedUserFixture {
  readonly id: string;
  readonly sub: string;
  readonly email: string;
  readonly displayName: string;
  readonly globalRole: 'ADMIN' | 'ANALYST' | 'DEVELOPER';
}

const DETERMINISTIC_TEST_USERS: readonly SeedUserFixture[] = [
  {
    id: '59c69e57-4a9f-42fd-8e6b-40a357ca9cb5',
    sub: 'seed-test-admin-59c69e57',
    email: 'seed-test-admin-59c69e57@example.com',
    displayName: 'Deterministic Test Admin',
    globalRole: 'ADMIN',
  },
  {
    id: '2765d3dc-d8a4-439e-8ef9-3c7585800716',
    sub: 'seed-test-analyst-primary-2765d3dc',
    email: 'seed-test-analyst-primary-2765d3dc@example.com',
    displayName: 'Deterministic Test Primary Analyst',
    globalRole: 'ANALYST',
  },
  {
    id: '23e46735-3ef3-4c83-ba94-0cb5149f08b6',
    sub: 'seed-test-analyst-foreign-23e46735',
    email: 'seed-test-analyst-foreign-23e46735@example.com',
    displayName: 'Deterministic Test Foreign Analyst',
    globalRole: 'ANALYST',
  },
  {
    id: '875e4e49-9294-4286-83a6-0f79d8405fba',
    sub: 'seed-test-dev1-875e4e49',
    email: 'seed-test-dev1-875e4e49@example.com',
    displayName: 'Deterministic Test Developer One',
    globalRole: 'DEVELOPER',
  },
  {
    id: '3cf719ca-162d-4cbd-af7c-4a4d0366ce49',
    sub: 'seed-test-dev2-3cf719ca',
    email: 'seed-test-dev2-3cf719ca@example.com',
    displayName: 'Deterministic Test Developer Two',
    globalRole: 'DEVELOPER',
  },
];

async function main(): Promise<void> {
  const validatedUrl = validateTestDatabaseUrl(process.env['TEST_DATABASE_URL']);
  const client = await createTestDatabaseClient(validatedUrl);

  try {
    // Verify required Prisma schema tables & lower(email) unique index exist before seeding
    const tableRes = await client.query<{ count: string }>(
      `SELECT COUNT(*)::text AS count
       FROM information_schema.tables
       WHERE table_schema = 'public'
         AND table_name IN (
           'users', 'projects', 'project_members', 'findings',
           'remediation_tasks', 'finding_events', 'audit_events',
           'user_sessions', 'oidc_transactions'
         );`,
    );
    const tableCount = Number.parseInt(tableRes.rows[0]?.count ?? '0', 10);
    if (tableCount !== 9) {
      throw new Error(
        `Expected all 9 domain tables in secureflow_test before fixture bootstrap, found ${tableCount}. Run 'prisma migrate deploy' against TEST_DATABASE_URL first.`,
      );
    }

    const indexRes = await client.query<{ count: string }>(
      `SELECT COUNT(*)::text AS count
       FROM pg_indexes
       WHERE schemaname = 'public'
         AND tablename = 'users'
         AND indexname = 'users_email_lower_key';`,
    );
    if (Number.parseInt(indexRes.rows[0]?.count ?? '0', 10) !== 1) {
      throw new Error(
        `Missing required 'users_email_lower_key' index in secureflow_test. Run 'prisma migrate deploy' against TEST_DATABASE_URL first.`,
      );
    }

    let insertedUsers = 0;
    for (const u of DETERMINISTIC_TEST_USERS) {
      const res = await client.query(
        `INSERT INTO public.users (id, sub, email, display_name, global_role, is_active, created_at, updated_at)
         VALUES ($1::uuid, $2, $3, $4, $5::global_role, true, NOW(), NOW())
         ON CONFLICT (id) DO NOTHING;`,
        [u.id, u.sub, u.email, u.displayName, u.globalRole],
      );
      insertedUsers += res.rowCount ?? 0;
    }

    // Ensure at least 1 pre-existing baseline fixture project exists for
    // cleanup-regression.integration.test.ts Test 5 (unregistered fixture protection check).
    const projectRes = await client.query(
      `INSERT INTO public.projects (id, name, slug, description, is_active, created_by_id, created_at, updated_at)
       VALUES (
         '2fab5085-ee3d-422d-af66-a03b857632fb'::uuid,
         'Baseline Fixture Project',
         'baseline-fixture-project',
         'Deterministic baseline fixture project for unregistered cleanup-refusal verification',
         true,
         '59c69e57-4a9f-42fd-8e6b-40a357ca9cb5'::uuid,
         NOW(),
         NOW()
       )
       ON CONFLICT (id) DO NOTHING;`,
    );
    const insertedProjects = projectRes.rowCount ?? 0;

    console.log(
      `=== SecureFlow Test Fixture Bootstrap (secureflow_test): verified ${DETERMINISTIC_TEST_USERS.length} base users (${insertedUsers} newly inserted) and 1 baseline project (${insertedProjects} newly inserted) ===`,
    );
  } finally {
    await client.close();
  }
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`Test fixture bootstrap failed: ${msg}`);
  process.exit(1);
});
