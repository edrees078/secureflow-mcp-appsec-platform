import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import pg from 'pg';
import { DatabaseManager } from '../../src/db/database-manager.js';
import { ActorContext, FindingService } from '../../src/index.js';
import { validateTestDatabaseUrl } from './gate3b-repositories.integration.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../../../../.env') });
dotenv.config({ path: path.resolve(__dirname, '../../../.env') });

function isPgInsufficientPrivilege(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const pgCode = 'code' in err ? String((err as { code?: unknown }).code) : '';
  const message = 'message' in err ? String((err as { message?: unknown }).message) : '';
  return pgCode === '42501' || /permission denied|must be owner/i.test(message);
}

/**
 * SecureFlow — Gate 7C PostgreSQL Audit Immutability & Least-Privilege Role Integration Suite
 * (T-T03 / T-R02)
 *
 * Verifies with the actual restricted runtime role (`secureflow_app` via `APP_TEST_DATABASE_URL`):
 *   1. Role attributes: non-superuser, no CREATEDB/CREATEROLE/INHERIT/BYPASSRLS, non-owner.
 *   2. Privilege escalation via `SET ROLE secureflow` is denied (SQLSTATE 42501).
 *   3. Atomic domain mutation (`FindingService.createFinding`) running as `secureflow_app`
 *      succeeds and writes `findings`, `finding_events`, and `audit_events`.
 *   4. `UPDATE`, `DELETE`, `TRUNCATE`, `ALTER TABLE` on `audit_events` and `finding_events`,
 *      and `CREATE TABLE` in `public` are all denied (SQLSTATE 42501) by PostgreSQL.
 *   5. Audit rows remain unmodified after all denied modification attempts.
 *
 * Cleanup runs exclusively via the privileged owner connection (`TEST_DATABASE_URL`) in `finally`.
 */
export async function runGate7cAuditDbImmutabilityTests(overrideUrls?: {
  readonly adminTestUrl: string;
  readonly appTestUrl: string;
}): Promise<{
  allPassed: boolean;
  totalTests: number;
  passedTests: number;
}> {
  console.log('==================================================');
  console.log('SecureFlow — Gate 7C PostgreSQL Audit Immutability Suite (T-T03 / T-R02)');
  console.log('==================================================');

  let adminTestUrl: string;
  let appTestUrl: string;
  if (overrideUrls) {
    for (const candidate of [overrideUrls.adminTestUrl, overrideUrls.appTestUrl]) {
      const parsed = new URL(candidate);
      if (
        (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') ||
        parsed.port === '5432' ||
        parsed.pathname.slice(1) !== 'secureflow_test'
      ) {
        throw new Error(`SAFETY REFUSAL: Invalid disposable test DB URL`);
      }
    }
    adminTestUrl = overrideUrls.adminTestUrl;
    appTestUrl = overrideUrls.appTestUrl;
  } else {
    adminTestUrl = validateTestDatabaseUrl(process.env['TEST_DATABASE_URL']);
    appTestUrl = validateTestDatabaseUrl(process.env['APP_TEST_DATABASE_URL']);
  }

  let totalTests = 0;
  let passedTests = 0;
  function recordPass(name: string, details?: string) {
    totalTests++;
    passedTests++;
    console.log(`✅ PASS: ${name}`);
    if (details) {
      console.log(`   ${details}`);
    }
  }

  const adminDb = new DatabaseManager({ connectionString: adminTestUrl });
  const appDb = new DatabaseManager({ connectionString: appTestUrl });
  const appClient = new pg.Client({ connectionString: appTestUrl, connectionTimeoutMillis: 10_000 });

  const createdUserIds: string[] = [];
  const createdProjectIds: string[] = [];
  const createdFindingIds: string[] = [];

  await adminDb.verifyConnectivity();
  await appDb.verifyConnectivity();
  await appClient.connect();

  try {
    // 1. Verify runtime role attributes and non-ownership of audit tables
    const roleRes = await appClient.query<{
      current_user: string;
      rolsuper: boolean;
      rolcreatedb: boolean;
      rolcreaterole: boolean;
      rolinherit: boolean;
      rolbypassrls: boolean;
    }>(`
      SELECT
        current_user,
        r.rolsuper,
        r.rolcreatedb,
        r.rolcreaterole,
        r.rolinherit,
        r.rolbypassrls
      FROM pg_roles r
      WHERE r.rolname = current_user
    `);
    const role = roleRes.rows[0];
    if (
      !role ||
      role.rolsuper ||
      role.rolcreatedb ||
      role.rolcreaterole ||
      role.rolinherit ||
      role.rolbypassrls
    ) {
      throw new Error(`Runtime role is over-privileged: ${JSON.stringify(role)}`);
    }

    const ownerRes = await appClient.query<{ tablename: string; tableowner: string }>(`
      SELECT tablename, tableowner
      FROM pg_tables
      WHERE schemaname = 'public' AND tablename IN ('audit_events', 'finding_events')
    `);
    for (const row of ownerRes.rows) {
      if (row.tableowner === role.current_user) {
        throw new Error(`Runtime role '${role.current_user}' must not own '${row.tablename}'`);
      }
    }
    recordPass(
      '1. Runtime role is non-superuser, NOINHERIT, and non-owner of audit tables',
      `role=${role.current_user}, owners=${ownerRes.rows.map((r) => `${r.tablename}:${r.tableowner}`).join(', ')}`,
    );

    // 2. Verify SET ROLE escalation to owner role fails with 42501
    let setRoleDenied = false;
    try {
      await appClient.query('SET ROLE secureflow');
    } catch (err) {
      setRoleDenied = isPgInsufficientPrivilege(err);
    }
    if (!setRoleDenied) {
      throw new Error('SET ROLE secureflow was NOT denied for runtime role!');
    }
    recordPass('2. Privilege escalation via SET ROLE secureflow denied (42501)');

    // 3. Seed synthetic user & project via admin, then execute real atomic FindingService.createFinding AS secureflow_app
    const prismaAdmin = adminDb.getPrismaClient();
    const ts = Date.now();
    const analystUser = await prismaAdmin.user.create({
      data: {
        sub: `gate7c-audit-analyst-${ts}`,
        email: `gate7c-audit-analyst-${ts}@secureflow.local`,
        displayName: 'Gate 7C Audit Analyst',
        globalRole: 'ANALYST',
        isActive: true,
      },
    });
    createdUserIds.push(analystUser.id);

    const project = await prismaAdmin.project.create({
      data: {
        name: `Gate 7C Audit Project ${ts}`,
        slug: `gate7c-audit-proj-${ts}`,
        description: 'Disposable test project for PostgreSQL audit immutability',
        isActive: true,
        createdById: analystUser.id,
      },
    });
    createdProjectIds.push(project.id);

    await prismaAdmin.projectMember.create({
      data: {
        projectId: project.id,
        userId: analystUser.id,
        role: 'ANALYST',
        addedById: analystUser.id,
      },
    });

    const analystActor = new ActorContext({
      id: analystUser.id,
      globalRole: 'ANALYST',
      isActive: true,
      memberships: [{ projectId: project.id, role: 'ANALYST' }],
    });

    const findingServiceAsApp = new FindingService(appDb);
    const createdFinding = await findingServiceAsApp.createFinding(analystActor, {
      projectId: project.id,
      title: 'Gate 7C Audit Immutability Synthetic Finding',
      description: 'Verifies atomic insert of finding + finding_events + audit_events under secureflow_app',
      severity: 'MEDIUM',
      category: 'LOGGING',
    });
    createdFindingIds.push(createdFinding.id);

    // Verify SELECT on both audit_events and finding_events succeeds as secureflow_app
    const auditSelect = await appClient.query<{ id: string; event_type: string }>(
      'SELECT id, event_type FROM public.audit_events WHERE resource_id = $1',
      [createdFinding.id],
    );
    const findingEventSelect = await appClient.query<{ id: string; event_type: string }>(
      'SELECT id, event_type FROM public.finding_events WHERE finding_id = $1',
      [createdFinding.id],
    );
    if (auditSelect.rows.length !== 1 || findingEventSelect.rows.length !== 1) {
      throw new Error(
        `Expected 1 audit_event and 1 finding_event, got ${auditSelect.rows.length} and ${findingEventSelect.rows.length}`,
      );
    }
    const auditEventId = auditSelect.rows[0]!.id;
    const findingEventId = findingEventSelect.rows[0]!.id;
    recordPass(
      '3. Atomic FindingService.createFinding + SELECT/INSERT on audit_events & finding_events succeed as secureflow_app',
    );

    // 4. Negative tests: UPDATE, DELETE, TRUNCATE, ALTER TABLE on audit_events & finding_events, CREATE TABLE in public
    const deniedStatements: Array<{ label: string; sql: string; params?: unknown[] }> = [
      {
        label: 'UPDATE public.audit_events',
        sql: `UPDATE public.audit_events SET event_type = 'tampered' WHERE id = $1`,
        params: [auditEventId],
      },
      {
        label: 'DELETE FROM public.audit_events',
        sql: `DELETE FROM public.audit_events WHERE id = $1`,
        params: [auditEventId],
      },
      {
        label: 'TRUNCATE TABLE public.audit_events',
        sql: `TRUNCATE TABLE public.audit_events`,
      },
      {
        label: 'UPDATE public.finding_events',
        sql: `UPDATE public.finding_events SET new_status = 'CLOSED' WHERE id = $1`,
        params: [findingEventId],
      },
      {
        label: 'DELETE FROM public.finding_events',
        sql: `DELETE FROM public.finding_events WHERE id = $1`,
        params: [findingEventId],
      },
      {
        label: 'TRUNCATE TABLE public.finding_events',
        sql: `TRUNCATE TABLE public.finding_events`,
      },
      {
        label: 'ALTER TABLE public.audit_events (DDL)',
        sql: `ALTER TABLE public.audit_events ADD COLUMN rogue_col text`,
      },
      {
        label: 'CREATE TABLE public.rogue_table (Schema DDL)',
        sql: `CREATE TABLE public.rogue_table (id int)`,
      },
    ];

    for (const stmt of deniedStatements) {
      let denied = false;
      try {
        await appClient.query(stmt.sql, stmt.params);
      } catch (err) {
        denied = isPgInsufficientPrivilege(err);
      }
      if (!denied) {
        throw new Error(`Security violation: '${stmt.label}' was NOT denied with 42501!`);
      }
    }
    recordPass(
      '4. All 8 modification/DDL attempts (UPDATE/DELETE/TRUNCATE/ALTER/CREATE) denied by PostgreSQL (42501)',
    );

    // 5. Verify both audit rows are intact after all denied attempts
    const postAudit = await appClient.query<{ event_type: string }>(
      'SELECT event_type FROM public.audit_events WHERE id = $1',
      [auditEventId],
    );
    const postFindingEvent = await appClient.query<{ event_type: string }>(
      'SELECT event_type FROM public.finding_events WHERE id = $1',
      [findingEventId],
    );
    if (
      postAudit.rows.length !== 1 ||
      postAudit.rows[0]!.event_type !== 'finding.created' ||
      postFindingEvent.rows.length !== 1 ||
      postFindingEvent.rows[0]!.event_type !== 'CREATED'
    ) {
      throw new Error('Audit or finding event row was altered or removed!');
    }
    recordPass('5. Audit and finding_events rows verified intact after all denied attempts');

    console.log('==================================================');
    console.log(`Summary: ${passedTests}/${totalTests} Gate 7C audit immutability tests passed.`);
    console.log('==================================================');

    return { allPassed: true, totalTests, passedTests };
  } finally {
    const prismaAdmin = adminDb.getPrismaClient();
    try {
      if (createdFindingIds.length > 0) {
        await prismaAdmin.auditEvent.deleteMany({
          where: { resourceId: { in: createdFindingIds } },
        });
        await prismaAdmin.findingEvent.deleteMany({
          where: { findingId: { in: createdFindingIds } },
        });
        await prismaAdmin.finding.deleteMany({
          where: { id: { in: createdFindingIds } },
        });
      }
      if (createdProjectIds.length > 0) {
        await prismaAdmin.projectMember.deleteMany({
          where: { projectId: { in: createdProjectIds } },
        });
        await prismaAdmin.project.deleteMany({
          where: { id: { in: createdProjectIds } },
        });
      }
      if (createdUserIds.length > 0) {
        await prismaAdmin.user.deleteMany({
          where: { id: { in: createdUserIds } },
        });
      }
    } finally {
      await appClient.end();
      await appDb.shutdown();
      await adminDb.shutdown();
    }
  }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  runGate7cAuditDbImmutabilityTests()
    .then((res) => {
      if (!res.allPassed) process.exit(1);
    })
    .catch((err) => {
      console.error('❌ Gate 7C audit immutability suite failed:', err);
      process.exit(1);
    });
}
