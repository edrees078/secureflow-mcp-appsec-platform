/**
 * SecureFlow — Isolated Demo PostgreSQL Logical Restore Tool (Checkpoint 8B.3)
 *
 * Restores a verified `pg_dump --format=custom` backup bundle (`secureflow_demo`
 * and `keycloak_demo`) into the isolated `secureflow-demo-postgres` container.
 *
 * Security & Operational Guarantees:
 *   - Verifies bundle manifest, PGDMP magic headers, byte sizes, and exact SHA-256
 *     checksums BEFORE modifying any database state.
 *   - Refuses developer/test databases (`secureflow_dev`, `secureflow_test`), non-demo
 *     containers, paths inside the public repository, and `secureflow_app` runtime role.
 *   - Gracefully stops dependent demo services (`--timeout 15`) prior to restore,
 *     re-provisions least-privilege `secureflow_app` grants via `demo-db-init`
 *     (`DEMO_SEED_SYNTHETIC=false`), restarts services, waits for healthy readiness,
 *     and verifies restored row counts match the backup manifest.
 *   - Never prints passwords, tokens, private keys, or backup contents.
 *
 * Usage:
 *   pnpm run demo:restore -- --from <external-backup-bundle-dir>
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_DEMO_BACKUP_DATABASES,
  validateBackupTarget,
  verifyBackupBundleIntegrity,
} from '../infra/demo/demo-backup-safety.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEMO_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const RUNTIME_ENV_FILE = path.join(REPO_ROOT, 'infra/demo/.runtime/demo-compose-env.json');
const DEMO_PROJECT = 'secureflow-demo';
const SHUTDOWN_TIMEOUT_SECONDS = '15';

function parseArgs(argv) {
  const opts = {
    fromDir: '',
    containerName: 'secureflow-demo-postgres',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--from' && argv[i + 1]) {
      opts.fromDir = argv[i + 1];
      i += 1;
    } else if (arg === '--container' && argv[i + 1]) {
      opts.containerName = argv[i + 1];
      i += 1;
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  if (!opts.fromDir) {
    throw new Error('Missing required --from <external-backup-bundle-dir> argument.');
  }
  return opts;
}

function loadDemoComposeEnv() {
  if (!fs.existsSync(RUNTIME_ENV_FILE)) {
    throw new Error(
      'Missing infra/demo/.runtime/demo-compose-env.json. Start the isolated demo stack (`pnpm run demo:up`) before restoring.',
    );
  }
  const saved = JSON.parse(fs.readFileSync(RUNTIME_ENV_FILE, 'utf8'));
  if (!saved.DEMO_POSTGRES_USER || !saved.DEMO_POSTGRES_PASSWORD) {
    throw new Error('Runtime demo environment is missing privileged PostgreSQL credentials.');
  }
  return saved;
}

function runDocker(args, { env = process.env, stdio = 'pipe', timeout = 180_000, input } = {}) {
  return execFileSync('docker', args, {
    cwd: REPO_ROOT,
    env,
    stdio,
    timeout,
    ...(input !== undefined ? { input } : {}),
    maxBuffer: 128 * 1024 * 1024,
  });
}

function runPsql(containerName, ownerUser, ownerPass, database, sql) {
  return runDocker(
    [
      'exec',
      '-e',
      'PGPASSWORD',
      containerName,
      'psql',
      '-U',
      ownerUser,
      '-d',
      database,
      '-v',
      'ON_ERROR_STOP=1',
      '-t',
      '-A',
      '-c',
      sql,
    ],
    { env: { ...process.env, PGPASSWORD: ownerPass }, timeout: 30_000 },
  )
    .toString('utf8')
    .trim();
}

async function waitForRestoredHttpsReadiness(httpsPort, timeoutMs = 45_000) {
  const caCertPath = path.join(REPO_ROOT, 'infra/demo/.runtime/tls/ca/ca.crt');
  if (!fs.existsSync(caCertPath)) {
    return;
  }
  const caCertPem = fs.readFileSync(caCertPath, 'utf8');
  const urls = [
    `https://app.secureflow.localhost:${httpsPort}/health/ready`,
    `https://auth.secureflow.localhost:${httpsPort}/realms/secureflow/.well-known/openid-configuration`,
    `https://mcp.secureflow.localhost:${httpsPort}/.well-known/oauth-protected-resource/mcp`,
  ];

  const probe = (urlString) =>
    new Promise((resolve, reject) => {
      const parsed = new URL(urlString);
      const req = https.request(
        {
          host: '127.0.0.1',
          port: Number.parseInt(parsed.port || '443', 10),
          path: `${parsed.pathname}${parsed.search}`,
          method: 'GET',
          servername: parsed.hostname,
          headers: { Host: parsed.host },
          ca: caCertPem,
          rejectUnauthorized: true,
          timeout: 10_000,
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on('timeout', () => req.destroy(new Error(`Probe timeout: ${urlString}`)));
      req.on('error', reject);
      req.end();
    });

  const deadline = Date.now() + timeoutMs;
  let lastError = 'pending';
  while (Date.now() < deadline) {
    try {
      let allReady = true;
      for (const u of urls) {
        const code = await probe(u);
        if (code !== 200) {
          lastError = `${u} returned HTTP ${code}`;
          allReady = false;
          break;
        }
      }
      if (allReady) {
        return;
      }
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 2_000));
  }
  throw new Error(`Timed out waiting for restored HTTPS readiness (${lastError})`);
}

async function waitForDemoServicesHealthy(timeoutMs = 150_000) {
  const required = [
    'secureflow-demo-postgres',
    'secureflow-demo-keycloak',
    'secureflow-demo-api',
    'secureflow-demo-mcp',
    'secureflow-demo-web',
    'secureflow-demo-proxy',
  ];
  const deadline = Date.now() + timeoutMs;
  let lastState = 'starting';
  while (Date.now() < deadline) {
    try {
      let allHealthy = true;
      for (const name of required) {
        const info = JSON.parse(runDocker(['inspect', name], { timeout: 15_000 }).toString('utf8'))[0];
        const status = info?.State?.Status;
        const health = info?.State?.Health?.Status;
        if (status !== 'running' || health !== 'healthy') {
          lastState = `${name}=${status}/${health}`;
          allHealthy = false;
          break;
        }
      }
      if (allHealthy) {
        return;
      }
    } catch (err) {
      lastState = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 2_000));
  }
  throw new Error(`Timed out waiting for restored demo services to become healthy (${lastState})`);
}

function verifyRestoredRowCounts(containerName, ownerUser, ownerPass, entries) {
  const verifiedCounts = {};
  for (const entry of entries) {
    const expected = entry.rowCounts ?? {};
    verifiedCounts[entry.database] = {};
    for (const [table, expectedCount] of Object.entries(expected)) {
      if (!/^[a-z_][a-z0-9_]*$/.test(table)) {
        throw new Error(`Unsafe table identifier '${table}' in backup manifest.`);
      }
      const actualRaw = runPsql(
        containerName,
        ownerUser,
        ownerPass,
        entry.database,
        `SELECT COUNT(*) FROM public.${table};`,
      );
      const actualCount = Number.parseInt(actualRaw, 10);
      verifiedCounts[entry.database][table] = actualCount;
      if (actualCount !== expectedCount) {
        throw new Error(
          `Post-restore row count mismatch on ${entry.database}.${table}: expected ${expectedCount}, got ${actualCount}`,
        );
      }
    }
  }
  return verifiedCounts;
}

export async function restoreDemoBackup({
  fromDir,
  containerName = 'secureflow-demo-postgres',
} = {}) {
  // 1. Fail-closed bundle integrity & containment validation BEFORE touching Docker/DB
  const verified = verifyBackupBundleIntegrity(fromDir, {
    repoRoot: REPO_ROOT,
    requiredDatabases: DEFAULT_DEMO_BACKUP_DATABASES,
  });

  const savedEnv = loadDemoComposeEnv();
  const ownerUser = savedEnv.DEMO_POSTGRES_USER;
  const ownerPass = savedEnv.DEMO_POSTGRES_PASSWORD;
  const composeEnv = { ...process.env, ...savedEnv };

  // 2. Fail-closed target & role separation validation BEFORE any destructive operation
  const target = validateBackupTarget({
    containerName,
    databaseNames: verified.entries.map((e) => e.database),
    backupRole: ownerUser,
    appRoleName: savedEnv.DEMO_APP_DB_USER || 'secureflow_app',
  });

  const dependentServices = ['demo-proxy', 'demo-web', 'demo-api', 'demo-mcp', 'demo-keycloak'];

  // 3. Always stop dependent app/OIDC services before destructive DB restore so a failed
  //    or interrupted restore can never expose a partially restored deployment as healthy.
  runDocker(
    [
      'compose',
      '-p',
      DEMO_PROJECT,
      '-f',
      DEMO_COMPOSE_FILE,
      'stop',
      '--timeout',
      SHUTDOWN_TIMEOUT_SECONDS,
      ...dependentServices,
    ],
    { env: composeEnv, stdio: 'inherit', timeout: 90_000 },
  );

  // 4. Recreate each isolated demo database and restore from verified custom-format dump
  for (const entry of verified.entries) {
    const dbName = entry.database;

    // Terminate any lingering connections to the isolated demo DB only
    runPsql(
      target.containerName,
      target.backupRole,
      ownerPass,
      'postgres',
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${dbName}' AND pid <> pg_backend_pid();`,
    );

    runPsql(
      target.containerName,
      target.backupRole,
      ownerPass,
      'postgres',
      `DROP DATABASE IF EXISTS "${dbName}";`,
    );
    runPsql(
      target.containerName,
      target.backupRole,
      ownerPass,
      'postgres',
      `CREATE DATABASE "${dbName}" OWNER "${target.backupRole}";`,
    );

    const dumpBytes = fs.readFileSync(entry.filePath);
    runDocker(
      [
        'exec',
        '-i',
        '-e',
        'PGPASSWORD',
        target.containerName,
        'pg_restore',
        '-U',
        target.backupRole,
        '-d',
        dbName,
        '--no-owner',
        '--no-privileges',
        '--exit-on-error',
      ],
      { env: { ...process.env, PGPASSWORD: ownerPass }, input: dumpBytes, timeout: 180_000 },
    );
  }

  // 5. Re-apply least-privilege `secureflow_app` grants WITHOUT re-seeding synthetic data
  runDocker(
    [
      'compose',
      '-p',
      DEMO_PROJECT,
      '-f',
      DEMO_COMPOSE_FILE,
      'run',
      '--rm',
      '-e',
      'DEMO_SEED_SYNTHETIC=false',
      'demo-db-init',
    ],
    { env: composeEnv, stdio: 'inherit', timeout: 120_000 },
  );

  // 6. Verify restored row counts match backup manifest exactly
  const restoredRowCounts = verifyRestoredRowCounts(
    target.containerName,
    target.backupRole,
    ownerPass,
    verified.entries,
  );

  // 7. Restart dependent demo services ONLY after restore, privilege re-provisioning, and
  //    row-count verification all succeed, then wait for healthy + HTTPS readiness.
  runDocker(
    ['compose', '-p', DEMO_PROJECT, '-f', DEMO_COMPOSE_FILE, 'up', '-d', ...dependentServices],
    { env: composeEnv, stdio: 'inherit', timeout: 120_000 },
  );
  await waitForDemoServicesHealthy();
  await waitForRestoredHttpsReadiness(savedEnv.DEMO_HTTPS_PORT || '8443');

  return {
    bundleDir: verified.bundleDir,
    backupId: verified.manifest.backupId,
    restoredDatabases: target.databaseNames,
    restoredRowCounts,
  };
}

const isMainEntry =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainEntry) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    const result = await restoreDemoBackup(opts);
    console.log('\n=== SecureFlow Isolated Demo Restore Complete ===');
    console.log(`Backup Bundle:      ${result.bundleDir}`);
    console.log(`Backup ID:          ${result.backupId}`);
    console.log(`Restored Databases: ${result.restoredDatabases.join(', ')}`);
    console.log(`Verified Counts:    ${JSON.stringify(result.restoredRowCounts)}`);
  })().catch((err) => {
    console.error(`Demo restore failed: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
