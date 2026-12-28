/**
 * SecureFlow — Isolated Demo PostgreSQL Logical Backup Tool (Checkpoint 8B.3)
 *
 * Creates a verified, checksummed `pg_dump --format=custom` backup bundle covering
 * both `secureflow_demo` (application data) and `keycloak_demo` (persistent OIDC
 * realm/client/user data) from the isolated `secureflow-demo-postgres` container.
 *
 * Security & Operational Guarantees:
 *   - Stores artifacts strictly outside the public Git repository (`0700` dir, `0600` files).
 *   - Refuses developer/test databases (`secureflow_dev`, `secureflow_test`) and containers.
 *   - Enforces privilege separation (never uses `secureflow_app` runtime role).
 *   - Validates `PGDMP` magic header, `pg_restore --list` readability, and SHA-256 digests.
 *   - Never prints passwords, tokens, private keys, or dump contents.
 *
 * Usage:
 *   pnpm run demo:backup
 *   node scripts/demo-backup.mjs --out <external-directory>
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BACKUP_ARCHIVE_FORMAT,
  BACKUP_MANIFEST_VERSION,
  DEFAULT_DEMO_BACKUP_DATABASES,
  computeFileSha256,
  isValidPgCustomDumpHeader,
  validateBackupArtifactDirectory,
  validateBackupTarget,
  verifyBackupBundleIntegrity,
} from '../infra/demo/demo-backup-safety.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const RUNTIME_ENV_FILE = path.join(REPO_ROOT, 'infra/demo/.runtime/demo-compose-env.json');

function parseArgs(argv) {
  const opts = {
    outDir: '',
    containerName: 'secureflow-demo-postgres',
    databases: [...DEFAULT_DEMO_BACKUP_DATABASES],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--out' && argv[i + 1]) {
      opts.outDir = argv[i + 1];
      i += 1;
    } else if (arg === '--container' && argv[i + 1]) {
      opts.containerName = argv[i + 1];
      i += 1;
    } else if (arg === '--databases' && argv[i + 1]) {
      opts.databases = argv[i + 1]
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      i += 1;
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  return opts;
}

function defaultExternalBackupRoot() {
  if (process.platform === 'win32') {
    const base = process.env['LOCALAPPDATA']?.trim() || os.tmpdir();
    return path.join(base, 'secureflow-demo-backups');
  }
  const base =
    process.env['XDG_STATE_HOME']?.trim() || path.join(os.homedir(), '.local', 'state');
  return path.join(base, 'secureflow-demo-backups');
}

function loadPrivilegedDemoCredentials() {
  let ownerUser = process.env['DEMO_POSTGRES_USER']?.trim() || '';
  let ownerPass = process.env['DEMO_POSTGRES_PASSWORD']?.trim() || '';

  if ((!ownerUser || !ownerPass) && fs.existsSync(RUNTIME_ENV_FILE)) {
    const saved = JSON.parse(fs.readFileSync(RUNTIME_ENV_FILE, 'utf8'));
    ownerUser = ownerUser || String(saved.DEMO_POSTGRES_USER ?? '');
    ownerPass = ownerPass || String(saved.DEMO_POSTGRES_PASSWORD ?? '');
  }

  if (!ownerUser || !ownerPass) {
    throw new Error(
      'Missing privileged demo PostgreSQL credentials. Start the demo stack (`pnpm run demo:up`) or supply DEMO_POSTGRES_USER and DEMO_POSTGRES_PASSWORD.',
    );
  }
  return { ownerUser, ownerPass };
}

function runPgQueryScalar(containerName, ownerUser, ownerPass, database, sql) {
  const out = execFileSync(
    'docker',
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
      '-t',
      '-A',
      '-c',
      sql,
    ],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, PGPASSWORD: ownerPass },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30_000,
    },
  );
  return out.trim();
}

function collectSanitizedRowCounts(containerName, ownerUser, ownerPass, database) {
  if (database === 'secureflow_demo') {
    const tables = [
      'users',
      'projects',
      'project_members',
      'findings',
      'remediation_tasks',
      'audit_events',
    ];
    const counts = {};
    for (const table of tables) {
      const raw = runPgQueryScalar(
        containerName,
        ownerUser,
        ownerPass,
        database,
        `SELECT COUNT(*) FROM public.${table};`,
      );
      counts[table] = Number.parseInt(raw, 10);
    }
    return counts;
  }

  if (database === 'keycloak_demo') {
    const tables = ['realm', 'user_entity', 'client'];
    const counts = {};
    for (const table of tables) {
      const raw = runPgQueryScalar(
        containerName,
        ownerUser,
        ownerPass,
        database,
        `SELECT COUNT(*) FROM public.${table};`,
      );
      counts[table] = Number.parseInt(raw, 10);
    }
    return counts;
  }

  return {};
}

export function createDemoBackup({
  outDir = '',
  containerName = 'secureflow-demo-postgres',
  databases = [...DEFAULT_DEMO_BACKUP_DATABASES],
  ownerUser,
  ownerPass,
} = {}) {
  const creds =
    ownerUser && ownerPass ? { ownerUser, ownerPass } : loadPrivilegedDemoCredentials();

  const target = validateBackupTarget({
    containerName,
    databaseNames: databases,
    backupRole: creds.ownerUser,
  });

  const backupId = `sf-demo-backup-${new Date().toISOString().replace(/[:.]/g, '-')}-${crypto.randomBytes(4).toString('hex')}`;
  const rawBundleDir = outDir
    ? path.resolve(outDir)
    : path.join(defaultExternalBackupRoot(), backupId);

  const bundleDir = validateBackupArtifactDirectory({
    targetDir: rawBundleDir,
    repoRoot: REPO_ROOT,
  });

  const existedBefore = fs.existsSync(bundleDir);
  fs.mkdirSync(bundleDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(bundleDir, 0o700);

  try {
    const pgVersion = runPgQueryScalar(
      target.containerName,
      target.backupRole,
      creds.ownerPass,
      target.databaseNames[0],
      'SHOW server_version;',
    );

    const manifestEntries = [];

    for (const dbName of target.databaseNames) {
      const fileName = `${dbName}.dump`;
      const dumpPath = path.join(bundleDir, fileName);

      const dumpBuffer = execFileSync(
        'docker',
        [
          'exec',
          '-e',
          'PGPASSWORD',
          target.containerName,
          'pg_dump',
          '-U',
          target.backupRole,
          '-d',
          dbName,
          '--format=custom',
          '--compress=6',
          '--no-owner',
          '--no-privileges',
        ],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, PGPASSWORD: creds.ownerPass },
          stdio: ['ignore', 'pipe', 'pipe'],
          maxBuffer: 128 * 1024 * 1024,
          timeout: 120_000,
        },
      );

      if (!isValidPgCustomDumpHeader(dumpBuffer)) {
        throw new Error(`pg_dump output for '${dbName}' did not produce a valid PGDMP custom archive.`);
      }

      fs.writeFileSync(dumpPath, dumpBuffer, { mode: 0o600 });
      fs.chmodSync(dumpPath, 0o600);

      // Verify pg_restore can parse the archive table of contents without exposing contents
      execFileSync(
        'docker',
        ['exec', '-i', target.containerName, 'pg_restore', '--list'],
        {
          cwd: REPO_ROOT,
          input: dumpBuffer,
          stdio: ['pipe', 'pipe', 'pipe'],
          maxBuffer: 16 * 1024 * 1024,
          timeout: 60_000,
        },
      );

      const sha256 = computeFileSha256(dumpPath);
      const stat = fs.statSync(dumpPath);
      const rowCounts = collectSanitizedRowCounts(
        target.containerName,
        target.backupRole,
        creds.ownerPass,
        dbName,
      );

      manifestEntries.push({
        database: dbName,
        fileName,
        sizeBytes: stat.size,
        sha256,
        rowCounts,
      });
    }

    const manifest = {
      version: BACKUP_MANIFEST_VERSION,
      format: BACKUP_ARCHIVE_FORMAT,
      backupId,
      createdAt: new Date().toISOString(),
      container: target.containerName,
      postgresVersion: pgVersion,
      databases: manifestEntries,
    };

    const manifestPath = path.join(bundleDir, 'backup-manifest.json');
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.chmodSync(manifestPath, 0o600);

    // Self-verify the written bundle fail-closed before reporting success
    const verified = verifyBackupBundleIntegrity(bundleDir, {
      repoRoot: REPO_ROOT,
      requiredDatabases: target.databaseNames,
    });

    return {
      bundleDir: verified.bundleDir,
      manifest: verified.manifest,
    };
  } catch (err) {
    if (!existedBefore) {
      fs.rmSync(bundleDir, { recursive: true, force: true });
    }
    throw err;
  }
}

const isMainEntry =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainEntry) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const result = createDemoBackup(opts);
    console.log('\n=== SecureFlow Isolated Demo Backup Complete ===');
    console.log(`Bundle Directory: ${result.bundleDir}`);
    console.log(`PostgreSQL:       ${result.manifest.postgresVersion}`);
    console.log(`Created At:       ${result.manifest.createdAt}`);
    for (const db of result.manifest.databases) {
      console.log(
        `  - ${db.database}: ${db.fileName} (${db.sizeBytes} bytes, sha256=${db.sha256})`,
      );
      console.log(`    rowCounts: ${JSON.stringify(db.rowCounts)}`);
    }
    console.log(
      'Security Note:    Encrypt backup bundles at rest before off-host/offline archival (see docs/guides/https-demo-runbook.md).',
    );
  } catch (err) {
    console.error(
      `Demo backup failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }
}
