import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BACKUP_ARCHIVE_FORMAT,
  BACKUP_MANIFEST_VERSION,
  PGDMP_MAGIC,
  computeFileSha256,
  isValidPgCustomDumpHeader,
  validateBackupArtifactDirectory,
  validateBackupTarget,
  verifyBackupBundleIntegrity,
} from '../../../../infra/demo/demo-backup-safety.mjs';

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(TEST_DIR, '../../../..');
const DEMO_COMPOSE_PATH = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const DEMO_STACK_SCRIPT_PATH = path.join(REPO_ROOT, 'scripts/demo-stack.mjs');
const DEMO_BACKUP_SCRIPT_PATH = path.join(REPO_ROOT, 'scripts/demo-backup.mjs');
const DEMO_RESTORE_SCRIPT_PATH = path.join(REPO_ROOT, 'scripts/demo-restore.mjs');
const DEMO_VERIFY_BACKUP_SCRIPT_PATH = path.join(REPO_ROOT, 'scripts/verify-demo-backup-restore.mjs');
const API_SERVER_PATH = path.join(REPO_ROOT, 'apps/api/src/server.ts');
const MCP_SERVER_PATH = path.join(REPO_ROOT, 'apps/mcp-server/src/server.ts');
const WEB_SERVER_PATH = path.join(REPO_ROOT, 'apps/web/server/serve-dist.mjs');

const tempDirsToClean: string[] = [];

function createTempExternalDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirsToClean.push(dir);
  return dir;
}

function createValidSyntheticBundle(bundleDir: string): void {
  const dbs = ['secureflow_demo', 'keycloak_demo'];
  const entries = [];
  for (const db of dbs) {
    const fileName = `${db}.dump`;
    const filePath = path.join(bundleDir, fileName);
    const payload = Buffer.concat([PGDMP_MAGIC, Buffer.from(`-synthetic-archive-${db}`, 'utf8')]);
    fs.writeFileSync(filePath, payload, { mode: 0o600 });
    entries.push({
      database: db,
      fileName,
      sizeBytes: payload.length,
      sha256: computeFileSha256(filePath),
      rowCounts: { users: 4 },
    });
  }
  const manifest = {
    version: BACKUP_MANIFEST_VERSION,
    format: BACKUP_ARCHIVE_FORMAT,
    backupId: 'sf-demo-backup-unit-test',
    createdAt: '2026-12-22T00:00:00.000Z',
    container: 'secureflow-demo-postgres',
    postgresVersion: '17.0',
    databases: entries,
  };
  fs.writeFileSync(
    path.join(bundleDir, 'backup-manifest.json'),
    JSON.stringify(manifest, null, 2),
    { encoding: 'utf8', mode: 0o600 },
  );
}

afterEach(() => {
  while (tempDirsToClean.length > 0) {
    const dir = tempDirsToClean.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('8B.3 Operational Readiness, Graceful Shutdown & PostgreSQL Backup/Restore Guardrails', () => {
  it('enforces bounded stop_grace_period, log retention, and idempotent bounded server shutdown across demo services', () => {
    const demoCompose = fs.readFileSync(DEMO_COMPOSE_PATH, 'utf8').replace(/^\s*#.*$/gm, '');
    const graceMatches = demoCompose.match(/^\s*stop_grace_period:\s*(?:12|15)s$/gm) ?? [];
    expect(graceMatches).toHaveLength(6);

    const maxSizeMatches = demoCompose.match(/max-size:\s*"10m"/g) ?? [];
    const maxFileMatches = demoCompose.match(/max-file:\s*"3"/g) ?? [];
    expect(maxSizeMatches).toHaveLength(7);
    expect(maxFileMatches).toHaveLength(7);

    for (const serverFile of [API_SERVER_PATH, MCP_SERVER_PATH, WEB_SERVER_PATH]) {
      const src = fs.readFileSync(serverFile, 'utf8');
      expect(src).toContain('shuttingDown');
      expect(src).toContain('10_000');
      expect(src).toContain('closeIdleConnections');
      expect(src).toContain('SIGTERM');
      expect(src).toContain('SIGINT');
    }

    const demoStackSrc = fs.readFileSync(DEMO_STACK_SCRIPT_PATH, 'utf8');
    expect(demoStackSrc).toContain("'--timeout'");
    expect(demoStackSrc).toContain('SHUTDOWN_TIMEOUT_SECONDS');
    expect(demoStackSrc).toContain('fail-closed cleanup');
  });

  it('rejects developer/test databases, non-demo containers, and secureflow_app role in validateBackupTarget', () => {
    expect(() =>
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_dev'],
        backupRole: 'secureflow_demo_owner',
      }),
    ).toThrow(/forbidden from targeting database 'secureflow_dev'/i);

    expect(() =>
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_test'],
        backupRole: 'secureflow_demo_owner',
      }),
    ).toThrow(/forbidden from targeting database 'secureflow_test'/i);

    expect(() =>
      validateBackupTarget({
        containerName: 'secureflow-postgres',
        databaseNames: ['secureflow_demo'],
        backupRole: 'secureflow_demo_owner',
      }),
    ).toThrow(/not an isolated secureflow-demo container/i);

    expect(() =>
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_demo'],
        backupRole: 'secureflow_app',
      }),
    ).toThrow(/never the restricted secureflow_app runtime role/i);

    expect(
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_demo', 'keycloak_demo'],
        backupRole: 'secureflow_demo_owner',
      }),
    ).toEqual({
      containerName: 'secureflow-demo-postgres',
      databaseNames: ['secureflow_demo', 'keycloak_demo'],
      backupRole: 'secureflow_demo_owner',
    });
  });

  it('enforces external backup artifact storage outside the public repository', () => {
    expect(() =>
      validateBackupArtifactDirectory({
        targetDir: REPO_ROOT,
        repoRoot: REPO_ROOT,
      }),
    ).toThrow(/outside the public repository/i);

    expect(() =>
      validateBackupArtifactDirectory({
        targetDir: path.join(REPO_ROOT, 'infra/demo/.runtime/backups'),
        repoRoot: REPO_ROOT,
      }),
    ).toThrow(/outside the public repository/i);

    expect(() =>
      validateBackupArtifactDirectory({
        targetDir: path.parse(REPO_ROOT).root,
        repoRoot: REPO_ROOT,
      }),
    ).toThrow(/filesystem root/i);

    const externalDir = createTempExternalDir('sf-backup-path-ok-');
    expect(
      validateBackupArtifactDirectory({
        targetDir: externalDir,
        repoRoot: REPO_ROOT,
      }),
    ).toBe(path.resolve(externalDir));
  });

  it('verifies valid PGDMP backup bundles and rejects corrupted, forged, traversal, or incomplete bundles', () => {
    expect(isValidPgCustomDumpHeader(Buffer.from('PGDMP123', 'ascii'))).toBe(true);
    expect(isValidPgCustomDumpHeader(Buffer.from('SQL--', 'ascii'))).toBe(false);

    // 1. Valid bundle passes
    const validDir = createTempExternalDir('sf-bundle-valid-');
    createValidSyntheticBundle(validDir);
    const verified = verifyBackupBundleIntegrity(validDir, { repoRoot: REPO_ROOT });
    expect(verified.entries).toHaveLength(2);
    expect(verified.entries.map((e) => e.database)).toEqual(['secureflow_demo', 'keycloak_demo']);

    // 2. Corrupted byte fails SHA-256 verification
    const corruptedDir = createTempExternalDir('sf-bundle-corrupt-');
    createValidSyntheticBundle(corruptedDir);
    const dumpPath = path.join(corruptedDir, 'secureflow_demo.dump');
    const buf = fs.readFileSync(dumpPath);
    buf[buf.length - 1] ^= 0xff;
    fs.writeFileSync(dumpPath, buf);
    expect(() => verifyBackupBundleIntegrity(corruptedDir, { repoRoot: REPO_ROOT })).toThrow(
      /SHA-256 checksum mismatch/i,
    );

    // 3. Forged non-PGDMP payload with matching manifest SHA-256 fails header check
    const forgedDir = createTempExternalDir('sf-bundle-forged-');
    createValidSyntheticBundle(forgedDir);
    const forgedDump = path.join(forgedDir, 'secureflow_demo.dump');
    const badBytes = Buffer.from('FAKE_NOT_PGDMP_ARCHIVE', 'utf8');
    fs.writeFileSync(forgedDump, badBytes);
    const manifestPath = path.join(forgedDir, 'backup-manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    manifest.databases[0].sizeBytes = badBytes.length;
    manifest.databases[0].sha256 = computeFileSha256(forgedDump);
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    expect(() => verifyBackupBundleIntegrity(forgedDir, { repoRoot: REPO_ROOT })).toThrow(
      /valid PostgreSQL PGDMP header/i,
    );

    // 4. Path-traversal filename in manifest is rejected
    const traversalDir = createTempExternalDir('sf-bundle-traversal-');
    createValidSyntheticBundle(traversalDir);
    const travManifestPath = path.join(traversalDir, 'backup-manifest.json');
    const travManifest = JSON.parse(fs.readFileSync(travManifestPath, 'utf8'));
    travManifest.databases[0].fileName = '../secureflow_demo.dump';
    fs.writeFileSync(travManifestPath, JSON.stringify(travManifest, null, 2));
    expect(() => verifyBackupBundleIntegrity(traversalDir, { repoRoot: REPO_ROOT })).toThrow(
      /Unsafe archive filename/i,
    );

    // 5. Missing required database archive is rejected
    const incompleteDir = createTempExternalDir('sf-bundle-incomplete-');
    createValidSyntheticBundle(incompleteDir);
    fs.rmSync(path.join(incompleteDir, 'keycloak_demo.dump'));
    expect(() => verifyBackupBundleIntegrity(incompleteDir, { repoRoot: REPO_ROOT })).toThrow(
      /Missing archive file 'keycloak_demo\.dump'/i,
    );
  });

  it('rejects ancestor symlink/junction escapes for non-existent target paths, prevents PGPASSWORD argv exposure, and enforces fail-closed restore ordering', () => {
    // 1. Ancestor symlink/junction pointing into the repository is rejected even when the final child path does not exist yet
    const externalParent = createTempExternalDir('sf-junction-parent-');
    const linkPath = path.join(externalParent, 'link-to-repo');
    const symlinkType = process.platform === 'win32' ? 'junction' : 'dir';
    fs.symlinkSync(REPO_ROOT, linkPath, symlinkType);

    expect(() =>
      validateBackupArtifactDirectory({
        targetDir: path.join(linkPath, 'nested', 'new-backup-bundle'),
        repoRoot: REPO_ROOT,
      }),
    ).toThrow(/symbolic links or junctions/i);

    // 2. Backup/restore scripts must pass PGPASSWORD via env (never `PGPASSWORD=<val>` in docker exec argv)
    for (const scriptPath of [
      DEMO_BACKUP_SCRIPT_PATH,
      DEMO_RESTORE_SCRIPT_PATH,
      DEMO_VERIFY_BACKUP_SCRIPT_PATH,
    ]) {
      const src = fs.readFileSync(scriptPath, 'utf8');
      expect(src).not.toMatch(/PGPASSWORD=\$\{/);
      expect(src).toContain("'PGPASSWORD'");
    }

    // 3. demo-restore.mjs has no --skip-service-restart bypass and validates target before stopping/dropping
    const restoreSrc = fs.readFileSync(DEMO_RESTORE_SCRIPT_PATH, 'utf8');
    expect(restoreSrc).not.toContain('skip-service-restart');
    const validateIdx = restoreSrc.indexOf('validateBackupTarget(');
    const stopIdx = restoreSrc.indexOf("'stop'");
    const dropIdx = restoreSrc.indexOf('DROP DATABASE IF EXISTS');
    const restartIdx = restoreSrc.indexOf("'up'");
    expect(validateIdx).toBeGreaterThan(-1);
    expect(stopIdx).toBeGreaterThan(validateIdx);
    expect(dropIdx).toBeGreaterThan(stopIdx);
    expect(restartIdx).toBeGreaterThan(dropIdx);
  });
});
