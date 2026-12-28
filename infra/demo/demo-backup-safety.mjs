/**
 * SecureFlow — Isolated Demo PostgreSQL Backup & Restore Safety Controls (Checkpoint 8B.3)
 *
 * Enforces fail-closed guardrails for logical PostgreSQL backup/restore operations:
 *   1. Prohibits targeting developer/historical databases (`secureflow_dev`, `secureflow_test`,
 *      `keycloak`, `postgres`, `template0`, `template1`) or non-demo containers
 *      (`secureflow-postgres`, `secureflow-keycloak`).
 *   2. Separates privileged backup/restore roles from the restricted `secureflow_app`
 *      runtime role.
 *   3. Prohibits storing or reading backup artifacts inside the public Git repository.
 *   4. Verifies PostgreSQL custom-archive (`PGDMP`) magic headers, manifest schema,
 *      file sizes, and SHA-256 checksums before allowing any restore.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { FORBIDDEN_DEMO_DATABASE_NAMES } from './demo-db-safety.mjs';

export const BACKUP_MANIFEST_VERSION = 1;
export const BACKUP_ARCHIVE_FORMAT = 'pg_dump-custom';
export const PGDMP_MAGIC = Buffer.from('PGDMP', 'ascii');
export const DEFAULT_DEMO_BACKUP_DATABASES = Object.freeze(['secureflow_demo', 'keycloak_demo']);
export const ALLOWED_DEMO_BACKUP_DATABASES = new Set(DEFAULT_DEMO_BACKUP_DATABASES);
export const FORBIDDEN_BACKUP_DATABASE_NAMES = new Set([
  ...FORBIDDEN_DEMO_DATABASE_NAMES,
  'keycloak',
]);
export const FORBIDDEN_BACKUP_CONTAINERS = new Set([
  'secureflow-postgres',
  'secureflow-keycloak',
]);

const PG_IDENTIFIER_REGEX = /^[a-z][a-z0-9_]{1,62}$/;
const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;
const SAFE_DEMO_CONTAINER_REGEX = /^secureflow-demo-[a-z0-9-]+$/;

function normalizeForContainment(p) {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Returns true if `candidatePath` is equal to or nested inside `rootDir`.
 */
export function isPathInsideDirectory(candidatePath, rootDir) {
  const normRoot = normalizeForContainment(rootDir);
  const normCandidate = normalizeForContainment(candidatePath);
  const rel = path.relative(normRoot, normCandidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/**
 * Validates that a backup/restore target refers exclusively to an isolated demo
 * PostgreSQL container, allowed demo databases, and a privileged owner role
 * distinct from `secureflow_app`.
 */
export function validateBackupTarget({
  containerName,
  databaseNames = DEFAULT_DEMO_BACKUP_DATABASES,
  backupRole,
  appRoleName = 'secureflow_app',
}) {
  if (typeof containerName !== 'string' || containerName.trim().length === 0) {
    throw new Error('BACKUP SAFETY REFUSAL: Target container name is required.');
  }
  const normalizedContainer = containerName.trim();
  if (
    FORBIDDEN_BACKUP_CONTAINERS.has(normalizedContainer.toLowerCase()) ||
    !SAFE_DEMO_CONTAINER_REGEX.test(normalizedContainer)
  ) {
    throw new Error(
      `BACKUP SAFETY REFUSAL: Container '${normalizedContainer}' is not an isolated secureflow-demo container.`,
    );
  }

  if (!Array.isArray(databaseNames) || databaseNames.length === 0) {
    throw new Error('BACKUP SAFETY REFUSAL: At least one target database must be specified.');
  }

  const validatedDatabases = [];
  const seen = new Set();
  for (const rawDb of databaseNames) {
    const db = typeof rawDb === 'string' ? rawDb.trim() : '';
    if (!db || !PG_IDENTIFIER_REGEX.test(db)) {
      throw new Error(`BACKUP SAFETY REFUSAL: Invalid PostgreSQL database identifier '${String(rawDb)}'.`);
    }
    if (FORBIDDEN_BACKUP_DATABASE_NAMES.has(db.toLowerCase())) {
      throw new Error(
        `BACKUP SAFETY REFUSAL: Backup/restore is forbidden from targeting database '${db}'.`,
      );
    }
    if (!ALLOWED_DEMO_BACKUP_DATABASES.has(db)) {
      throw new Error(
        `BACKUP SAFETY REFUSAL: Database '${db}' is not in the isolated demo database allowlist.`,
      );
    }
    if (!seen.has(db)) {
      seen.add(db);
      validatedDatabases.push(db);
    }
  }

  if (typeof backupRole !== 'string' || !PG_IDENTIFIER_REGEX.test(backupRole.trim())) {
    throw new Error(
      `BACKUP SAFETY REFUSAL: Privileged backup/restore role '${String(backupRole)}' is invalid.`,
    );
  }
  const normalizedRole = backupRole.trim();
  if (normalizedRole === 'secureflow_app' || normalizedRole === appRoleName) {
    throw new Error(
      'BACKUP SAFETY REFUSAL: Backup/restore operations must use a privileged owner role, never the restricted secureflow_app runtime role.',
    );
  }

  return {
    containerName: normalizedContainer,
    databaseNames: validatedDatabases,
    backupRole: normalizedRole,
  };
}

/**
 * Walks up from `targetPath` to locate the closest existing ancestor while rejecting
 * any existing symlink/Windows-junction component along the path.
 */
function resolveRealPathRejectingSymlinks(targetPath) {
  const resolved = path.resolve(targetPath);
  const parsed = path.parse(resolved);
  const relativeParts = resolved
    .slice(parsed.root.length)
    .split(path.sep)
    .filter(Boolean);

  let current = parsed.root;
  let remainingIndex = 0;

  for (let i = 0; i < relativeParts.length; i += 1) {
    const next = path.join(current, relativeParts[i]);
    if (!fs.existsSync(next)) {
      remainingIndex = i;
      break;
    }
    const stat = fs.lstatSync(next);
    if (stat.isSymbolicLink()) {
      throw new Error(
        'BACKUP SAFETY REFUSAL: Backup artifact path cannot contain symbolic links or junctions.',
      );
    }
    current = next;
    remainingIndex = i + 1;
  }

  const realExistingBase = fs.existsSync(current) ? fs.realpathSync(current) : current;
  return path.resolve(realExistingBase, ...relativeParts.slice(remainingIndex));
}

/**
 * Ensures backup artifact directories are strictly outside the public Git repository
 * and contain no null bytes, root-directory targets, or symlink/junction escapes.
 */
export function validateBackupArtifactDirectory({ targetDir, repoRoot }) {
  if (typeof targetDir !== 'string' || targetDir.trim().length === 0 || targetDir.includes('\0')) {
    throw new Error('BACKUP SAFETY REFUSAL: Backup artifact directory must be a non-empty valid path.');
  }
  if (typeof repoRoot !== 'string' || repoRoot.trim().length === 0) {
    throw new Error('BACKUP SAFETY REFUSAL: Repository root path is required for containment validation.');
  }

  const resolvedTarget = path.resolve(targetDir.trim());
  const resolvedRepo = path.resolve(repoRoot.trim());
  const parsedRoot = path.parse(resolvedTarget).root;
  if (resolvedTarget === parsedRoot) {
    throw new Error('BACKUP SAFETY REFUSAL: Backup artifact directory cannot be a filesystem root.');
  }

  if (isPathInsideDirectory(resolvedTarget, resolvedRepo)) {
    throw new Error(
      'BACKUP SAFETY REFUSAL: Backup artifacts must be stored outside the public repository.',
    );
  }

  const realRepo = fs.existsSync(resolvedRepo) ? fs.realpathSync(resolvedRepo) : resolvedRepo;
  const realTarget = resolveRealPathRejectingSymlinks(resolvedTarget);
  if (isPathInsideDirectory(realTarget, realRepo)) {
    throw new Error(
      'BACKUP SAFETY REFUSAL: Resolved backup artifact path escapes into the public repository.',
    );
  }

  return resolvedTarget;
}

/**
 * Checks whether a buffer begins with the PostgreSQL custom archive (`pg_dump -Fc`) magic bytes.
 */
export function isValidPgCustomDumpHeader(buf) {
  return Buffer.isBuffer(buf) && buf.length >= PGDMP_MAGIC.length && buf.subarray(0, 5).equals(PGDMP_MAGIC);
}

/**
 * Computes the SHA-256 hex digest of a file on disk.
 */
export function computeFileSha256(filePath) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const chunk = Buffer.allocUnsafe(64 * 1024);
    while (true) {
      const bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (bytesRead === 0) {
        break;
      }
      hash.update(chunk.subarray(0, bytesRead));
    }
    return hash.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Reads the first N bytes of a file for magic-header inspection.
 */
function readFilePrefix(filePath, byteCount = 5) {
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(byteCount);
    const bytesRead = fs.readSync(fd, buf, 0, byteCount, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Verifies a backup bundle directory's manifest, archive file presence, non-symlink status,
 * PostgreSQL custom archive magic header (`PGDMP`), byte length, and exact SHA-256 checksums.
 */
export function verifyBackupBundleIntegrity(
  bundleDir,
  { repoRoot, requiredDatabases = DEFAULT_DEMO_BACKUP_DATABASES } = {},
) {
  const resolvedBundle = validateBackupArtifactDirectory({
    targetDir: bundleDir,
    repoRoot,
  });

  if (!fs.existsSync(resolvedBundle)) {
    throw new Error(`BACKUP INTEGRITY FAILURE: Backup directory does not exist: ${resolvedBundle}`);
  }
  const dirStat = fs.lstatSync(resolvedBundle);
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    throw new Error('BACKUP INTEGRITY FAILURE: Backup path must be a regular directory.');
  }

  const manifestPath = path.join(resolvedBundle, 'backup-manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error('BACKUP INTEGRITY FAILURE: Missing backup-manifest.json in backup bundle.');
  }
  const manifestLstat = fs.lstatSync(manifestPath);
  if (!manifestLstat.isFile() || manifestLstat.isSymbolicLink()) {
    throw new Error('BACKUP INTEGRITY FAILURE: backup-manifest.json must be a regular file.');
  }

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch {
    throw new Error('BACKUP INTEGRITY FAILURE: backup-manifest.json is not valid JSON.');
  }

  if (
    !manifest ||
    typeof manifest !== 'object' ||
    manifest.version !== BACKUP_MANIFEST_VERSION ||
    manifest.format !== BACKUP_ARCHIVE_FORMAT ||
    !Array.isArray(manifest.databases) ||
    manifest.databases.length === 0
  ) {
    throw new Error('BACKUP INTEGRITY FAILURE: Invalid backup-manifest.json schema or format.');
  }

  const verifiedEntries = [];
  const presentDbs = new Set();

  for (const entry of manifest.databases) {
    if (!entry || typeof entry !== 'object') {
      throw new Error('BACKUP INTEGRITY FAILURE: Malformed database entry in manifest.');
    }
    const dbName = String(entry.database ?? '');
    if (
      !ALLOWED_DEMO_BACKUP_DATABASES.has(dbName) ||
      FORBIDDEN_BACKUP_DATABASE_NAMES.has(dbName.toLowerCase())
    ) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Manifest contains disallowed database '${dbName}'.`,
      );
    }

    const fileName = String(entry.fileName ?? '');
    if (!fileName || path.basename(fileName) !== fileName || !fileName.endsWith('.dump')) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Unsafe archive filename '${fileName}' in manifest.`,
      );
    }

    const expectedSha = String(entry.sha256 ?? '').toLowerCase();
    if (!SHA256_HEX_REGEX.test(expectedSha)) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Invalid SHA-256 digest in manifest for '${dbName}'.`,
      );
    }

    const expectedSize = Number(entry.sizeBytes);
    if (!Number.isInteger(expectedSize) || expectedSize <= PGDMP_MAGIC.length) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Invalid archive size in manifest for '${dbName}'.`,
      );
    }

    const dumpPath = path.join(resolvedBundle, fileName);
    if (!isPathInsideDirectory(dumpPath, resolvedBundle)) {
      throw new Error(`BACKUP INTEGRITY FAILURE: Archive path escapes bundle directory.`);
    }
    if (!fs.existsSync(dumpPath)) {
      throw new Error(`BACKUP INTEGRITY FAILURE: Missing archive file '${fileName}'.`);
    }
    const dumpLstat = fs.lstatSync(dumpPath);
    if (!dumpLstat.isFile() || dumpLstat.isSymbolicLink()) {
      throw new Error(`BACKUP INTEGRITY FAILURE: Archive '${fileName}' must be a regular file.`);
    }
    if (dumpLstat.size !== expectedSize) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Size mismatch for '${fileName}' (expected ${expectedSize} bytes, got ${dumpLstat.size}).`,
      );
    }

    const header = readFilePrefix(dumpPath, PGDMP_MAGIC.length);
    if (!isValidPgCustomDumpHeader(header)) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Archive '${fileName}' does not have a valid PostgreSQL PGDMP header.`,
      );
    }

    const actualSha = computeFileSha256(dumpPath);
    if (actualSha !== expectedSha) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: SHA-256 checksum mismatch for '${fileName}' (archive corrupted or tampered).`,
      );
    }

    presentDbs.add(dbName);
    verifiedEntries.push({
      database: dbName,
      fileName,
      filePath: dumpPath,
      sizeBytes: dumpLstat.size,
      sha256: actualSha,
      rowCounts: entry.rowCounts && typeof entry.rowCounts === 'object' ? entry.rowCounts : {},
    });
  }

  for (const reqDb of requiredDatabases) {
    if (!presentDbs.has(reqDb)) {
      throw new Error(
        `BACKUP INTEGRITY FAILURE: Required database '${reqDb}' is missing from backup bundle.`,
      );
    }
  }

  return {
    bundleDir: resolvedBundle,
    manifest,
    entries: verifiedEntries,
  };
}
