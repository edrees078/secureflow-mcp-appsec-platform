/**
 * SecureFlow — Isolated OWASP ZAP Passive Baseline & Automation Framework Assessment Runner
 *
 * Implements P7-05 / P7-08 isolated passive DAST execution against a disposable,
 * network-isolated `secureflow-zap-test` Compose environment:
 *   1. Starts disposable PostgreSQL 17 (`127.0.0.1:15433`, DB `secureflow_zap_test`),
 *      verifies DB identity, applies Prisma migrations, and seeds synthetic fixtures.
 *   2. Starts disposable Keycloak 26.8.2, REST API, MCP Resource Server, and hardened
 *      Frontend static bundle server exclusively on `secureflow-zap-test_zap-internal` (`internal: true`).
 *   3. Verifies internal Docker network isolation (`Internal: true`, zero default gateway)
 *      without issuing external internet requests.
 *   4. Executes official `zap-baseline.py` scans (passive-only, form submission disabled,
 *      conservative `1000ms` pacing <= 60 req/min) against Frontend, REST API, and MCP Server.
 *   5. Executes an in-network MCP JSON-RPC semantic authorization verifier + official
 *      ZAP Automation Framework (`requestor` + `passiveScan-wait` + `report`) passive
 *      assessment covering unauthenticated routes, negative-auth BOLA checks, 404 resource
 *      checks, authenticated BFF API read routes, and authenticated MCP tool calls.
 *   6. Stages raw reports privately behind 0700 host containment, validates current-run
 *      evidence, exports ONLY sanitized artifacts into a fresh unique run directory
 *      outside Git, evaluates against `infra/zap/zap-acceptance-policy.json`, and
 *      enforces fail-closed verified teardown of `secureflow-zap-test` and temp dirs.
 */

import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { evaluateZapPolicy } from './evaluate-zap-policy.mjs';
import { provisionLeastPrivilegeAppRole } from './provision-app-db-role.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const ZAP_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/zap/compose.zap.yaml');
const REALM_TEMPLATE_FILE = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');
const COMPOSE_PROJECT = 'secureflow-zap-test';
const INTERNAL_NETWORK = `${COMPOSE_PROJECT}_zap-internal`;

const ZAP_IMMUTABLE_IMAGE =
  'ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c';
const NODE_IMMUTABLE_IMAGE =
  'node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4';

let cachedPg = null;
function loadPg() {
  if (!cachedPg) {
    const requireDomain = createRequire(path.join(REPO_ROOT, 'packages/domain/package.json'));
    cachedPg = requireDomain('pg');
  }
  return cachedPg;
}

const SYNTHETIC_IDS = {
  adminUserId: '11111111-1111-4111-8111-111111111101',
  foreignAnalystUserId: '11111111-1111-4111-8111-111111111102',
  alphaProjectId: '22222222-2222-4222-8222-222222222201',
  betaProjectId: '22222222-2222-4222-8222-222222222202',
  alphaFindingId: '33333333-3333-4333-8333-333333333301',
  betaFindingId: '33333333-3333-4333-8333-333333333302',
  alphaTaskId: '44444444-4444-4444-8444-444444444401',
};

const SCOPED_SUBPROCESS_ENV_KEYS = new Set([
  'PATH',
  'PATHEXT',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TERM',
  'LANG',
  'LC_ALL',
  'TZ',
  'TMP',
  'TMPDIR',
  'TEMP',
  'XDG_RUNTIME_DIR',
  'DOCKER_HOST',
  'DOCKER_CONTEXT',
  'DOCKER_CONFIG',
  'DOCKER_TLS_VERIFY',
  'DOCKER_CERT_PATH',
  'DOCKER_API_VERSION',
  'DOCKER_BUILDKIT',
  'COMPOSE_PROJECT_NAME',
  'COMPOSE_DOCKER_CLI_BUILD',
  'SYSTEMROOT',
  'COMSPEC',
  'WINDIR',
  'OS',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'APPDATA',
  'LOCALAPPDATA',
  'PROGRAMDATA',
  'PROGRAMFILES',
  'PROGRAMFILES(X86)',
  'COMMONPROGRAMFILES',
  'ALLUSERSPROFILE',
  'SYSTEMDRIVE',
  'NUMBER_OF_PROCESSORS',
  'PROCESSOR_ARCHITECTURE',
  'NODE_EXTRA_CA_CERTS',
  'CI',
  'GITHUB_ACTIONS',
  'RUNNER_TEMP',
  'RUNNER_OS',
]);

const EXPORTABLE_REPORT_EXTENSIONS = new Set(['.json', '.html', '.xml']);

export function createSecretRedactor() {
  const registeredSecrets = new Set();

  function register(secret) {
    if (typeof secret !== 'string') return;
    const trimmed = secret.trim();
    if (trimmed.length < 4) return;
    registeredSecrets.add(trimmed);
    const encoded = encodeURIComponent(trimmed);
    if (encoded !== trimmed && encoded.length >= 4) {
      registeredSecrets.add(encoded);
    }
    // If a Cookie header string is registered, also register individual cookie values
    if (trimmed.includes('=')) {
      for (const part of trimmed.split(';')) {
        const eqIdx = part.indexOf('=');
        if (eqIdx > 0) {
          const val = part.slice(eqIdx + 1).trim();
          if (val.length >= 4) {
            registeredSecrets.add(val);
            const encVal = encodeURIComponent(val);
            if (encVal !== val && encVal.length >= 4) {
              registeredSecrets.add(encVal);
            }
          }
        }
      }
    }
  }

  function sanitize(text) {
    let out = String(text ?? '');
    if (!out) return out;

    const sortedSecrets = Array.from(registeredSecrets).sort((a, b) => b.length - a.length);
    for (const secret of sortedSecrets) {
      if (out.includes(secret)) {
        out = out.split(secret).join('[REDACTED_SECRET]');
      }
    }

    return out
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]{10,}/gi, 'Bearer [REDACTED_TOKEN]')
      .replace(
        /(sf_session|__Host-sf_session|sf_sid|JSESSIONID|KC_RESTART|AUTH_SESSION_ID)=[^;\s"'<&]+/gi,
        '$1=[REDACTED_SESSION]',
      )
      .replace(/postgres(?:ql)?:\/\/[^:\s"']+:[^@\s"']+@/gi, 'postgresql://[REDACTED]:[REDACTED]@')
      .replace(/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, '[REDACTED_JWT]')
      .replace(
        /(ANALYST_PASSWORD|ZAP_POSTGRES_PASSWORD|ZAP_APP_DB_PASSWORD|ZAP_KEYCLOAK_ADMIN_PASSWORD|ZAP_OIDC_CLIENT_SECRET|ZAP_KEYCLOAK_ADMIN_USER_PASSWORD|ZAP_KEYCLOAK_ANALYST_USER_PASSWORD|ZAP_KEYCLOAK_DEV_USER_PASSWORD|DATABASE_URL)\s*=\s*[^\s"';]+/gi,
        '$1=[REDACTED_SECRET]',
      );
  }

  function formatError(err) {
    if (err instanceof Error) {
      return sanitize(err.message);
    }
    if (err && typeof err === 'object' && 'message' in err) {
      return sanitize(String(err.message));
    }
    return sanitize(String(err ?? 'Unknown error'));
  }

  return {
    register,
    sanitize,
    formatError,
    getRegisteredCount: () => registeredSecrets.size,
  };
}

export function buildScopedSubprocessEnv(extraEnv = {}, baseEnv = process.env) {
  const scoped = {};
  for (const [key, value] of Object.entries(baseEnv ?? {})) {
    if (typeof value !== 'string') continue;
    if (SCOPED_SUBPROCESS_ENV_KEYS.has(key.toUpperCase())) {
      scoped[key] = value;
    }
  }
  for (const [key, value] of Object.entries(extraEnv ?? {})) {
    if (typeof value === 'string') {
      scoped[key] = value;
    }
  }
  return scoped;
}

export function buildAcquireAuthDockerArgs({
  internalNetwork = INTERNAL_NETWORK,
  repoRoot = REPO_ROOT,
  authOutDir,
  nodeImage = NODE_IMMUTABLE_IMAGE,
  dockerHostUserArgs = [],
}) {
  return [
    'run',
    '--rm',
    ...dockerHostUserArgs,
    '--network',
    internalNetwork,
    '-v',
    `${toDockerMountPath(repoRoot)}/infra/zap/acquire-synthetic-auth.mjs:/opt/acquire-synthetic-auth.mjs:ro`,
    '-v',
    `${toDockerMountPath(authOutDir)}:/out:rw`,
    '-e',
    'API_BASE_URL=http://zap-api:13000',
    '-e',
    'KEYCLOAK_ISSUER_URL=http://zap-keycloak:8080/realms/secureflow',
    '-e',
    'MCP_RESOURCE_URL=http://zap-mcp:13001/mcp',
    '-e',
    'ANALYST_USERNAME=analyst@secureflow.example',
    // Forward ANALYST_PASSWORD from the narrowly scoped subprocess environment;
    // never place the secret value in CLI argv.
    '-e',
    'ANALYST_PASSWORD',
    '-e',
    'AUTH_OUT_PATH=/out/auth.json',
    nodeImage,
    'node',
    '/opt/acquire-synthetic-auth.mjs',
  ];
}

function normalizeForComparison(filePath) {
  const resolved = path.resolve(filePath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isPathInsideOrEqual(candidatePath, rootPath) {
  const rel = path.relative(normalizeForComparison(rootPath), normalizeForComparison(candidatePath));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function getSystemTempSymlinkPrefixes() {
  const rawTmp = path.resolve(os.tmpdir());
  let realTmp = rawTmp;
  try {
    realTmp = fs.realpathSync(rawTmp);
  } catch {
    return new Set();
  }
  if (normalizeForComparison(rawTmp) === normalizeForComparison(realTmp)) {
    return new Set();
  }
  const prefixes = new Set();
  const parsed = path.parse(rawTmp);
  let cur = parsed.root;
  const segments = rawTmp.slice(parsed.root.length).split(path.sep).filter(Boolean);
  for (const seg of segments) {
    cur = path.join(cur, seg);
    prefixes.add(normalizeForComparison(cur));
  }
  return prefixes;
}

function assertNoUnsafeSymlinksInPath(targetPath) {
  const resolved = path.resolve(targetPath);
  const parsed = path.parse(resolved);
  const segments = resolved.slice(parsed.root.length).split(path.sep).filter(Boolean);
  const exemptedPrefixes = getSystemTempSymlinkPrefixes();

  let current = parsed.root;
  let deepestExisting = parsed.root;
  const remainingSegments = [];
  let missingEncountered = false;

  for (const seg of segments) {
    current = path.join(current, seg);
    if (missingEncountered) {
      remainingSegments.push(seg);
      continue;
    }
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        missingEncountered = true;
        remainingSegments.push(seg);
        continue;
      }
      throw err;
    }
    if (stat.isSymbolicLink() && !exemptedPrefixes.has(normalizeForComparison(current))) {
      throw new Error(
        `Refusing unsafe symlink or junction in path (${current}); report destinations must be real directories.`,
      );
    }
    deepestExisting = current;
  }

  const canonicalBase = fs.realpathSync(deepestExisting);
  const canonicalTarget = path.join(canonicalBase, ...remainingSegments);
  return { resolved, canonicalTarget, exists: !missingEncountered };
}

export function validateAndPrepareReportRootDir(rawReportDir, repoRoot = REPO_ROOT) {
  if (typeof rawReportDir !== 'string' || !rawReportDir.trim() || rawReportDir.includes('\0')) {
    throw new Error('Invalid --report-dir path.');
  }
  const repoReal = fs.realpathSync(repoRoot);
  const { canonicalTarget, exists } = assertNoUnsafeSymlinksInPath(rawReportDir);

  if (isPathInsideOrEqual(canonicalTarget, repoReal)) {
    throw new Error(
      `Refusing --report-dir inside repository (${canonicalTarget}); ZAP reports must be stored outside the public Git repo.`,
    );
  }

  if (exists) {
    const stat = fs.lstatSync(canonicalTarget);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new Error(`Refusing non-directory or symlink --report-dir (${canonicalTarget}).`);
    }
  } else {
    fs.mkdirSync(canonicalTarget, { recursive: true, mode: 0o700 });
  }

  if (
    process.platform !== 'win32' &&
    normalizeForComparison(canonicalTarget) !== normalizeForComparison(fs.realpathSync(os.tmpdir()))
  ) {
    fs.chmodSync(canonicalTarget, 0o700);
  }

  return canonicalTarget;
}

export function generateRunId(now = new Date()) {
  const isoSlug = now.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return `zap-run-${isoSlug}-${crypto.randomBytes(6).toString('hex')}`;
}

export function createUniqueAssessmentRunDir(reportRootDir, runId = generateRunId()) {
  if (!/^zap-run-[A-Za-z0-9_-]+$/.test(runId)) {
    throw new Error(`Invalid assessment runId: ${runId}`);
  }
  assertNoUnsafeSymlinksInPath(reportRootDir);
  const runExportDir = path.join(reportRootDir, runId);
  fs.mkdirSync(runExportDir, { recursive: false, mode: 0o700 });
  if (process.platform !== 'win32') {
    fs.chmodSync(runExportDir, 0o700);
  }
  const stat = fs.lstatSync(runExportDir);
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new Error(`Assessment run directory verification failed (${runExportDir}).`);
  }
  return runExportDir;
}

export function createPrivateTempLayout(baseTmpDir = os.tmpdir()) {
  const workTmpDir = fs.mkdtempSync(path.join(baseTmpDir, 'sf-zap-work-'));
  if (process.platform !== 'win32') {
    fs.chmodSync(workTmpDir, 0o700);
  }

  const realmImportDir = path.join(workTmpDir, 'keycloak-import');
  const authOutDir = path.join(workTmpDir, 'auth-out');
  const afPlanDir = path.join(workTmpDir, 'af-plan');
  const stagingRootDir = path.join(workTmpDir, 'staging');

  // All leaf mount directories live strictly behind 0700 workTmpDir containment.
  // Docker bind-mounts leaf directories directly into containers without traversing workTmpDir,
  // while other local host users are blocked at workTmpDir (0700).
  fs.mkdirSync(realmImportDir, { recursive: false, mode: 0o755 });
  fs.mkdirSync(authOutDir, { recursive: false, mode: 0o700 });
  fs.mkdirSync(afPlanDir, { recursive: false, mode: 0o755 });
  fs.mkdirSync(stagingRootDir, { recursive: false, mode: 0o700 });

  if (process.platform !== 'win32') {
    fs.chmodSync(realmImportDir, 0o755);
    fs.chmodSync(authOutDir, 0o700);
    fs.chmodSync(afPlanDir, 0o755);
    fs.chmodSync(stagingRootDir, 0o700);
  }

  function createScanStagingDir(scanName) {
    const safeName = String(scanName).replace(/[^A-Za-z0-9_-]/g, '_');
    const dirPath = path.join(stagingRootDir, safeName);
    fs.mkdirSync(dirPath, { recursive: false, mode: 0o777 });
    if (process.platform !== 'win32') {
      // Permissive container leaf mount strictly behind 0700 workTmpDir & 0700 stagingRootDir
      fs.chmodSync(dirPath, 0o777);
    }
    return dirPath;
  }

  return {
    workTmpDir,
    realmImportDir,
    authOutDir,
    afPlanDir,
    stagingRootDir,
    createScanStagingDir,
  };
}

export function writePrivateFileAtomic(destPath, content, mode = 0o600) {
  const dir = path.dirname(destPath);
  const dirStat = fs.lstatSync(dir);
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    throw new Error(`Refusing to write into non-directory or symlink (${dir}).`);
  }
  try {
    const existingStat = fs.lstatSync(destPath);
    if (existingStat.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink destination (${destPath}).`);
    }
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  const tmpPath = `${destPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode, flag: 'wx' });
  if (process.platform !== 'win32') {
    fs.chmodSync(tmpPath, mode);
  }
  fs.renameSync(tmpPath, destPath);
}

export function verifyCurrentRunArtifact(
  filePath,
  { scanStartedAtMs, label, clockSkewToleranceMs = 2000, requireJson = false, expectedOrigin = null },
) {
  let stat;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`Missing current-run artifact (${label}): ${path.basename(filePath)}`);
    }
    throw err;
  }

  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Unsafe non-regular artifact (${label}): ${path.basename(filePath)}`);
  }
  if (stat.size === 0) {
    throw new Error(`Empty current-run artifact (${label}): ${path.basename(filePath)}`);
  }
  if (typeof scanStartedAtMs === 'number' && stat.mtimeMs < scanStartedAtMs - clockSkewToleranceMs) {
    throw new Error(
      `Stale artifact rejected (${label}): mtime ${new Date(stat.mtimeMs).toISOString()} precedes scan start ${new Date(scanStartedAtMs).toISOString()}`,
    );
  }

  if (!requireJson) {
    return { stat };
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    throw new Error(`Malformed JSON in current-run artifact (${label}): ${path.basename(filePath)}`);
  }

  if (expectedOrigin) {
    const sites = Array.isArray(parsed?.site) ? parsed.site : [];
    const matched = sites.some((site) => {
      const name = String(site?.['@name'] ?? '');
      try {
        return new URL(name).origin === expectedOrigin;
      } catch {
        return name.startsWith(expectedOrigin);
      }
    });
    if (!matched) {
      throw new Error(
        `Mismatched target origin in current-run report (${label}): expected ${expectedOrigin}`,
      );
    }
  }

  return { stat, parsed };
}

export function verifyCurrentRunQueueArtifact(
  filePath,
  { scanStartedAtMs, label, clockSkewToleranceMs = 2000 },
) {
  const { parsed } = verifyCurrentRunArtifact(filePath, {
    scanStartedAtMs,
    label,
    clockSkewToleranceMs,
    requireJson: true,
  });
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    parsed.source !== 'zap_local_management_api' ||
    typeof parsed.recordsToScanFinal !== 'number' ||
    typeof parsed.activeTasksFinal !== 'number' ||
    typeof parsed.timedOut !== 'boolean'
  ) {
    throw new Error(`Malformed or mismatched queue telemetry artifact (${label})`);
  }
  return parsed;
}

export function exportSanitizedReportArtifacts({ stagingDir, destDir, expectedFilenames, redactor }) {
  const exported = [];
  for (const name of expectedFilenames) {
    if (path.basename(name) !== name) {
      throw new Error(`Invalid export filename: ${name}`);
    }
    const ext = path.extname(name).toLowerCase();
    if (!EXPORTABLE_REPORT_EXTENSIONS.has(ext)) {
      throw new Error(`Refusing to export unsupported artifact extension: ${name}`);
    }
    const srcPath = path.join(stagingDir, name);
    const stat = fs.lstatSync(srcPath);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error(`Refusing to export non-regular staged artifact: ${name}`);
    }
    const rawContent = fs.readFileSync(srcPath, 'utf8');
    const sanitizedContent = redactor.sanitize(rawContent);
    const destPath = path.join(destDir, name);
    writePrivateFileAtomic(destPath, sanitizedContent, 0o600);
    exported.push(destPath);
  }
  return exported;
}

export function cleanupAssessmentEnvironment({
  runDockerDown,
  inspectRemainingDockerResources,
  workTmpDir,
  redactor = createSecretRedactor(),
}) {
  const errors = [];

  try {
    runDockerDown();
  } catch (err) {
    errors.push(`Docker Compose teardown failed: ${redactor.formatError(err)}`);
  }

  try {
    const remaining = inspectRemainingDockerResources();
    if (Array.isArray(remaining) && remaining.length > 0) {
      errors.push(
        `Docker teardown verification failed; leftover resources: ${redactor.sanitize(remaining.join(', '))}`,
      );
    }
  } catch (err) {
    errors.push(`Docker teardown verification error: ${redactor.formatError(err)}`);
  }

  if (workTmpDir) {
    try {
      fs.rmSync(workTmpDir, { recursive: true, force: true });
    } catch (err) {
      errors.push(`Temporary directory removal failed: ${redactor.formatError(err)}`);
    }
    if (fs.existsSync(workTmpDir)) {
      errors.push('Temporary directory verification failed: work directory still exists after removal.');
    }
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

function parseArgs(argv) {
  let reportDir = '';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--report-dir' && argv[i + 1]) {
      reportDir = argv[i + 1];
      i += 1;
    }
  }
  if (!reportDir) {
    reportDir = path.join(os.tmpdir(), 'secureflow-zap-reports');
  }
  const validatedReportRoot = validateAndPrepareReportRootDir(reportDir, REPO_ROOT);
  return { reportDir: validatedReportRoot };
}

function toDockerMountPath(winOrPosixPath) {
  return path.resolve(winOrPosixPath).replace(/\\/g, '/');
}

function randomSecret(bytes = 24) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function runCommand(cmd, args, options = {}) {
  const redactor = options.redactor ?? createSecretRedactor();
  try {
    const stdout = execFileSync(cmd, args, {
      cwd: options.cwd ?? REPO_ROOT,
      env: options.env ?? buildScopedSubprocessEnv(),
      encoding: 'utf8',
      timeout: options.timeout ?? 300_000,
      stdio: options.stdio ?? 'pipe',
    });
    return stdout;
  } catch (err) {
    const exitCode = typeof err?.status === 'number' ? err.status : 'unknown';
    const signal = err?.signal ? `, signal=${String(err.signal)}` : '';
    const code = err?.code ? `, code=${String(err.code)}` : '';
    const rawStderr = typeof err?.stderr === 'string' ? err.stderr : '';
    const rawStdout = typeof err?.stdout === 'string' ? err.stdout : '';
    const detail = redactor.sanitize((rawStderr || rawStdout).trim()).slice(-2000);
    const sanitizedSubcommand = args.length > 0 ? redactor.sanitize(String(args[0])) : '';
    const summary = `Subprocess "${cmd}${sanitizedSubcommand ? ` ${sanitizedSubcommand}` : ''}" failed (exit=${exitCode}${signal}${code})`;
    throw new Error(detail ? `${summary}: ${detail}` : summary);
  }
}

export function runDockerCommandAllowNonZero(args, timeout = 300_000, options = {}) {
  const redactor = options.redactor ?? createSecretRedactor();
  const startedAt = Date.now();
  try {
    const stdout = execFileSync('docker', args, {
      cwd: REPO_ROOT,
      env: options.env ?? buildScopedSubprocessEnv(),
      encoding: 'utf8',
      timeout,
      stdio: 'pipe',
    });
    return {
      exitCode: 0,
      durationMs: Date.now() - startedAt,
      stdout: redactor.sanitize(stdout),
      stderr: '',
    };
  } catch (err) {
    const exitCode = typeof err?.status === 'number' ? err.status : 1;
    const stdout = typeof err?.stdout === 'string' ? redactor.sanitize(err.stdout) : '';
    const stderr = typeof err?.stderr === 'string' ? redactor.sanitize(err.stderr) : '';
    return { exitCode, durationMs: Date.now() - startedAt, stdout, stderr };
  }
}

function inspectRemainingComposeResources(redactor) {
  const remaining = [];
  const checks = [
    ['container', ['ps', '-a', '--filter', `label=com.docker.compose.project=${COMPOSE_PROJECT}`, '-q']],
    ['network', ['network', 'ls', '--filter', `label=com.docker.compose.project=${COMPOSE_PROJECT}`, '-q']],
    ['volume', ['volume', 'ls', '--filter', `label=com.docker.compose.project=${COMPOSE_PROJECT}`, '-q']],
  ];
  for (const [kind, args] of checks) {
    const out = runCommand('docker', args, { timeout: 30_000, redactor }).trim();
    if (out) {
      for (const id of out.split(/\r?\n/).filter(Boolean)) {
        remaining.push(`${kind}:${id}`);
      }
    }
  }
  return remaining;
}

function buildDisposableRealmConfig() {
  const realm = JSON.parse(fs.readFileSync(REALM_TEMPLATE_FILE, 'utf8'));

  const mcpScope = (realm.clientScopes ?? []).find((s) => s.name === 'mcp:tools:read');
  if (!mcpScope) {
    throw new Error('Expected mcp:tools:read clientScope in realm template');
  }
  for (const mapper of mcpScope.protocolMappers ?? []) {
    if (mapper.name === 'mcp-resource-uri-audience' && mapper.config) {
      mapper.config['included.custom.audience'] = 'http://zap-mcp:13001/mcp';
    }
  }

  const bffClient = (realm.clients ?? []).find((c) => c.clientId === 'secureflow-bff');
  if (!bffClient) {
    throw new Error('Expected secureflow-bff client in realm template');
  }
  bffClient.redirectUris = [
    'http://zap-api:13000/api/v1/auth/callback',
    'http://zap-web:14173/api/v1/auth/callback',
  ];
  bffClient.webOrigins = ['http://zap-api:13000', 'http://zap-web:14173'];
  bffClient.attributes = {
    ...(bffClient.attributes ?? {}),
    'post.logout.redirect.uris': 'http://zap-web:14173/login##http://zap-api:13000/login',
  };

  const mcpClient = (realm.clients ?? []).find((c) => c.clientId === 'secureflow-mcp-client');
  if (!mcpClient) {
    throw new Error('Expected secureflow-mcp-client in realm template');
  }
  mcpClient.redirectUris = [
    'http://zap-mcp:13001/oauth/callback',
    'http://127.0.0.1:6274/oauth/callback',
  ];
  mcpClient.webOrigins = ['http://zap-mcp:13001', 'http://127.0.0.1:6274'];

  return realm;
}

async function seedDisposableDatabase(dbUrl) {
  const pg = loadPg();
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  try {
    const idCheck = await client.query(
      `SELECT current_database() AS db_name, version() AS pg_version, inet_server_port() AS server_port`,
    );
    const row = idCheck.rows[0];
    if (row?.db_name !== 'secureflow_zap_test') {
      throw new Error(`Unsafe database target: expected secureflow_zap_test, got ${row?.db_name}`);
    }

    await client.query(
      `INSERT INTO public.users (id, sub, email, display_name, global_role, is_active, created_at, updated_at)
       VALUES
         ($1::uuid, 'zap-seed-admin-sub', 'zap-admin@example.com', 'ZAP Synthetic Admin', 'ADMIN', true, NOW(), NOW()),
         ($2::uuid, 'zap-seed-foreign-analyst-sub', 'zap-foreign-analyst@example.com', 'ZAP Foreign Analyst', 'ANALYST', true, NOW(), NOW())
       ON CONFLICT (id) DO NOTHING;`,
      [SYNTHETIC_IDS.adminUserId, SYNTHETIC_IDS.foreignAnalystUserId],
    );

    await client.query(
      `INSERT INTO public.projects (id, name, slug, description, is_active, created_by_id, created_at, updated_at)
       VALUES
         ($1::uuid, 'ZAP Alpha Assessment Project', 'zap-alpha-assessment', 'Synthetic authorized project for OWASP ZAP passive observation', true, $3::uuid, NOW(), NOW()),
         ($2::uuid, 'ZAP Beta Restricted Project', 'zap-beta-restricted', 'Synthetic unauthorized project for BOLA existence-hiding verification', true, $3::uuid, NOW(), NOW())
       ON CONFLICT (id) DO NOTHING;`,
      [SYNTHETIC_IDS.alphaProjectId, SYNTHETIC_IDS.betaProjectId, SYNTHETIC_IDS.adminUserId],
    );

    await client.query(
      `INSERT INTO public.findings (
         id, project_id, title, description, severity, category, status, created_by_id, is_deleted, version, created_at, updated_at
       )
       VALUES
         (
           $1::uuid,
           $3::uuid,
           'Synthetic TLS Header Verification Sample',
           'Synthetic low-sensitivity finding record used for passive ZAP HTTP inspection.',
           'MEDIUM'::finding_severity,
           'CONFIG_EXPOSURE'::finding_category,
           'TRIAGED'::finding_status,
           $5::uuid,
           false,
           1,
           NOW(),
           NOW()
         ),
         (
           $2::uuid,
           $4::uuid,
           'Synthetic Confidential Cross-Project Record',
           'Unauthorized cross-project synthetic finding; must remain hidden (HTTP 404).',
           'HIGH'::finding_severity,
           'ACCESS_CONTROL'::finding_category,
           'OPEN'::finding_status,
           $6::uuid,
           false,
           1,
           NOW(),
           NOW()
         )
       ON CONFLICT (id) DO NOTHING;`,
      [
        SYNTHETIC_IDS.alphaFindingId,
        SYNTHETIC_IDS.betaFindingId,
        SYNTHETIC_IDS.alphaProjectId,
        SYNTHETIC_IDS.betaProjectId,
        SYNTHETIC_IDS.adminUserId,
        SYNTHETIC_IDS.foreignAnalystUserId,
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
         $3::uuid,
         'Synthetic passive remediation task verification.',
         'Synthetic passive verification remediation note.',
         'IN_PROGRESS'::remediation_task_status,
         NOW(),
         NOW()
       )
       ON CONFLICT (id) DO NOTHING;`,
      [SYNTHETIC_IDS.alphaTaskId, SYNTHETIC_IDS.alphaFindingId, SYNTHETIC_IDS.adminUserId],
    );
  } finally {
    await client.end();
  }
}

async function promoteAnalystMembership(dbUrl, analystSub) {
  const pg = loadPg();
  const client = new pg.Client({ connectionString: dbUrl });
  await client.connect();
  try {
    const userRes = await client.query(
      `UPDATE public.users
       SET global_role = 'ANALYST', updated_at = NOW()
       WHERE sub = $1
       RETURNING id;`,
      [analystSub],
    );
    const analystId = userRes.rows[0]?.id;
    if (!analystId) {
      throw new Error(`Expected JIT-provisioned analyst user with sub=${analystSub}`);
    }
    await client.query(
      `INSERT INTO public.project_members (id, project_id, user_id, role, added_by_id, created_at, updated_at)
       VALUES ($1::uuid, $2::uuid, $3::uuid, 'ANALYST'::project_role, $4::uuid, NOW(), NOW())
       ON CONFLICT (project_id, user_id) DO NOTHING;`,
      [crypto.randomUUID(), SYNTHETIC_IDS.alphaProjectId, analystId, SYNTHETIC_IDS.adminUserId],
    );
    return analystId;
  } finally {
    await client.end();
  }
}

function createAutomationPlanYaml({
  cookieHeader,
  mcpAccessToken,
  alphaProjectId,
  betaProjectId,
  alphaFindingId,
}) {
  const webOrigin = 'http://zap-web:14173';
  const apiOrigin = 'http://zap-api:13000';
  const mcpOrigin = 'http://zap-mcp:13001';
  const kcOrigin = 'http://zap-keycloak:8080';
  const cookieEscaped = cookieHeader.replace(/'/g, "''");
  const bearerEscaped = `Bearer ${mcpAccessToken}`.replace(/'/g, "''");
  const mcpInitData = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'secureflow-zap-passive-observer', version: '1.0.0' },
    },
  });
  const mcpToolsListData = JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {},
  });
  const mcpListFindingsData = JSON.stringify({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'list_my_findings',
      arguments: { page: 1, limit: 10 },
    },
  });
  const mcpGetDetailsData = JSON.stringify({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: {
      name: 'get_finding_details',
      arguments: { findingId: alphaFindingId },
    },
  });
  const mcpGetRemediationData = JSON.stringify({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: {
      name: 'get_remediation_summary',
      arguments: { findingId: alphaFindingId },
    },
  });
  const mcpUnauthorizedData = JSON.stringify({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: {
      name: 'get_finding_details',
      arguments: { findingId: SYNTHETIC_IDS.betaFindingId },
    },
  });

  return `env:
  contexts:
    - name: "SecureFlow-Isolated-Passive"
      urls:
        - "${webOrigin}"
        - "${apiOrigin}"
        - "${mcpOrigin}"
      includePaths:
        - "${webOrigin}/.*"
        - "${apiOrigin}/.*"
        - "${mcpOrigin}/.*"
      excludePaths:
        - "${apiOrigin}/api/v1/auth/logout.*"
        - "${apiOrigin}/api/v1/auth/callback.*"
        - "${kcOrigin}/.*"
  parameters:
    failOnError: true
    failOnWarning: false
    progressToStdout: true

jobs:
  - type: passiveScan-config
    parameters:
      maxAlertsPerRule: 15
      scanOnlyInScope: true
      enableTags: false

  - type: requestor
    parameters:
      user: ""
    requests:
      - name: "Frontend Root"
        url: "${webOrigin}/"
        method: "GET"
        responseCode: 200
      - name: "Frontend Login SPA Route"
        url: "${webOrigin}/login"
        method: "GET"
        responseCode: 200
      - name: "Frontend Missing Asset (404)"
        url: "${webOrigin}/assets/missing-check.js"
        method: "GET"
        responseCode: 404
      - name: "Frontend Missing Robots (404)"
        url: "${webOrigin}/robots.txt"
        method: "GET"
        responseCode: 404
      - name: "API Health Ready"
        url: "${apiOrigin}/health/ready"
        method: "GET"
        responseCode: 200
      - name: "API Unauthenticated Auth Me (401)"
        url: "${apiOrigin}/api/v1/auth/me"
        method: "GET"
        responseCode: 401
      - name: "API Unauthenticated Projects (401)"
        url: "${apiOrigin}/api/v1/projects"
        method: "GET"
        responseCode: 401
      - name: "API Unauthenticated Findings (401)"
        url: "${apiOrigin}/api/v1/findings"
        method: "GET"
        responseCode: 401
      - name: "API Unauthenticated Unknown /api/v1 Route (401)"
        url: "${apiOrigin}/api/v1/not-found-check"
        method: "GET"
        responseCode: 401
      - name: "MCP Protected Resource Metadata (/mcp)"
        url: "${mcpOrigin}/.well-known/oauth-protected-resource/mcp"
        method: "GET"
        responseCode: 200
      - name: "MCP Protected Resource Metadata (root)"
        url: "${mcpOrigin}/.well-known/oauth-protected-resource"
        method: "GET"
        responseCode: 200
      - name: "MCP Unauthenticated POST (401)"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 401
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
        data: '${mcpInitData}'
      - name: "MCP Unknown Route (404)"
        url: "${mcpOrigin}/not-found-check"
        method: "GET"
        responseCode: 404
      - name: "API Authenticated Auth Me"
        url: "${apiOrigin}/api/v1/auth/me"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Projects List"
        url: "${apiOrigin}/api/v1/projects"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Authorized Project Detail"
        url: "${apiOrigin}/api/v1/projects/${alphaProjectId}"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Unauthorized Project BOLA (404)"
        url: "${apiOrigin}/api/v1/projects/${betaProjectId}"
        method: "GET"
        responseCode: 404
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Findings List"
        url: "${apiOrigin}/api/v1/findings"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "API Authenticated Finding Detail"
        url: "${apiOrigin}/api/v1/findings/${alphaFindingId}"
        method: "GET"
        responseCode: 200
        headers:
          - 'Cookie: ${cookieEscaped}'
          - "Origin: ${webOrigin}"
      - name: "MCP Authenticated Initialize"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpInitData}'
      - name: "MCP Authenticated tools/list"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpToolsListData}'
      - name: "MCP Authenticated list_my_findings"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpListFindingsData}'
      - name: "MCP Authenticated get_finding_details"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpGetDetailsData}'
      - name: "MCP Authenticated get_remediation_summary"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpGetRemediationData}'
      - name: "MCP Authenticated Cross-Project BOLA (tool error / hidden)"
        url: "${mcpOrigin}/mcp"
        method: "POST"
        responseCode: 200
        headers:
          - "Content-Type: application/json"
          - "Accept: application/json, text/event-stream"
          - 'Authorization: ${bearerEscaped}'
        data: '${mcpUnauthorizedData}'

  - type: passiveScan-wait
    parameters:
      maxDuration: 5

  - type: outputSummary
    parameters:
      format: Long
      summaryFile: "/zap/wrk/zap-af-passive-summary.json"

  - type: report
    parameters:
      template: "traditional-json"
      reportDir: "/zap/wrk/"
      reportFile: "zap-af-passive.json"
      reportTitle: "SecureFlow Passive Automation Framework Report"
      displayReport: false

  - type: report
    parameters:
      template: "traditional-html"
      reportDir: "/zap/wrk/"
      reportFile: "zap-af-passive.html"
      reportTitle: "SecureFlow Passive Automation Framework Report"
      displayReport: false

  - type: report
    parameters:
      template: "traditional-xml"
      reportDir: "/zap/wrk/"
      reportFile: "zap-af-passive.xml"
      reportTitle: "SecureFlow Passive Automation Framework Report"
      displayReport: false
`;
}

function summarizeZapJsonReport(raw, redactor) {
  const alerts = [];
  let totalInstances = 0;
  for (const site of raw.site ?? []) {
    for (const alert of site.alerts ?? []) {
      const instances = Array.isArray(alert.instances) ? alert.instances : [];
      totalInstances += instances.length;
      const sanitizedUris = Array.from(
        new Set(
          instances.map((inst) => {
            try {
              const u = new URL(inst.uri);
              return `${u.origin}${u.pathname}`;
            } catch {
              return redactor.sanitize(String(inst.uri ?? ''));
            }
          }),
        ),
      );
      const sampleEvidences = Array.from(
        new Set(
          instances
            .map((i) =>
              redactor.sanitize(
                [i.evidence ?? '', i.otherinfo ?? ''].filter(Boolean).join(' | ').slice(0, 260),
              ),
            )
            .filter(Boolean),
        ),
      );
      alerts.push({
        pluginid: String(alert.pluginid ?? ''),
        alertRef: String(alert.alertRef ?? ''),
        name: String(alert.name ?? alert.alert ?? ''),
        riskcode: String(alert.riskcode ?? ''),
        riskdesc: String(alert.riskdesc ?? ''),
        confidence: String(alert.confidence ?? ''),
        cweid: String(alert.cweid ?? ''),
        wascid: String(alert.wascid ?? ''),
        count: Number.parseInt(String(alert.count ?? instances.length), 10) || instances.length,
        endpoints: sanitizedUris,
        sampleMethods: Array.from(new Set(instances.map((i) => i.method).filter(Boolean))),
        sampleEvidences,
      });
    }
  }
  return {
    zapVersion: raw['@version'] ?? null,
    siteCount: (raw.site ?? []).length,
    totalInstances,
    alerts,
  };
}

function countContainer429Responses(redactor) {
  let count = 0;
  for (const container of ['secureflow-zap-api', 'secureflow-zap-mcp']) {
    const res = runDockerCommandAllowNonZero(['logs', container], 15_000, { redactor });
    const combined = `${res.stdout}\n${res.stderr}`;
    const matches = combined.match(/"statusCode":429|"status":429|HTTP\/1\.[01]"\s+429/g);
    if (matches) {
      count += matches.length;
    }
  }
  return count;
}

async function main() {
  const redactor = createSecretRedactor();
  const { reportDir } = parseArgs(process.argv.slice(2));
  const runId = generateRunId();
  const runExportDir = createUniqueAssessmentRunDir(reportDir, runId);
  const tempLayout = createPrivateTempLayout(os.tmpdir());
  const { workTmpDir, realmImportDir, authOutDir, afPlanDir, createScanStagingDir } = tempLayout;

  const zapPgPort = '15433';
  const zapPgUser = 'zap_assessment';
  const zapPgPass = randomSecret(16);
  const zapAppDbUser = 'secureflow_app';
  const zapAppDbPass = randomSecret(16);
  const zapDbName = 'secureflow_zap_test';
  const zapDbUrl = `postgresql://${zapPgUser}:${zapPgPass}@127.0.0.1:${zapPgPort}/${zapDbName}?schema=public`;

  const kcAdminPass = randomSecret(16);
  const oidcClientSecret = randomSecret(24);
  const kcAdminUserPass = randomSecret(16);
  const kcAnalystUserPass = randomSecret(16);
  const kcDevUserPass = randomSecret(16);

  // Register all generated runtime secrets for mandatory redaction across logs, errors, and reports
  for (const secret of [
    zapPgPass,
    zapAppDbPass,
    zapDbUrl,
    kcAdminPass,
    oidcClientSecret,
    kcAdminUserPass,
    kcAnalystUserPass,
    kcDevUserPass,
  ]) {
    redactor.register(secret);
  }

  const composeEnv = buildScopedSubprocessEnv({
    ZAP_POSTGRES_PORT: zapPgPort,
    ZAP_POSTGRES_USER: zapPgUser,
    ZAP_POSTGRES_PASSWORD: zapPgPass,
    ZAP_APP_DB_USER: zapAppDbUser,
    ZAP_APP_DB_PASSWORD: zapAppDbPass,
    ZAP_POSTGRES_DB: zapDbName,
    ZAP_KEYCLOAK_ADMIN_USER: 'zap-kc-admin',
    ZAP_KEYCLOAK_ADMIN_PASSWORD: kcAdminPass,
    ZAP_OIDC_CLIENT_SECRET: oidcClientSecret,
    ZAP_KEYCLOAK_ADMIN_USER_PASSWORD: kcAdminUserPass,
    ZAP_KEYCLOAK_ANALYST_USER_PASSWORD: kcAnalystUserPass,
    ZAP_KEYCLOAK_DEV_USER_PASSWORD: kcDevUserPass,
    ZAP_REALM_IMPORT_DIR: toDockerMountPath(realmImportDir),
    ZAP_NODE_IMAGE: NODE_IMMUTABLE_IMAGE,
  });

  const composeBaseArgs = ['compose', '-p', COMPOSE_PROJECT, '-f', ZAP_COMPOSE_FILE];
  const results = {
    runId,
    startedAt: new Date().toISOString(),
    zapImage: ZAP_IMMUTABLE_IMAGE,
    nodeImage: NODE_IMMUTABLE_IMAGE,
    internalNetwork: INTERNAL_NETWORK,
    pacingPolicy: {
      spiderRequestWaitTimeMs: 1000,
      maxSpiderReqPerMinTheoretical: 60,
      cooldownBeforeAfMs: 2000,
    },
    baselineScans: [],
    mcpSemantics: null,
    automationFramework: null,
    isolationVerification: null,
    rateLimit429Count: 0,
    policyEvaluation: null,
  };

  let primaryError = null;
  let summaryWritten = false;

  try {
    let realmJson = buildDisposableRealmConfig();
    writePrivateFileAtomic(
      path.join(realmImportDir, 'secureflow-realm.json'),
      JSON.stringify(realmJson, null, 2),
      0o644,
    );
    realmJson = null;

    console.log(`=== [1/8] Building disposable SecureFlow runtime image (runId=${runId}) ===`);
    runCommand('docker', [...composeBaseArgs, 'build'], {
      env: composeEnv,
      timeout: 600_000,
      redactor,
    });

    console.log('=== [2/8] Starting disposable PostgreSQL 17 and verifying identity ===');
    runCommand('docker', [...composeBaseArgs, 'up', '-d', '--wait', 'zap-postgres'], {
      env: composeEnv,
      redactor,
    });

    const prismaCliPath = path.join(REPO_ROOT, 'packages/domain/node_modules/prisma/build/index.js');
    runCommand(process.execPath, [prismaCliPath, 'migrate', 'deploy'], {
      cwd: path.join(REPO_ROOT, 'packages/domain'),
      env: buildScopedSubprocessEnv({ DATABASE_URL: zapDbUrl }),
      redactor,
    });
    await seedDisposableDatabase(zapDbUrl);
    await provisionLeastPrivilegeAppRole({
      adminDatabaseUrl: zapDbUrl,
      appRoleName: zapAppDbUser,
      appPassword: zapAppDbPass,
    });
    console.log('✅ Verified disposable database secureflow_zap_test, seeded synthetic fixtures, and provisioned least-privilege runtime role.');

    console.log('=== [3/8] Starting isolated Keycloak, REST API, MCP Server, and hardened Web server ===');
    runCommand(
      'docker',
      [...composeBaseArgs, 'up', '-d', '--wait', 'zap-keycloak', 'zap-api', 'zap-mcp', 'zap-web'],
      { env: composeEnv, timeout: 300_000, redactor },
    );

    console.log('=== [4/8] Verifying internal Docker network isolation (no external requests) ===');
    const netInspectRaw = runCommand(
      'docker',
      ['network', 'inspect', INTERNAL_NETWORK, '--format', '{{.Internal}}'],
      { redactor },
    );
    const networkInternal = netInspectRaw.trim() === 'true';
    const netCheck = runDockerCommandAllowNonZero(
      [
        'run',
        '--rm',
        '--network',
        INTERNAL_NETWORK,
        '--entrypoint',
        'sh',
        ZAP_IMMUTABLE_IMAGE,
        '-c',
        [
          'if awk \'$2 == "00000000" { found=1 } END { exit found ? 1 : 0 }\' /proc/net/route; then echo NO_DEFAULT_GATEWAY=true; else echo NO_DEFAULT_GATEWAY=false; exit 1; fi',
          'echo WEB_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://zap-web:14173/)',
          'echo API_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://zap-api:13000/health/ready)',
          'echo MCP_PRM_STATUS=$(curl -s -o /dev/null -w "%{http_code}" http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp)',
        ].join('; '),
      ],
      300_000,
      { redactor },
    );
    const noDefaultGateway = netCheck.stdout.includes('NO_DEFAULT_GATEWAY=true');
    const targetsReachable =
      netCheck.stdout.includes('WEB_STATUS=200') &&
      netCheck.stdout.includes('API_STATUS=200') &&
      netCheck.stdout.includes('MCP_PRM_STATUS=200');
    results.isolationVerification = {
      exitCode: netCheck.exitCode,
      networkInternal,
      noDefaultGateway,
      targetsReachable,
      output: netCheck.stdout.trim().split(/\r?\n/),
    };
    console.log(netCheck.stdout.trim());
    if (netCheck.exitCode !== 0 || !networkInternal || !noDefaultGateway || !targetsReachable) {
      throw new Error('Internal Docker network isolation or local target reachability check failed.');
    }

    console.log('=== [5/8] Executing official OWASP ZAP passive baseline scans (zap-baseline.py) ===');
    const baselineTargets = [
      {
        component: 'frontend',
        url: 'http://zap-web:14173/',
        origin: 'http://zap-web:14173',
        prefix: 'zap-baseline-frontend',
      },
      {
        component: 'api',
        url: 'http://zap-api:13000/health/ready',
        origin: 'http://zap-api:13000',
        prefix: 'zap-baseline-api',
      },
      {
        component: 'mcp',
        url: 'http://zap-mcp:13001/.well-known/oauth-protected-resource/mcp',
        origin: 'http://zap-mcp:13001',
        prefix: 'zap-baseline-mcp',
      },
    ];

    // Conservative pacing: requestWaitTime=1000ms limits single-threaded spider to <= 60 req/min
    // (safely below SecureFlow's 120 req/60s API and MCP rate limits).
    const spiderOptions =
      '-config spider.postForm=false -config spider.processForm=false -config spider.maxDepth=3 -config spider.maxChildren=25 -config spider.thread=1 -config spider.requestWaitTime=1000 -config connection.timeoutInSecs=10';

    const pscanHelperHostPath = path.join(REPO_ROOT, 'infra/zap/zap-pscan-api.py');

    for (const target of baselineTargets) {
      console.log(`Running zap-baseline.py against ${target.component} (${target.url})...`);
      const scanStagingDir = createScanStagingDir(`baseline-${target.component}`);
      const queueStatusFile = `${target.prefix}-queue.json`;
      const scanStartedAtMs = Date.now();
      const res = runDockerCommandAllowNonZero(
        [
          'run',
          '--rm',
          '--network',
          INTERNAL_NETWORK,
          '-v',
          `${toDockerMountPath(scanStagingDir)}:/zap/wrk:rw`,
          '-v',
          `${toDockerMountPath(pscanHelperHostPath)}:/zap/plan/zap-pscan-api.py:ro`,
          '-e',
          `ZAP_QUEUE_STATUS_FILE=${queueStatusFile}`,
          ZAP_IMMUTABLE_IMAGE,
          'zap-baseline.py',
          '-t',
          target.url,
          '-d',
          '-m',
          '1',
          '-D',
          '5',
          '-T',
          '3',
          '--hook',
          '/zap/plan/zap-pscan-api.py',
          '-z',
          spiderOptions,
          '-J',
          `${target.prefix}.json`,
          '-r',
          `${target.prefix}.html`,
          '-x',
          `${target.prefix}.xml`,
        ],
        300_000,
        { redactor },
      );

      const jsonReportPath = path.join(scanStagingDir, `${target.prefix}.json`);
      const htmlReportPath = path.join(scanStagingDir, `${target.prefix}.html`);
      const xmlReportPath = path.join(scanStagingDir, `${target.prefix}.xml`);
      const queueStatusPath = path.join(scanStagingDir, queueStatusFile);

      const { parsed: rawReport } = verifyCurrentRunArtifact(jsonReportPath, {
        scanStartedAtMs,
        label: `baseline-${target.component}-json`,
        requireJson: true,
        expectedOrigin: target.origin,
      });
      verifyCurrentRunArtifact(htmlReportPath, {
        scanStartedAtMs,
        label: `baseline-${target.component}-html`,
      });
      verifyCurrentRunArtifact(xmlReportPath, {
        scanStartedAtMs,
        label: `baseline-${target.component}-xml`,
      });
      const passiveQueue = verifyCurrentRunQueueArtifact(queueStatusPath, {
        scanStartedAtMs,
        label: `baseline-${target.component}-queue`,
      });

      exportSanitizedReportArtifacts({
        stagingDir: scanStagingDir,
        destDir: runExportDir,
        expectedFilenames: [
          `${target.prefix}.json`,
          `${target.prefix}.html`,
          `${target.prefix}.xml`,
          queueStatusFile,
        ],
        redactor,
      });

      const parsed = summarizeZapJsonReport(rawReport, redactor);
      const consoleLines = redactor
        .sanitize(`${res.stdout}\n${res.stderr}`)
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) =>
          /^(PASS:|WARN-NEW:|FAIL-NEW:|Total of|Automation Framework|Job spider|Job passiveScan-wait|FAIL-IN-PROGRESS)/.test(
            line,
          ),
        );
      results.baselineScans.push({
        component: target.component,
        targetUrl: target.url,
        exitCode: res.exitCode,
        durationMs: res.durationMs,
        consoleHighlights: consoleLines,
        passiveQueue,
        summary: parsed,
      });
      console.log(
        `  -> ${target.component}: exitCode=${res.exitCode}, duration=${res.durationMs}ms, uniqueAlerts=${parsed.alerts.length}, instances=${parsed.totalInstances}, recordsToScanFinal=${String(passiveQueue.recordsToScanFinal)}`,
      );
    }

    console.log('=== [6/8] Acquiring ephemeral auth & verifying MCP JSON-RPC authorization semantics ===');
    const dockerHostUserArgs =
      typeof process.getuid === 'function' && typeof process.getgid === 'function'
        ? ['--user', `${process.getuid()}:${process.getgid()}`]
        : [];
    const authFile = path.join(authOutDir, 'auth.json');
    const semanticsPath = path.join(authOutDir, 'mcp-semantics.json');
    let authData;

    try {
      runCommand(
        'docker',
        buildAcquireAuthDockerArgs({
          internalNetwork: INTERNAL_NETWORK,
          repoRoot: REPO_ROOT,
          authOutDir,
          nodeImage: NODE_IMMUTABLE_IMAGE,
          dockerHostUserArgs,
        }),
        {
          stdio: 'pipe',
          env: buildScopedSubprocessEnv({ ANALYST_PASSWORD: kcAnalystUserPass }),
          redactor,
        },
      );

      if (process.platform !== 'win32' && fs.existsSync(authFile)) {
        fs.chmodSync(authFile, 0o600);
      }
      authData = JSON.parse(fs.readFileSync(authFile, 'utf8'));
      redactor.register(authData.cookieHeader);
      redactor.register(authData.mcpAccessToken);

      await promoteAnalystMembership(zapDbUrl, authData.sub);

      runCommand(
        'docker',
        [
          'run',
          '--rm',
          ...dockerHostUserArgs,
          '--network',
          INTERNAL_NETWORK,
          '-v',
          `${toDockerMountPath(REPO_ROOT)}/infra/zap/verify-mcp-semantics.mjs:/opt/verify-mcp-semantics.mjs:ro`,
          '-v',
          `${toDockerMountPath(authOutDir)}:/out:rw`,
          '-e',
          'AUTH_IN_PATH=/out/auth.json',
          '-e',
          'SEMANTICS_OUT_PATH=/out/mcp-semantics.json',
          '-e',
          'MCP_RESOURCE_URL=http://zap-mcp:13001/mcp',
          '-e',
          `ALPHA_FINDING_ID=${SYNTHETIC_IDS.alphaFindingId}`,
          '-e',
          `BETA_FINDING_ID=${SYNTHETIC_IDS.betaFindingId}`,
          NODE_IMMUTABLE_IMAGE,
          'node',
          '/opt/verify-mcp-semantics.mjs',
        ],
        { stdio: 'pipe', redactor },
      );

      results.mcpSemantics = JSON.parse(fs.readFileSync(semanticsPath, 'utf8'));
    } finally {
      fs.rmSync(authFile, { force: true });
      fs.rmSync(semanticsPath, { force: true });
    }
    console.log(`✅ MCP JSON-RPC semantic verification passed (${results.mcpSemantics.checksPassed}/8 checks).`);

    await new Promise((r) => setTimeout(r, 2000));

    console.log('=== [7/8] Executing Automation Framework passive scan (unauth + auth API + MCP) ===');
    const afStagingDir = createScanStagingDir('af-passive');
    const afYamlContent = createAutomationPlanYaml({
      cookieHeader: authData.cookieHeader,
      mcpAccessToken: authData.mcpAccessToken,
      alphaProjectId: SYNTHETIC_IDS.alphaProjectId,
      betaProjectId: SYNTHETIC_IDS.betaProjectId,
      alphaFindingId: SYNTHETIC_IDS.alphaFindingId,
    });
    const afPlanPath = path.join(afPlanDir, 'zap-af-passive.yaml');
    // ZAP container runs as UID 1000; restrict to 0600 when host UID matches 1000,
    // otherwise 0644 strictly behind 0700 workTmpDir containment and deleted immediately in finally.
    const afPlanMode =
      typeof process.getuid === 'function' && process.getuid() === 1000 ? 0o600 : 0o644;
    const afStartedAtMs = Date.now();
    let afRes;

    try {
      writePrivateFileAtomic(afPlanPath, afYamlContent, afPlanMode);
      afRes = runDockerCommandAllowNonZero(
        [
          'run',
          '--rm',
          '--network',
          INTERNAL_NETWORK,
          '-v',
          `${toDockerMountPath(afStagingDir)}:/zap/wrk:rw`,
          '-v',
          `${toDockerMountPath(afPlanDir)}:/zap/plan:ro`,
          '-v',
          `${toDockerMountPath(pscanHelperHostPath)}:/zap/helpers/zap-pscan-api.py:ro`,
          '--entrypoint',
          'python3',
          ZAP_IMMUTABLE_IMAGE,
          '/zap/helpers/zap-pscan-api.py',
          '--run-af-plan',
          '/zap/plan/zap-af-passive.yaml',
          '--evidence-out',
          '/zap/wrk/zap-af-execution-evidence.json',
        ],
        300_000,
        { redactor },
      );
    } finally {
      fs.rmSync(afPlanPath, { force: true });
    }

    const afJsonPath = path.join(afStagingDir, 'zap-af-passive.json');
    const afHtmlPath = path.join(afStagingDir, 'zap-af-passive.html');
    const afXmlPath = path.join(afStagingDir, 'zap-af-passive.xml');
    const afSummaryPath = path.join(afStagingDir, 'zap-af-passive-summary.json');
    const afEvidencePath = path.join(afStagingDir, 'zap-af-execution-evidence.json');

    const { parsed: afRawReport } = verifyCurrentRunArtifact(afJsonPath, {
      scanStartedAtMs: afStartedAtMs,
      label: 'af-passive-json',
      requireJson: true,
    });
    verifyCurrentRunArtifact(afHtmlPath, {
      scanStartedAtMs: afStartedAtMs,
      label: 'af-passive-html',
    });
    verifyCurrentRunArtifact(afXmlPath, {
      scanStartedAtMs: afStartedAtMs,
      label: 'af-passive-xml',
    });
    const { parsed: afOutputSummary } = verifyCurrentRunArtifact(afSummaryPath, {
      scanStartedAtMs: afStartedAtMs,
      label: 'af-passive-summary',
      requireJson: true,
    });
    const { parsed: afEvidence } = verifyCurrentRunArtifact(afEvidencePath, {
      scanStartedAtMs: afStartedAtMs,
      label: 'af-execution-evidence',
      requireJson: true,
    });

    exportSanitizedReportArtifacts({
      stagingDir: afStagingDir,
      destDir: runExportDir,
      expectedFilenames: [
        'zap-af-passive.json',
        'zap-af-passive.html',
        'zap-af-passive.xml',
        'zap-af-passive-summary.json',
        'zap-af-execution-evidence.json',
      ],
      redactor,
    });

    const afParsed = summarizeZapJsonReport(afRawReport, redactor);
    const afConsoleHighlights = redactor
      .sanitize(`${afRes.stdout}\n${afRes.stderr}`)
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    const passiveQueue = afEvidence?.passiveQueue ?? null;
    if (
      !passiveQueue ||
      passiveQueue.source !== 'zap_local_management_api' ||
      typeof passiveQueue.recordsToScanFinal !== 'number' ||
      typeof passiveQueue.activeTasksFinal !== 'number'
    ) {
      throw new Error('Missing or malformed Automation Framework passiveQueue evidence.');
    }
    const executedRequests = Array.isArray(afEvidence?.executedRequests)
      ? afEvidence.executedRequests
      : [];
    const passiveScanDrained = Boolean(
      passiveQueue.source === 'zap_local_management_api' &&
        passiveQueue.timedOut === false &&
        passiveQueue.recordsToScanFinal === 0 &&
        passiveQueue.activeTasksFinal === 0,
    );

    results.automationFramework = {
      exitCode: afRes.exitCode,
      durationMs: afRes.durationMs,
      requestCount: executedRequests.length,
      passiveScanDrained,
      passiveQueue,
      planErrors: Array.isArray(afEvidence?.planErrors)
        ? afEvidence.planErrors.map((e) => redactor.sanitize(e))
        : [],
      planWarnings: Array.isArray(afEvidence?.planWarnings)
        ? afEvidence.planWarnings.map((w) => redactor.sanitize(w))
        : [],
      executedRequests,
      consoleHighlights: afConsoleHighlights,
      outputSummary: afOutputSummary,
      summary: afParsed,
    };
    console.log(
      `  -> automationFramework: exitCode=${afRes.exitCode}, requests=${executedRequests.length}, passiveScanDrained=${passiveScanDrained}, recordsToScanFinal=${String(passiveQueue.recordsToScanFinal)}, uniqueAlerts=${afParsed.alerts.length}, instances=${afParsed.totalInstances}`,
    );

    results.rateLimit429Count = countContainer429Responses(redactor);
    const policyEval = evaluateZapPolicy(results);
    results.policyEvaluation = policyEval;
    results.completedAt = new Date().toISOString();

    const sanitizedSummaryPath = path.join(runExportDir, 'zap-7b3a-sanitized-summary.json');
    writePrivateFileAtomic(
      sanitizedSummaryPath,
      redactor.sanitize(JSON.stringify(results, null, 2)),
      0o600,
    );
    summaryWritten = true;
    console.log(`✅ Sanitized assessment summary saved outside repo: ${sanitizedSummaryPath}`);
    console.log(
      `=== Policy Evaluation: passed=${policyEval.passed}, approvedDispositions=${policyEval.approvedMatches.length}, violations=${policyEval.violations.length} ===`,
    );
    if (!policyEval.passed) {
      for (const v of policyEval.violations) {
        console.error(`❌ POLICY VIOLATION: ${redactor.sanitize(v)}`);
      }
      process.exitCode = 1;
    }
  } catch (err) {
    primaryError = err;
    if (!summaryWritten) {
      try {
        results.completedAt = new Date().toISOString();
        results.failure = redactor.formatError(err);
        const sanitizedSummaryPath = path.join(runExportDir, 'zap-7b3a-sanitized-summary.json');
        writePrivateFileAtomic(
          sanitizedSummaryPath,
          redactor.sanitize(JSON.stringify(results, null, 2)),
          0o600,
        );
      } catch {
        // Ignore secondary failure while recording sanitized failure summary
      }
    }
    throw new Error(redactor.formatError(err));
  } finally {
    console.log(
      '=== [8/8] Cleaning up disposable secureflow-zap-test containers, networks, volumes, and runtime temp dir ===',
    );
    const cleanup = cleanupAssessmentEnvironment({
      runDockerDown: () =>
        runCommand('docker', [...composeBaseArgs, 'down', '-v', '--rmi', 'local', '--remove-orphans'], {
          env: composeEnv,
          timeout: 120_000,
          redactor,
        }),
      inspectRemainingDockerResources: () => inspectRemainingComposeResources(redactor),
      workTmpDir,
      redactor,
    });
    if (!cleanup.ok) {
      for (const errMsg of cleanup.errors) {
        console.error(`❌ CLEANUP FAILURE: ${redactor.sanitize(errMsg)}`);
      }
      process.exitCode = 1;
      if (!primaryError) {
        throw new Error(`Fail-closed cleanup error: ${cleanup.errors.join(' | ')}`);
      }
    } else {
      console.log('✅ Disposable ZAP assessment environment cleaned up and verified.');
    }
  }
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  normalizeForComparison(fileURLToPath(import.meta.url)) === normalizeForComparison(process.argv[1]);

if (isMainModule) {
  main().catch((err) => {
    const fallbackRedactor = createSecretRedactor();
    console.error('ZAP assessment runner failed:', fallbackRedactor.formatError(err));
    process.exit(1);
  });
}
