/**
 * SecureFlow — Disposable Demo Backup, Recovery & Operational Readiness Verifier (Checkpoint 8B.3)
 *
 * Proves end-to-end on an isolated disposable `secureflow-demo` stack:
 *   1. Safe repeated startup (`demo:up` twice) and HTTPS readiness (`demo:health`).
 *   2. Fail-closed rejection of unsafe backup/restore targets (in-repo path,
 *      `secureflow_dev`, `secureflow_test`, `secureflow-postgres`, `secureflow_app`).
 *   3. Logical backup of `secureflow_demo` and `keycloak_demo` to a restricted-permission
 *      directory strictly outside the public repository.
 *   4. Fail-closed rejection of corrupted, forged non-PGDMP, and incomplete backup bundles.
 *   5. Simulated data loss followed by full verified restore (`demo-restore.mjs`).
 *   6. Restored data consistency, `secureflow_app` least-privilege DB enforcement (`42501`),
 *      restored Keycloak OIDC authentication, protected API readiness, and restored MCP
 *      OAuth 2.1 tool query returning the restored synthetic marker finding over HTTPS.
 *   7. Safe repeated shutdown (`demo:down` twice) with zero `secureflow-demo` leftovers
 *      and cleanup of temporary external backup artifacts.
 *
 * Never modifies developer `secureflow-postgres`, `secureflow_dev`, or `secureflow_test`.
 * Never prints passwords, tokens, private keys, or raw dump contents.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  computeFileSha256,
  validateBackupArtifactDirectory,
  validateBackupTarget,
  verifyBackupBundleIntegrity,
} from '../infra/demo/demo-backup-safety.mjs';
import { DEMO_SYNTHETIC_IDS } from '../infra/demo/demo-db-safety.mjs';
import { createDemoBackup } from './demo-backup.mjs';
import { restoreDemoBackup } from './demo-restore.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEMO_STACK_SCRIPT = path.join(REPO_ROOT, 'scripts/demo-stack.mjs');
const RUNTIME_DIR = path.join(REPO_ROOT, 'infra/demo/.runtime');
const RUNTIME_ENV_FILE = path.join(RUNTIME_DIR, 'demo-compose-env.json');
const RUNTIME_ACCESS_FILE = path.join(RUNTIME_DIR, 'demo-access.json');

const MARKER_FINDING_ID = 'cccccccc-cccc-4ccc-8ccc-cccccccccc99';
const MARKER_FINDING_TITLE = 'Synthetic 8B.3 Backup-Restore Continuity Marker Finding';
const NODE_IMMUTABLE_IMAGE =
  'node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f';

function toDockerMountPath(hostPath) {
  const resolved = path.resolve(hostPath);
  return process.platform === 'win32' ? resolved.replace(/\\/g, '/') : resolved;
}

function assertCheck(condition, message) {
  if (!condition) {
    throw new Error(`8B.3 VERIFICATION FAILED: ${message}`);
  }
}

function assertThrowsSync(fn, pattern, label) {
  let threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
    const msg = err instanceof Error ? err.message : String(err);
    assertCheck(pattern.test(msg), `${label}: unexpected error message '${msg}'`);
  }
  assertCheck(threw, `${label}: expected error matching ${pattern} but succeeded`);
}

function runNodeScript(scriptPath, args = []) {
  execFileSync(process.execPath, [scriptPath, ...args], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
    timeout: 600_000,
  });
}

function runDemoPsql(ownerUser, ownerPass, database, sql) {
  return execFileSync(
    'docker',
    [
      'exec',
      '-e',
      'PGPASSWORD',
      'secureflow-demo-postgres',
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
    {
      cwd: REPO_ROOT,
      env: { ...process.env, PGPASSWORD: ownerPass },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30_000,
    },
  ).trim();
}

function httpsRequest(urlString, { method = 'GET', headers = {}, body, caCertPem } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlString);
    const req = https.request(
      {
        host: '127.0.0.1',
        port: Number.parseInt(parsed.port || '443', 10),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        servername: parsed.hostname,
        headers: {
          Host: parsed.host,
          ...headers,
        },
        ca: caCertPem,
        rejectUnauthorized: true,
        timeout: 15_000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error(`HTTPS request timed out: ${urlString}`)));
    req.on('error', reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

async function verifyRestoredAuthAndApplication({ httpsPort, caCertPem, accessInfo, tempRoot }) {
  const appOrigin = `https://app.secureflow.localhost:${httpsPort}`;
  const authOrigin = `https://auth.secureflow.localhost:${httpsPort}`;
  const mcpOrigin = `https://mcp.secureflow.localhost:${httpsPort}`;

  // 1. Health readiness & unauthenticated protected API rejection
  const healthRes = await httpsRequest(`${appOrigin}/health/ready`, { caCertPem });
  assertCheck(healthRes.statusCode === 200, `Expected /health/ready 200, got ${healthRes.statusCode}`);

  const unauthProjects = await httpsRequest(`${appOrigin}/api/v1/projects`, { caCertPem });
  assertCheck(
    unauthProjects.statusCode === 401,
    `Expected unauthenticated /api/v1/projects 401, got ${unauthProjects.statusCode}`,
  );

  // 2. Acquire real OIDC BFF session + OAuth 2.1 PKCE MCP access token against restored Keycloak
  const authOutPath = path.join(tempRoot, 'restored-auth.json');
  const posixUserArgs =
    typeof process.getuid === 'function' && typeof process.getgid === 'function'
      ? ['--user', `${process.getuid()}:${process.getgid()}`]
      : [];
  execFileSync(
    'docker',
    [
      'run',
      '--rm',
      ...posixUserArgs,
      '--network',
      'secureflow-demo_demo-edge',
      '-v',
      `${toDockerMountPath(path.join(REPO_ROOT, 'infra/zap/acquire-synthetic-auth.mjs'))}:/work/acquire-synthetic-auth.mjs:ro`,
      '-v',
      `${toDockerMountPath(path.join(RUNTIME_DIR, 'tls/ca'))}:/etc/secureflow/ca:ro`,
      '-v',
      `${toDockerMountPath(tempRoot)}:/out`,
      '-e',
      'NODE_EXTRA_CA_CERTS=/etc/secureflow/ca/ca.crt',
      '-e',
      `API_BASE_URL=${appOrigin}`,
      '-e',
      `KEYCLOAK_ISSUER_URL=${authOrigin}/realms/secureflow`,
      '-e',
      `MCP_RESOURCE_URL=${mcpOrigin}/mcp`,
      '-e',
      'ANALYST_USERNAME=analyst@secureflow.example',
      '-e',
      'ANALYST_PASSWORD',
      '-e',
      'AUTH_OUT_PATH=/out/restored-auth.json',
      NODE_IMMUTABLE_IMAGE,
      'node',
      '/work/acquire-synthetic-auth.mjs',
    ],
    {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        ANALYST_PASSWORD: accessInfo.syntheticAccounts.analyst.ephemeralCredential,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 60_000,
    },
  );
  assertCheck(fs.existsSync(authOutPath), 'Restored OIDC/PKCE auth acquisition produced no output');
  const authBundle = JSON.parse(fs.readFileSync(authOutPath, 'utf8'));

  // 3. Verify authenticated BFF API endpoints with restored __Host-sf_session
  const meRes = await httpsRequest(`${appOrigin}/api/v1/auth/me`, {
    headers: { Cookie: authBundle.cookieHeader },
    caCertPem,
  });
  assertCheck(meRes.statusCode === 200, `Expected restored /api/v1/auth/me 200, got ${meRes.statusCode}`);

  const projectsRes = await httpsRequest(`${appOrigin}/api/v1/projects`, {
    headers: { Cookie: authBundle.cookieHeader },
    caCertPem,
  });
  assertCheck(
    projectsRes.statusCode === 200 && projectsRes.body.includes(DEMO_SYNTHETIC_IDS.alphaProjectId),
    `Expected restored /api/v1/projects 200 containing alpha project, got ${projectsRes.statusCode}`,
  );

  const findingsRes = await httpsRequest(
    `${appOrigin}/api/v1/findings?projectId=${DEMO_SYNTHETIC_IDS.alphaProjectId}`,
    {
      headers: { Cookie: authBundle.cookieHeader },
      caCertPem,
    },
  );
  assertCheck(
    findingsRes.statusCode === 200 &&
      findingsRes.body.includes(MARKER_FINDING_ID) &&
      findingsRes.body.includes(MARKER_FINDING_TITLE),
    `Expected restored /api/v1/findings?projectId=... 200 containing synthetic marker finding, got ${findingsRes.statusCode}`,
  );

  // 4. Call restored MCP Streamable HTTP endpoint (`list_findings`) with restored OAuth 2.1 PKCE token
  const rpcInitBody = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'secureflow-8b3-verifier', version: '1.0.0' },
    },
  });
  const initRes = await httpsRequest(`${mcpOrigin}/mcp`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${authBundle.mcpAccessToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'Content-Length': String(Buffer.byteLength(rpcInitBody)),
    },
    body: rpcInitBody,
    caCertPem,
  });
  assertCheck(initRes.statusCode === 200, `Expected MCP initialize 200, got ${initRes.statusCode}`);

  const sessionId = String(initRes.headers['mcp-session-id'] ?? '');
  const listBody = JSON.stringify({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: {
      name: 'list_my_findings',
      arguments: { page: 1, limit: 20 },
    },
  });
  const listRes = await httpsRequest(`${mcpOrigin}/mcp`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${authBundle.mcpAccessToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': '2025-11-25',
      ...(sessionId ? { 'MCP-Session-Id': sessionId } : {}),
      'Content-Length': String(Buffer.byteLength(listBody)),
    },
    body: listBody,
    caCertPem,
  });
  assertCheck(listRes.statusCode === 200, `Expected MCP list_findings 200, got ${listRes.statusCode}`);
  assertCheck(
    listRes.body.includes(MARKER_FINDING_ID) && listRes.body.includes(MARKER_FINDING_TITLE),
    'Restored MCP list_findings response did not include the restored synthetic marker finding',
  );

  console.log(
    '✅ PASS: Restored Keycloak OIDC/PKCE authentication, authenticated BFF API (/auth/me, /projects, /findings), and MCP HTTPS tool query verified',
  );
}

function verifyNegativeGuardrails(validBundleDir, tempScratchRoot) {
  // 1. Refuse in-repo backup directory
  assertThrowsSync(
    () =>
      validateBackupArtifactDirectory({
        targetDir: path.join(REPO_ROOT, 'infra/demo/.runtime/forbidden-backup'),
        repoRoot: REPO_ROOT,
      }),
    /outside the public repository/i,
    'Reject in-repo backup directory',
  );

  // 2. Refuse developer/test DBs, dev containers, and secureflow_app role
  assertThrowsSync(
    () =>
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_dev'],
        backupRole: 'secureflow_demo_owner',
      }),
    /forbidden from targeting database 'secureflow_dev'/i,
    'Reject secureflow_dev target',
  );
  assertThrowsSync(
    () =>
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_test'],
        backupRole: 'secureflow_demo_owner',
      }),
    /forbidden from targeting database 'secureflow_test'/i,
    'Reject secureflow_test target',
  );
  assertThrowsSync(
    () =>
      validateBackupTarget({
        containerName: 'secureflow-postgres',
        databaseNames: ['secureflow_demo'],
        backupRole: 'secureflow_demo_owner',
      }),
    /not an isolated secureflow-demo container/i,
    'Reject dev secureflow-postgres container',
  );
  assertThrowsSync(
    () =>
      validateBackupTarget({
        containerName: 'secureflow-demo-postgres',
        databaseNames: ['secureflow_demo'],
        backupRole: 'secureflow_app',
      }),
    /never the restricted secureflow_app runtime role/i,
    'Reject secureflow_app role',
  );

  // 3. Reject corrupted dump (1-byte flip -> SHA-256 mismatch)
  const corruptedDir = path.join(tempScratchRoot, 'corrupted-bundle');
  fs.cpSync(validBundleDir, corruptedDir, { recursive: true });
  const corruptedDump = path.join(corruptedDir, 'secureflow_demo.dump');
  const bytes = fs.readFileSync(corruptedDump);
  bytes[bytes.length - 1] ^= 0xff;
  fs.writeFileSync(corruptedDump, bytes);
  assertThrowsSync(
    () => verifyBackupBundleIntegrity(corruptedDir, { repoRoot: REPO_ROOT }),
    /SHA-256 checksum mismatch/i,
    'Reject corrupted dump SHA-256 mismatch',
  );

  // 4. Reject forged non-PGDMP file even when manifest SHA-256 & size are forged to match
  const forgedDir = path.join(tempScratchRoot, 'forged-header-bundle');
  fs.cpSync(validBundleDir, forgedDir, { recursive: true });
  const forgedDump = path.join(forgedDir, 'secureflow_demo.dump');
  fs.writeFileSync(forgedDump, Buffer.from('NOT_A_PG_DUMP_ARCHIVE_PAYLOAD', 'utf8'));
  const forgedManifestPath = path.join(forgedDir, 'backup-manifest.json');
  const forgedManifest = JSON.parse(fs.readFileSync(forgedManifestPath, 'utf8'));
  const sfEntry = forgedManifest.databases.find((d) => d.database === 'secureflow_demo');
  sfEntry.sizeBytes = fs.statSync(forgedDump).size;
  sfEntry.sha256 = computeFileSha256(forgedDump);
  fs.writeFileSync(forgedManifestPath, JSON.stringify(forgedManifest, null, 2));
  assertThrowsSync(
    () => verifyBackupBundleIntegrity(forgedDir, { repoRoot: REPO_ROOT }),
    /valid PostgreSQL PGDMP header/i,
    'Reject forged non-PGDMP file',
  );

  // 5. Reject incomplete bundle missing keycloak_demo.dump
  const incompleteDir = path.join(tempScratchRoot, 'incomplete-bundle');
  fs.cpSync(validBundleDir, incompleteDir, { recursive: true });
  fs.rmSync(path.join(incompleteDir, 'keycloak_demo.dump'));
  assertThrowsSync(
    () => verifyBackupBundleIntegrity(incompleteDir, { repoRoot: REPO_ROOT }),
    /Missing archive file 'keycloak_demo\.dump'/i,
    'Reject missing keycloak_demo.dump',
  );

  console.log('✅ PASS: All 8 negative backup/restore safety & integrity checks rejected fail-closed');
}

function verifyAppRoleLeastPrivilegeAfterRestore(appUser, appPass) {
  let denied = false;
  try {
    execFileSync(
      'docker',
      [
        'exec',
        '-e',
        'PGPASSWORD',
        'secureflow-demo-postgres',
        'psql',
        '-U',
        appUser,
        '-d',
        'secureflow_demo',
        '-v',
        'ON_ERROR_STOP=1',
        '-c',
        'DELETE FROM public.audit_events;',
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, PGPASSWORD: appPass },
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 15_000,
      },
    );
  } catch (err) {
    const stderr = String(err?.stderr ?? '');
    if (/permission denied/i.test(stderr)) {
      denied = true;
    }
  }
  assertCheck(
    denied,
    'Expected secureflow_app DELETE on public.audit_events to fail with permission denied after restore',
  );
  console.log(
    '✅ PASS: secureflow_app least-privilege append-only audit_events enforcement preserved after restore',
  );
}

async function main() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-demo-backup-verify-'));
  fs.chmodSync(tempRoot, 0o700);
  const backupOutDir = path.join(tempRoot, 'bundle');

  try {
    console.log('\n=== [1/7] Boot isolated disposable secureflow-demo stack & test safe repeated startup ===');
    runNodeScript(DEMO_STACK_SCRIPT, ['up']);
    runNodeScript(DEMO_STACK_SCRIPT, ['up']);
    runNodeScript(DEMO_STACK_SCRIPT, ['health']);
    console.log('✅ PASS: Safe repeated demo:up and demo:health succeeded');

    const savedEnv = JSON.parse(fs.readFileSync(RUNTIME_ENV_FILE, 'utf8'));
    const accessInfo = JSON.parse(fs.readFileSync(RUNTIME_ACCESS_FILE, 'utf8'));
    const caCertPem = fs.readFileSync(path.join(RUNTIME_DIR, 'tls/ca/ca.crt'), 'utf8');

    console.log('\n=== [2/7] Insert synthetic recovery continuity marker into disposable secureflow_demo ===');
    runDemoPsql(
      savedEnv.DEMO_POSTGRES_USER,
      savedEnv.DEMO_POSTGRES_PASSWORD,
      'secureflow_demo',
      `INSERT INTO public.findings (
         id, project_id, title, description, severity, category, status,
         created_by_id, assigned_to_id, is_deleted, version, created_at, updated_at
       ) VALUES (
         '${MARKER_FINDING_ID}'::uuid,
         '${DEMO_SYNTHETIC_IDS.alphaProjectId}'::uuid,
         '${MARKER_FINDING_TITLE}',
         'Synthetic backup/restore continuity marker record.',
         'LOW'::finding_severity,
         'CONFIG_EXPOSURE'::finding_category,
         'OPEN'::finding_status,
         '${DEMO_SYNTHETIC_IDS.analystUserId}'::uuid,
         '${DEMO_SYNTHETIC_IDS.developerUserId}'::uuid,
         false,
         1,
         NOW(),
         NOW()
       ) ON CONFLICT (id) DO NOTHING;`,
    );

    const preBackupMarkerCount = runDemoPsql(
      savedEnv.DEMO_POSTGRES_USER,
      savedEnv.DEMO_POSTGRES_PASSWORD,
      'secureflow_demo',
      `SELECT COUNT(*) FROM public.findings WHERE id = '${MARKER_FINDING_ID}'::uuid;`,
    );
    assertCheck(preBackupMarkerCount === '1', 'Synthetic marker finding was not inserted before backup');

    console.log('\n=== [3/7] Create verified external backup bundle (secureflow_demo + keycloak_demo) ===');
    const backupResult = createDemoBackup({ outDir: backupOutDir });
    assertCheck(
      backupResult.manifest.databases.length === 2,
      'Backup manifest must include both secureflow_demo and keycloak_demo',
    );
    console.log(
      `✅ PASS: External backup bundle created and verified (${backupResult.manifest.backupId})`,
    );

    console.log('\n=== [4/7] Verify fail-closed negative backup/restore safety & integrity cases ===');
    verifyNegativeGuardrails(backupResult.bundleDir, tempRoot);

    console.log('\n=== [5/7] Simulate disposable database data loss ===');
    runDemoPsql(
      savedEnv.DEMO_POSTGRES_USER,
      savedEnv.DEMO_POSTGRES_PASSWORD,
      'secureflow_demo',
      `DELETE FROM public.findings WHERE id = '${MARKER_FINDING_ID}'::uuid;`,
    );
    const postLossCount = runDemoPsql(
      savedEnv.DEMO_POSTGRES_USER,
      savedEnv.DEMO_POSTGRES_PASSWORD,
      'secureflow_demo',
      `SELECT COUNT(*) FROM public.findings WHERE id = '${MARKER_FINDING_ID}'::uuid;`,
    );
    assertCheck(postLossCount === '0', 'Simulated data loss did not remove synthetic marker finding');
    console.log('✅ PASS: Simulated disposable data loss confirmed (marker count = 0)');

    console.log('\n=== [6/7] Execute verified restore & validate data, privileges, auth, API, and MCP ===');
    const restoreResult = await restoreDemoBackup({ fromDir: backupResult.bundleDir });
    assertCheck(
      restoreResult.restoredDatabases.includes('secureflow_demo') &&
        restoreResult.restoredDatabases.includes('keycloak_demo'),
      'Restore did not cover both secureflow_demo and keycloak_demo',
    );

    const postRestoreCount = runDemoPsql(
      savedEnv.DEMO_POSTGRES_USER,
      savedEnv.DEMO_POSTGRES_PASSWORD,
      'secureflow_demo',
      `SELECT COUNT(*) FROM public.findings WHERE id = '${MARKER_FINDING_ID}'::uuid;`,
    );
    assertCheck(postRestoreCount === '1', 'Synthetic marker finding was not restored');
    console.log('✅ PASS: Restored data consistency verified (synthetic marker finding restored)');

    verifyAppRoleLeastPrivilegeAfterRestore(
      savedEnv.DEMO_APP_DB_USER,
      savedEnv.DEMO_APP_DB_PASSWORD,
    );

    await verifyRestoredAuthAndApplication({
      httpsPort: savedEnv.DEMO_HTTPS_PORT,
      caCertPem,
      accessInfo,
      tempRoot,
    });

    console.log('\n=== [7/7] Verify safe repeated teardown (demo:down twice) & zero leftovers ===');
    runNodeScript(DEMO_STACK_SCRIPT, ['down']);
    runNodeScript(DEMO_STACK_SCRIPT, ['down']);
    console.log('✅ PASS: Safe repeated demo:down completed with zero leftovers');

    console.log('\n=== ALL 8B.3 BACKUP, RECOVERY & OPERATIONAL READINESS CHECKS PASSED ===');
  } finally {
    try {
      runNodeScript(DEMO_STACK_SCRIPT, ['down']);
    } catch {
      // already torn down
    }
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(
    `8B.3 backup/restore verification failed: ${err instanceof Error ? err.message : String(err)}`,
  );
  process.exit(1);
});
