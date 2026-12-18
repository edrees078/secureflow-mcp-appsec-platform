/**
 * SecureFlow — Hardened Production Images & Isolated Demo Runtime Verifier (Checkpoint 8B.1)
 *
 * Builds the 4 multi-stage runtime targets (`runtime-api`, `runtime-mcp`, `runtime-web`,
 * `runtime-migrator`), verifies image hardening (non-root `USER node`, stripped package
 * managers, zero embedded secrets/evidence/testing helpers), launches the isolated
 * `secureflow-demo` Compose stack with ephemeral CSPRNG secrets, verifies `secureflow_app`
 * runtime database least privilege & audit-table immutability (`42501`) inside live
 * `demo-api` and `demo-mcp` containers, verifies end-to-end Web + BFF OIDC + MCP OAuth 2.1
 * tool execution, and enforces fail-closed teardown of `secureflow-demo` while leaving
 * developer `compose.yaml` (`secureflow-postgres`, `secureflow-keycloak`) untouched.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEMO_SYNTHETIC_IDS,
  buildDemoRealmConfig,
} from '../infra/demo/demo-db-safety.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEMO_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const REALM_TEMPLATE_FILE = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');
const DEMO_PROJECT = 'secureflow-demo';
const NODE_IMMUTABLE_IMAGE =
  'node@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4';

function assertVerify(condition, message) {
  if (!condition) {
    throw new Error(`DEMO VERIFICATION FAILED: ${message}`);
  }
}

function toDockerMountPath(hostPath) {
  const resolved = path.resolve(hostPath);
  return process.platform === 'win32' ? resolved.replace(/\\/g, '/') : resolved;
}

function runDocker(args, { env = process.env, timeout = 300_000, stdio = 'pipe' } = {}) {
  return execFileSync('docker', args, {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    timeout,
    stdio,
  });
}

async function waitForCondition(description, fn, timeoutMs = 120_000, intervalMs = 2_000) {
  const deadline = Date.now() + timeoutMs;
  let lastReason = 'pending';
  while (Date.now() < deadline) {
    try {
      const outcome = await fn();
      if (outcome === true) {
        return;
      }
      lastReason = typeof outcome === 'string' ? outcome : 'not ready';
    } catch (err) {
      lastReason = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${description} (${lastReason})`);
}

function inspectJson(args) {
  return JSON.parse(runDocker(args));
}

function verifyHardenedImages(registeredSecrets) {
  const images = [
    { tag: 'secureflow-api:demo', expectNoNodeModules: false, expectNoDomainTesting: true },
    { tag: 'secureflow-mcp-server:demo', expectNoNodeModules: false, expectNoDomainTesting: true },
    { tag: 'secureflow-web:demo', expectNoNodeModules: true, expectNoDomainTesting: false },
    { tag: 'secureflow-migrator:demo', expectNoNodeModules: false, expectNoDomainTesting: false },
  ];

  const secretPatterns = [
    /PASSWORD=/i,
    /SECRET=/i,
    /DATABASE_URL=/i,
    /PRIVATE KEY/i,
  ];

  for (const img of images) {
    const infoList = inspectJson(['image', 'inspect', img.tag]);
    assertVerify(Array.isArray(infoList) && infoList.length === 1, `Missing built image ${img.tag}`);
    const info = infoList[0];

    assertVerify(
      info?.Config?.User === 'node',
      `Image ${img.tag} must set non-root USER node, got '${String(info?.Config?.User)}'`,
    );

    const envEntries = info?.Config?.Env ?? [];
    for (const entry of envEntries) {
      for (const pat of secretPatterns) {
        assertVerify(!pat.test(entry), `Image ${img.tag} embeds forbidden ENV entry matching ${pat}`);
      }
      for (const sec of registeredSecrets) {
        assertVerify(!entry.includes(sec), `Image ${img.tag} embeds runtime secret in Config.Env`);
      }
    }

    const historyOut = runDocker(['history', '--no-trunc', '--format', '{{.CreatedBy}}', img.tag]);
    for (const sec of registeredSecrets) {
      assertVerify(!historyOut.includes(sec), `Image ${img.tag} history leaked runtime secret`);
    }
    assertVerify(
      !/ci_dummy_pass|secureflow_dev_password_change_me/i.test(historyOut),
      `Image ${img.tag} history contains placeholder credential markers`,
    );

    // Inspect filesystem contents inside an offline (`--network none`) ephemeral container
    const checkScript = `
      const fs = require('node:fs');
      const os = require('node:os');
      const checks = {
        uid: process.getuid ? process.getuid() : -1,
        gid: process.getgid ? process.getgid() : -1,
        username: os.userInfo().username,
        hasNpm: fs.existsSync('/usr/local/bin/npm') || fs.existsSync('/usr/local/lib/node_modules/npm'),
        hasNpx: fs.existsSync('/usr/local/bin/npx'),
        hasCorepack: fs.existsSync('/usr/local/bin/corepack'),
        hasYarn: fs.existsSync('/usr/local/bin/yarn'),
        hasPnpm: fs.existsSync('/usr/local/bin/pnpm'),
        hasGit: fs.existsSync('/app/.git'),
        hasAgentContext: fs.existsSync('/app/.agent-context'),
        hasEnv: fs.existsSync('/app/.env') || fs.existsSync('/app/.env.example'),
        hasDocs: fs.existsSync('/app/docs'),
        hasRootTests: fs.existsSync('/app/tests'),
        hasNodeModules: fs.existsSync('/app/node_modules'),
        hasDomainTesting: fs.existsSync('/app/packages/domain/dist/testing'),
      };
      console.log(JSON.stringify(checks));
    `;
    const fsReport = JSON.parse(
      runDocker(['run', '--rm', '--network', 'none', '--entrypoint', 'node', img.tag, '-e', checkScript]).trim(),
    );

    assertVerify(
      fsReport.uid === 1000 && fsReport.gid === 1000 && fsReport.username === 'node',
      `Image ${img.tag} did not execute as uid=1000(node): ${JSON.stringify(fsReport)}`,
    );
    assertVerify(
      !fsReport.hasNpm && !fsReport.hasNpx && !fsReport.hasCorepack && !fsReport.hasYarn && !fsReport.hasPnpm,
      `Image ${img.tag} still contains package manager binaries: ${JSON.stringify(fsReport)}`,
    );
    assertVerify(
      !fsReport.hasGit && !fsReport.hasAgentContext && !fsReport.hasEnv && !fsReport.hasDocs && !fsReport.hasRootTests,
      `Image ${img.tag} contains excluded repo/evidence/env files: ${JSON.stringify(fsReport)}`,
    );
    if (img.expectNoNodeModules) {
      assertVerify(!fsReport.hasNodeModules, `Image ${img.tag} must have zero runtime node_modules`);
    }
    if (img.expectNoDomainTesting) {
      assertVerify(
        !fsReport.hasDomainTesting,
        `Image ${img.tag} must strip @secureflow/domain/testing from production runtime`,
      );
    }

    console.log(
      `✅ PASS: Image ${img.tag} verified (USER=node uid=1000, zero pkg managers, zero secrets/evidence)`,
    );
  }
}

function verifyContainerIsolationAndPrivilegeWiring(ownerDbPassword) {
  const backendNet = inspectJson(['network', 'inspect', `${DEMO_PROJECT}_demo-backend`])[0];
  assertVerify(
    backendNet?.Internal === true,
    `Network ${DEMO_PROJECT}_demo-backend must have Internal=true`,
  );

  const pgInfo = inspectJson(['inspect', 'secureflow-demo-postgres'])[0];
  const pgPorts = Object.keys(pgInfo?.NetworkSettings?.Ports ?? {}).filter(
    (k) => Array.isArray(pgInfo.NetworkSettings.Ports[k]) && pgInfo.NetworkSettings.Ports[k].length > 0,
  );
  assertVerify(
    pgPorts.length === 0,
    `secureflow-demo-postgres must publish zero host ports, found ${JSON.stringify(pgPorts)}`,
  );
  const pgNets = Object.keys(pgInfo?.NetworkSettings?.Networks ?? {});
  assertVerify(
    pgNets.length === 1 && pgNets[0] === `${DEMO_PROJECT}_demo-backend`,
    `secureflow-demo-postgres must attach exclusively to ${DEMO_PROJECT}_demo-backend, got ${JSON.stringify(pgNets)}`,
  );

  const webInfo = inspectJson(['inspect', 'secureflow-demo-web'])[0];
  const webNets = Object.keys(webInfo?.NetworkSettings?.Networks ?? {});
  assertVerify(
    webNets.length === 1 && webNets[0] === `${DEMO_PROJECT}_demo-edge`,
    `secureflow-demo-web must attach exclusively to ${DEMO_PROJECT}_demo-edge (no DB network path), got ${JSON.stringify(webNets)}`,
  );

  for (const appContainer of ['secureflow-demo-api', 'secureflow-demo-mcp', 'secureflow-demo-web']) {
    const cInfo = inspectJson(['inspect', appContainer])[0];
    assertVerify(cInfo?.HostConfig?.ReadonlyRootfs === true, `${appContainer} must use read_only: true`);
    assertVerify(
      (cInfo?.HostConfig?.CapDrop ?? []).includes('ALL'),
      `${appContainer} must drop ALL Linux capabilities`,
    );
    assertVerify(
      (cInfo?.HostConfig?.SecurityOpt ?? []).includes('no-new-privileges:true'),
      `${appContainer} must enforce no-new-privileges:true`,
    );

    const envJoin = (cInfo?.Config?.Env ?? []).join('\n');
    assertVerify(
      !envJoin.includes(ownerDbPassword),
      `${appContainer} must NEVER receive the privileged migration owner DB password`,
    );

    const ports = cInfo?.NetworkSettings?.Ports ?? {};
    for (const [portKey, bindings] of Object.entries(ports)) {
      if (!Array.isArray(bindings)) continue;
      for (const b of bindings) {
        assertVerify(
          b.HostIp === '127.0.0.1',
          `${appContainer} port ${portKey} bound to non-loopback '${String(b.HostIp)}'`,
        );
      }
    }

    const uid = runDocker(['exec', appContainer, 'id', '-u']).trim();
    assertVerify(uid === '1000', `${appContainer} runtime uid must be 1000, got '${uid}'`);
  }

  console.log(
    '✅ PASS: Container network boundaries, loopback-only bindings, read-only rootfs, cap_drop=ALL, and owner-secret exclusion verified',
  );
}

function verifyRuntimeDbLeastPrivilegeInContainer(containerName, { requireExistingAuditRows = false } = {}) {
  const probeScript = `
    import { createRequire } from 'node:module';
    const requireDomain = createRequire('/app/packages/domain/package.json');
    const pg = requireDomain('pg');

    function isInsufficientPrivilege(err) {
      return Boolean(err && (err.code === '42501' || /permission denied|must be owner/i.test(String(err.message))));
    }

    const client = new pg.Client({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 8000 });
    await client.connect();
    try {
      const idRes = await client.query(\`
        SELECT
          current_database() AS db,
          current_user AS usr,
          r.rolsuper,
          r.rolcreatedb,
          r.rolcreaterole,
          r.rolinherit,
          r.rolbypassrls
        FROM pg_roles r
        WHERE r.rolname = current_user
      \`);
      const role = idRes.rows[0];
      if (!role || role.usr !== 'secureflow_app' || role.db !== 'secureflow_demo') {
        throw new Error('Unexpected DB identity: ' + JSON.stringify(role));
      }
      if (role.rolsuper || role.rolcreatedb || role.rolcreaterole || role.rolinherit || role.rolbypassrls) {
        throw new Error('Over-privileged runtime role flags: ' + JSON.stringify(role));
      }

      const owners = await client.query(\`
        SELECT tablename, tableowner
        FROM pg_tables
        WHERE schemaname = 'public' AND tablename IN ('audit_events', 'finding_events')
      \`);
      if (owners.rows.length !== 2 || owners.rows.some((r) => r.tableowner === 'secureflow_app')) {
        throw new Error('secureflow_app must not own audit tables: ' + JSON.stringify(owners.rows));
      }

      const ownerName = owners.rows[0].tableowner;
      const deniedChecks = [
        ['SET_ROLE_OWNER', \`SET ROLE "\${ownerName.replace(/"/g, '""')}"\`],
        ['CREATE_TABLE_PUBLIC', 'CREATE TABLE public._probe_forbidden (id int)'],
        ['UPDATE_AUDIT_EVENTS', "UPDATE public.audit_events SET event_type = 'TAMPERED'"],
        ['DELETE_AUDIT_EVENTS', 'DELETE FROM public.audit_events'],
        ['TRUNCATE_AUDIT_EVENTS', 'TRUNCATE TABLE public.audit_events'],
        ['ALTER_AUDIT_EVENTS', 'ALTER TABLE public.audit_events ADD COLUMN _tamper int'],
        ['UPDATE_FINDING_EVENTS', "UPDATE public.finding_events SET previous_status = 'TAMPERED'"],
        ['DELETE_FINDING_EVENTS', 'DELETE FROM public.finding_events'],
        ['TRUNCATE_FINDING_EVENTS', 'TRUNCATE TABLE public.finding_events'],
      ];

      for (const [label, sql] of deniedChecks) {
        let denied = false;
        try {
          await client.query(sql);
        } catch (err) {
          denied = isInsufficientPrivilege(err);
        }
        if (!denied) {
          throw new Error(label + ' was NOT denied with 42501 for secureflow_app');
        }
      }

      const auditCountRes = await client.query('SELECT COUNT(*)::int AS cnt FROM public.audit_events');
      const auditCount = auditCountRes.rows[0]?.cnt ?? 0;
      if (${requireExistingAuditRows ? 'true' : 'false'} && auditCount < 1) {
        throw new Error('Expected >= 1 persisted audit_events row after OIDC login');
      }

      console.log(JSON.stringify({
        ok: true,
        database: role.db,
        user: role.usr,
        deniedOperationsVerified: deniedChecks.length,
        auditEventCount: auditCount,
      }));
    } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new Error(redactRegisteredSecrets(rawMsg, registeredSecrets));
  } finally {
      await client.end();
    }
  `;

  const out = JSON.parse(
    runDocker(['exec', containerName, 'node', '--input-type=module', '-e', probeScript]).trim(),
  );
  assertVerify(out.ok === true && out.user === 'secureflow_app', `DB privilege check failed in ${containerName}`);
  console.log(
    `✅ PASS: ${containerName} runtime DB role verified (user=${out.user}, db=${out.database}, deniedOps=${out.deniedOperationsVerified}/9, auditRows=${out.auditEventCount})`,
  );
}

async function verifyHostLoopbackEndpoints({ webPort, apiPort, mcpPort, kcPort }) {
  const webRes = await fetch(`http://127.0.0.1:${webPort}/`);
  assertVerify(webRes.status === 200, `Expected demo-web / HTTP 200, got ${webRes.status}`);
  assertVerify(
    (webRes.headers.get('content-security-policy') ?? '').includes("default-src 'none'"),
    'demo-web missing strict Content-Security-Policy header',
  );
  assertVerify(webRes.headers.get('x-frame-options') === 'DENY', 'demo-web missing X-Frame-Options: DENY');

  const proxiedHealth = await fetch(`http://127.0.0.1:${webPort}/health/ready`);
  assertVerify(proxiedHealth.status === 200, `Expected demo-web /health/ready proxy 200, got ${proxiedHealth.status}`);
  const proxiedBody = await proxiedHealth.json();
  assertVerify(proxiedBody.status === 'ready', 'Unexpected /health/ready JSON via demo-web proxy');

  const proxiedUnauth = await fetch(`http://127.0.0.1:${webPort}/api/v1/projects`);
  assertVerify(proxiedUnauth.status === 401, `Expected unauth /api/v1/projects 401, got ${proxiedUnauth.status}`);

  const apiHealth = await fetch(`http://127.0.0.1:${apiPort}/health/ready`);
  assertVerify(apiHealth.status === 200, `Expected demo-api /health/ready 200, got ${apiHealth.status}`);

  const mcpPrm = await fetch(`http://127.0.0.1:${mcpPort}/.well-known/oauth-protected-resource/mcp`);
  assertVerify(mcpPrm.status === 200, `Expected demo-mcp PRM 200, got ${mcpPrm.status}`);

  const mcpUnauth = await fetch(`http://127.0.0.1:${mcpPort}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  });
  assertVerify(
    mcpUnauth.status === 401 && (mcpUnauth.headers.get('www-authenticate') ?? '').includes('resource_metadata='),
    `Expected demo-mcp /mcp 401 + RFC 9728 WWW-Authenticate, got ${mcpUnauth.status}`,
  );

  const kcOidc = await fetch(`http://127.0.0.1:${kcPort}/realms/secureflow/.well-known/openid-configuration`);
  assertVerify(kcOidc.status === 200, `Expected demo-keycloak OIDC discovery 200, got ${kcOidc.status}`);

  console.log('✅ PASS: Host 127.0.0.1 loopback endpoints verified across Web SPA, Web->API proxy, API, MCP, and Keycloak');
}

function generateEphemeralNonce(tag) {
  return ['sfdemo', tag, crypto.randomBytes(24).toString('hex')].join('_');
}

function redactRegisteredSecrets(text, secrets = []) {
  let out = String(text ?? '');
  for (const sec of secrets) {
    if (typeof sec === 'string' && sec.length >= 6 && out.includes(sec)) {
      out = out.split(sec).join('[REDACTED_DEMO_SECRET]');
    }
  }
  return out;
}

function verifyEndToEndOidcBffAndMcpInNetwork({ tempDir, analystPassword }) {
  const authFile = path.join(tempDir, 'demo-auth.json');
  const mcpOutFile = path.join(tempDir, 'demo-mcp-semantics.json');

  // 1. Acquire real BFF session cookie (via demo-web -> demo-api proxy!) and OAuth 2.1 MCP Bearer token
  // Pass ANALYST_PASSWORD via host environment inheritance (`-e ANALYST_PASSWORD`) so it never appears in process argv.
  runDocker(
    [
      'run',
      '--rm',
      '--network',
      `${DEMO_PROJECT}_demo-edge`,
      '-v',
      `${toDockerMountPath(path.join(REPO_ROOT, 'infra/zap/acquire-synthetic-auth.mjs'))}:/work/acquire-synthetic-auth.mjs:ro`,
      '-v',
      `${toDockerMountPath(tempDir)}:/out`,
      '-e',
      'API_BASE_URL=http://demo-api:3000',
      '-e',
      'KEYCLOAK_ISSUER_URL=http://demo-keycloak:8080/realms/secureflow',
      '-e',
      'MCP_RESOURCE_URL=http://demo-mcp:3001/mcp',
      '-e',
      'ANALYST_USERNAME=analyst@secureflow.example',
      '-e',
      'ANALYST_PASSWORD',
      '-e',
      'AUTH_OUT_PATH=/out/demo-auth.json',
      NODE_IMMUTABLE_IMAGE,
      'node',
      '/work/acquire-synthetic-auth.mjs',
    ],
    {
      env: {
        ...process.env,
        ANALYST_PASSWORD: analystPassword,
      },
    },
  );
  assertVerify(fs.existsSync(authFile), 'Synthetic OIDC BFF + MCP auth acquisition did not produce output');

  // 2. Verify authenticated BFF API authorization & cross-project BOLA 404 through demo-web proxy
  const bffCheckScript = `
    const fs = require('node:fs');
    (async () => {
      const { cookieHeader } = JSON.parse(fs.readFileSync('/out/demo-auth.json', 'utf8'));
      const headers = { Cookie: cookieHeader };
      const meRes = await fetch('http://demo-web:4173/api/v1/auth/me', { headers });
      if (meRes.status !== 200) throw new Error('/auth/me status ' + meRes.status);
      const meJson = await meRes.json();
      const actorRole = meJson?.data?.actor?.globalRole;
      const actorId = meJson?.data?.actor?.id;
      if (actorRole !== 'ANALYST' || actorId !== '${DEMO_SYNTHETIC_IDS.analystUserId}') {
        throw new Error('Unexpected /auth/me actor identity: role=' + String(actorRole));
      }

      const okFinding = await fetch('http://demo-web:4173/api/v1/findings/${DEMO_SYNTHETIC_IDS.alphaFindingId}', { headers });
      if (okFinding.status !== 200) throw new Error('Authorized finding status ' + okFinding.status);

      const bolaFinding = await fetch('http://demo-web:4173/api/v1/findings/${DEMO_SYNTHETIC_IDS.betaFindingId}', { headers });
      if (bolaFinding.status !== 404) throw new Error('Cross-project finding must return 404, got ' + bolaFinding.status);

      console.log(JSON.stringify({ bffVerified: true, role: actorRole }));
    })().catch((e) => { console.error(e.message); process.exit(1); });
  `;
  const bffOut = JSON.parse(
    runDocker([
      'run',
      '--rm',
      '--network',
      `${DEMO_PROJECT}_demo-edge`,
      '-v',
      `${toDockerMountPath(tempDir)}:/out:ro`,
      NODE_IMMUTABLE_IMAGE,
      'node',
      '-e',
      bffCheckScript,
    ]).trim(),
  );
  assertVerify(bffOut.bffVerified === true, 'Authenticated BFF check via demo-web failed');

  // 3. Verify all 8 MCP Streamable HTTP OAuth 2.1 + Domain authorization semantics
  runDocker([
    'run',
    '--rm',
    '--network',
    `${DEMO_PROJECT}_demo-edge`,
    '-v',
    `${toDockerMountPath(path.join(REPO_ROOT, 'infra/zap/verify-mcp-semantics.mjs'))}:/work/verify-mcp-semantics.mjs:ro`,
    '-v',
    `${toDockerMountPath(tempDir)}:/out`,
    '-e',
    'AUTH_IN_PATH=/out/demo-auth.json',
    '-e',
    'MCP_RESOURCE_URL=http://demo-mcp:3001/mcp',
    '-e',
    `ALPHA_FINDING_ID=${DEMO_SYNTHETIC_IDS.alphaFindingId}`,
    '-e',
    `BETA_FINDING_ID=${DEMO_SYNTHETIC_IDS.betaFindingId}`,
    '-e',
    'SEMANTICS_OUT_PATH=/out/demo-mcp-semantics.json',
    NODE_IMMUTABLE_IMAGE,
    'node',
    '/work/verify-mcp-semantics.mjs',
  ]);

  const mcpSummary = JSON.parse(fs.readFileSync(mcpOutFile, 'utf8'));
  assertVerify(
    mcpSummary.passed === true && mcpSummary.checksPassed === 8,
    `Expected 8/8 MCP semantic checks, got ${JSON.stringify(mcpSummary)}`,
  );
  console.log(
    '✅ PASS: End-to-end Web->BFF OIDC session (/auth/me 200, authorized finding 200, cross-project BOLA 404) & MCP OAuth 2.1 (8/8 checks) verified',
  );
}

async function main() {
  console.log('=== SecureFlow Checkpoint 8B.1 — Hardened Images & Runtime DB Privilege Verifier ===');

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-demo-8b1-'));
  fs.chmodSync(tempDir, 0o700);
  const realmDir = path.join(tempDir, 'realm');
  fs.mkdirSync(realmDir, { mode: 0o755 });

  const ephemeral = {
    ownerDb: generateEphemeralNonce('own'),
    appDb: generateEphemeralNonce('app'),
    kcBootstrap: generateEphemeralNonce('kca'),
    oidcBff: generateEphemeralNonce('bff'),
    kcAdminAccount: generateEphemeralNonce('usr'),
    kcAnalystAccount: generateEphemeralNonce('anl'),
    kcDevAccount: generateEphemeralNonce('dev'),
  };

  const registeredSecrets = Object.values(ephemeral);

  const baseRealm = JSON.parse(fs.readFileSync(REALM_TEMPLATE_FILE, 'utf8'));
  const demoRealm = buildDemoRealmConfig(baseRealm, {
    apiPublicOrigin: 'http://demo-api:3000',
    webPublicOrigin: 'http://demo-web:4173',
    mcpResourceUrl: 'http://demo-mcp:3001/mcp',
    extraWebOrigins: ['http://127.0.0.1:18173'],
  });
  fs.writeFileSync(
    path.join(realmDir, 'secureflow-realm.json'),
    JSON.stringify(demoRealm, null, 2),
    { mode: 0o644 },
  );

  const composeEnv = {
    ...process.env,
    DEMO_POSTGRES_USER: 'secureflow_demo_owner',
    DEMO_POSTGRES_PASSWORD: ephemeral.ownerDb,
    DEMO_POSTGRES_DB: 'secureflow_demo',
    DEMO_APP_DB_USER: 'secureflow_app',
    DEMO_APP_DB_PASSWORD: ephemeral.appDb,
    DEMO_KEYCLOAK_ADMIN_USER: 'demo_kc_bootstrap',
    DEMO_KEYCLOAK_ADMIN_PASSWORD: ephemeral.kcBootstrap,
    DEMO_OIDC_CLIENT_SECRET: ephemeral.oidcBff,
    DEMO_KEYCLOAK_ADMIN_USER_PASSWORD: ephemeral.kcAdminAccount,
    DEMO_KEYCLOAK_ANALYST_USER_PASSWORD: ephemeral.kcAnalystAccount,
    DEMO_KEYCLOAK_DEV_USER_PASSWORD: ephemeral.kcDevAccount,
    DEMO_REALM_IMPORT_DIR: toDockerMountPath(realmDir),
    DEMO_KEYCLOAK_PORT: '18080',
    DEMO_API_PORT: '18000',
    DEMO_MCP_PORT: '18001',
    DEMO_WEB_PORT: '18173',
  };

  const composeArgs = ['compose', '-p', DEMO_PROJECT, '-f', DEMO_COMPOSE_FILE];

  try {
    console.log('1. Building multi-stage production & migrator runtime images...');
    runDocker([...composeArgs, 'build'], { env: composeEnv, timeout: 600_000, stdio: 'inherit' });

    console.log('2. Inspecting image layers, non-root users, stripped package managers & secret exclusion...');
    verifyHardenedImages(registeredSecrets);

    console.log('3. Starting isolated secureflow-demo stack...');
    runDocker([...composeArgs, 'up', '-d'], { env: composeEnv, timeout: 300_000, stdio: 'inherit' });

    await waitForCondition('secureflow-demo containers healthy & db-init exited 0', async () => {
      const initInfo = inspectJson(['inspect', 'secureflow-demo-db-init'])[0];
      if (initInfo?.State?.Status !== 'exited' || initInfo?.State?.ExitCode !== 0) {
        return `db-init=${initInfo?.State?.Status}:${initInfo?.State?.ExitCode}`;
      }
      for (const name of [
        'secureflow-demo-postgres',
        'secureflow-demo-keycloak',
        'secureflow-demo-api',
        'secureflow-demo-mcp',
        'secureflow-demo-web',
      ]) {
        const info = inspectJson(['inspect', name])[0];
        if (info?.State?.Status !== 'running' || info?.State?.Health?.Status !== 'healthy') {
          return `${name}=${info?.State?.Status}/${info?.State?.Health?.Status}`;
        }
      }
      return true;
    });
    console.log('✅ PASS: secureflow-demo-db-init completed (exit 0) and all 5 runtime services are healthy');

    console.log('4. Verifying container hardening, network isolation & owner-credential separation...');
    verifyContainerIsolationAndPrivilegeWiring(ephemeral.ownerDb);

    console.log('5. Verifying restricted secureflow_app runtime DB role & audit immutability inside demo-api and demo-mcp...');
    verifyRuntimeDbLeastPrivilegeInContainer('secureflow-demo-api');
    verifyRuntimeDbLeastPrivilegeInContainer('secureflow-demo-mcp');

    console.log('6. Verifying host loopback HTTP endpoints & Web->API proxy...');
    await verifyHostLoopbackEndpoints({
      webPort: 18173,
      apiPort: 18000,
      mcpPort: 18001,
      kcPort: 18080,
    });

    console.log('7. Verifying end-to-end BFF OIDC login, RBAC/BOLA enforcement & MCP OAuth 2.1 tools...');
    verifyEndToEndOidcBffAndMcpInNetwork({
      tempDir,
      analystPassword: ephemeral.kcAnalystAccount,
    });

    console.log('8. Re-verifying persisted audit_events immutability after authenticated BFF login...');
    verifyRuntimeDbLeastPrivilegeInContainer('secureflow-demo-api', {
      requireExistingAuditRows: true,
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new Error(redactRegisteredSecrets(rawMsg, registeredSecrets));
  } finally {
    console.log('9. Tearing down disposable secureflow-demo stack & scrubbing temp directory...');
    try {
      runDocker([...composeArgs, 'down', '-v', '--remove-orphans'], {
        env: composeEnv,
        timeout: 120_000,
        stdio: 'inherit',
      });
    } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new Error(redactRegisteredSecrets(rawMsg, registeredSecrets));
  } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }

    const leftContainers = runDocker([
      'ps',
      '-a',
      '--filter',
      `label=com.docker.compose.project=${DEMO_PROJECT}`,
      '-q',
    ]).trim();
    const leftNetworks = runDocker([
      'network',
      'ls',
      '--filter',
      `label=com.docker.compose.project=${DEMO_PROJECT}`,
      '-q',
    ]).trim();
    const leftVolumes = runDocker([
      'volume',
      'ls',
      '--filter',
      `label=com.docker.compose.project=${DEMO_PROJECT}`,
      '-q',
    ]).trim();

    assertVerify(
      !leftContainers && !leftNetworks && !leftVolumes,
      `Leftover ${DEMO_PROJECT} Docker resources detected after teardown`,
    );
    console.log('✅ PASS: Disposable secureflow-demo resources cleanly torn down (zero leftovers)');
  }

  console.log('================================================================================');
  console.log('Summary: Checkpoint 8B.1 hardened images & secureflow_app runtime wiring PASSED!');
}

main().catch((err) => {
  console.error(`❌ Checkpoint 8B.1 verification failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
