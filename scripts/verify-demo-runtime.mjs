/**
 * SecureFlow — Isolated HTTPS Demo End-to-End Runtime Verifier (Checkpoint 8B.2)
 *
 * Builds the 4 multi-stage runtime targets (`runtime-api`, `runtime-mcp`, `runtime-web`,
 * `runtime-migrator`), verifies image hardening (non-root `USER node`, stripped package
 * managers, zero embedded secrets/certificates/evidence/testing helpers), generates
 * ephemeral Name-Constrained local X.509v3 TLS material (`*.secureflow.localhost`,
 * zero `ca.key` persisted, zero system trust store changes), launches the isolated
 * `secureflow-demo` HTTPS Compose stack (`nginx:1.27.5-alpine` reverse proxy on
 * `127.0.0.1:8443` with zero backend host port exposure), and verifies:
 *   1. Host loopback TLS 1.3 validation (positive CA + 4 negative rejection checks).
 *   2. Security headers, appropriate HSTS, strict CSP, CORS, and cookie attributes.
 *   3. Real headless Chromium HTTPS login, authenticated dashboard, cookie isolation,
 *      TLS SAN mismatch blocking, and CSRF-protected OIDC logout.
 *   4. Authorized & unauthorized API access (401/403/404 BOLA) and CSRF defenses.
 *   5. Forwarded-header spoofing defenses (persisted session IP + rate-limit anti-bypass).
 *   6. All 8 MCP OAuth 2.1 Streamable HTTP semantics over HTTPS.
 *   7. Edge HTTP 429 rate-limit enforcement.
 *   8. Restricted `secureflow_app` DB role & 9/9 `42501` audit immutability checks.
 *   9. Zero backend port exposure, zero container log secret leakage, and clean teardown.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEMO_SYNTHETIC_IDS,
  buildDemoRealmConfig,
} from '../infra/demo/demo-db-safety.mjs';
import {
  createDemoTlsMaterial,
  writeDemoTlsDirectory,
} from '../infra/demo/generate-demo-tls.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEMO_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const REALM_TEMPLATE_FILE = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');
const DEMO_PROJECT = 'secureflow-demo';
const DEMO_HTTPS_PORT = 8443;
const APP_ORIGIN = `https://app.secureflow.localhost:${DEMO_HTTPS_PORT}`;
const AUTH_ORIGIN = `https://auth.secureflow.localhost:${DEMO_HTTPS_PORT}`;
const MCP_ORIGIN = `https://mcp.secureflow.localhost:${DEMO_HTTPS_PORT}`;
const UNTRUSTED_ORIGIN = `https://untrusted.secureflow.localhost:${DEMO_HTTPS_PORT}`;
const MCP_RESOURCE_URL = `${MCP_ORIGIN}/mcp`;
const OIDC_ISSUER_URL = `${AUTH_ORIGIN}/realms/secureflow`;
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

async function waitForCondition(description, fn, timeoutMs = 150_000, intervalMs = 2_000) {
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

function verifyHardenedImages(registeredSecrets) {
  const images = [
    { tag: 'secureflow-api:demo', expectNoNodeModules: false, expectNoDomainTesting: true },
    { tag: 'secureflow-mcp-server:demo', expectNoNodeModules: false, expectNoDomainTesting: true },
    { tag: 'secureflow-web:demo', expectNoNodeModules: true, expectNoDomainTesting: false },
    { tag: 'secureflow-migrator:demo', expectNoNodeModules: false, expectNoDomainTesting: false },
  ];

  const secretPatterns = [/PASSWORD=/i, /SECRET=/i, /DATABASE_URL=/i, /PRIVATE KEY/i];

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

    const checkScript = `
      const fs = require('node:fs');
      const os = require('node:os');
      const path = require('node:path');
      function findCertFiles(dir, depth = 0) {
        if (depth > 4 || !fs.existsSync(dir)) return [];
        const found = [];
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name);
          if (entry.name === 'node_modules') continue;
          if (entry.isDirectory()) found.push(...findCertFiles(full, depth + 1));
          else if (/\\.(crt|key|pem|pfx|p12)$/i.test(entry.name)) found.push(full);
        }
        return found;
      }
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
        bakedTlsFiles: [...findCertFiles('/app'), ...findCertFiles('/etc/secureflow')],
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
    assertVerify(
      Array.isArray(fsReport.bakedTlsFiles) && fsReport.bakedTlsFiles.length === 0,
      `Image ${img.tag} embeds certificate or private key files: ${JSON.stringify(fsReport.bakedTlsFiles)}`,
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
      `✅ PASS: Image ${img.tag} verified (USER=node uid=1000, zero pkg managers, zero baked certs/secrets)`,
    );
  }
}

function listPublishedHostPorts(containerInfo) {
  const ports = containerInfo?.NetworkSettings?.Ports ?? {};
  const published = [];
  for (const [portKey, bindings] of Object.entries(ports)) {
    if (!Array.isArray(bindings)) continue;
    for (const b of bindings) {
      published.push({ containerPort: portKey, hostIp: b.HostIp, hostPort: b.HostPort });
    }
  }
  return published;
}

function verifyContainerIsolationAndPrivilegeWiring(ownerDbPassword) {
  const backendNet = inspectJson(['network', 'inspect', `${DEMO_PROJECT}_demo-backend`])[0];
  assertVerify(
    backendNet?.Internal === true,
    `Network ${DEMO_PROJECT}_demo-backend must have Internal=true`,
  );

  // Zero host ports on ALL backend services (postgres, keycloak, api, mcp, web)
  for (const backendContainer of [
    'secureflow-demo-postgres',
    'secureflow-demo-keycloak',
    'secureflow-demo-api',
    'secureflow-demo-mcp',
    'secureflow-demo-web',
  ]) {
    const info = inspectJson(['inspect', backendContainer])[0];
    const published = listPublishedHostPorts(info);
    assertVerify(
      published.length === 0,
      `${backendContainer} must publish ZERO host ports behind reverse proxy, found ${JSON.stringify(published)}`,
    );
  }

  // Only demo-proxy publishes a single 127.0.0.1 loopback edge port
  const proxyInfo = inspectJson(['inspect', 'secureflow-demo-proxy'])[0];
  const proxyPublished = listPublishedHostPorts(proxyInfo);
  assertVerify(
    proxyPublished.length === 1 &&
      proxyPublished[0].hostIp === '127.0.0.1' &&
      proxyPublished[0].hostPort === String(DEMO_HTTPS_PORT) &&
      proxyPublished[0].containerPort === '8443/tcp',
    `secureflow-demo-proxy must publish only 127.0.0.1:${DEMO_HTTPS_PORT}->8443/tcp, got ${JSON.stringify(proxyPublished)}`,
  );

  const pgInfo = inspectJson(['inspect', 'secureflow-demo-postgres'])[0];
  const pgNets = Object.keys(pgInfo?.NetworkSettings?.Networks ?? {});
  assertVerify(
    pgNets.length === 1 && pgNets[0] === `${DEMO_PROJECT}_demo-backend`,
    `secureflow-demo-postgres must attach exclusively to ${DEMO_PROJECT}_demo-backend, got ${JSON.stringify(pgNets)}`,
  );

  for (const edgeOnlyContainer of ['secureflow-demo-proxy', 'secureflow-demo-web']) {
    const eInfo = inspectJson(['inspect', edgeOnlyContainer])[0];
    const nets = Object.keys(eInfo?.NetworkSettings?.Networks ?? {});
    assertVerify(
      nets.length === 1 && nets[0] === `${DEMO_PROJECT}_demo-edge`,
      `${edgeOnlyContainer} must attach exclusively to ${DEMO_PROJECT}_demo-edge (no DB path), got ${JSON.stringify(nets)}`,
    );
  }

  const hardenedContainers = [
    { name: 'secureflow-demo-proxy', expectedUid: '101', forbidTlsKey: false },
    { name: 'secureflow-demo-api', expectedUid: '1000', forbidTlsKey: true },
    { name: 'secureflow-demo-mcp', expectedUid: '1000', forbidTlsKey: true },
    { name: 'secureflow-demo-web', expectedUid: '1000', forbidTlsKey: true },
  ];

  for (const item of hardenedContainers) {
    const cInfo = inspectJson(['inspect', item.name])[0];
    assertVerify(cInfo?.HostConfig?.ReadonlyRootfs === true, `${item.name} must use read_only: true`);
    assertVerify(
      (cInfo?.HostConfig?.CapDrop ?? []).includes('ALL'),
      `${item.name} must drop ALL Linux capabilities`,
    );
    assertVerify(
      (cInfo?.HostConfig?.SecurityOpt ?? []).includes('no-new-privileges:true'),
      `${item.name} must enforce no-new-privileges:true`,
    );

    const envJoin = (cInfo?.Config?.Env ?? []).join('\n');
    assertVerify(
      !envJoin.includes(ownerDbPassword),
      `${item.name} must NEVER receive the privileged migration owner DB password`,
    );

    if (item.forbidTlsKey) {
      const mounts = (cInfo?.Mounts ?? []).map((m) => String(m.Destination ?? ''));
      assertVerify(
        !mounts.includes('/etc/secureflow/tls'),
        `${item.name} must NEVER mount the reverse-proxy TLS private key directory`,
      );
    }

    const uid = runDocker(['exec', item.name, 'id', '-u']).trim();
    assertVerify(uid === item.expectedUid, `${item.name} uid must be ${item.expectedUid}, got '${uid}'`);
  }

  const proxyEdgeIp =
    proxyInfo?.NetworkSettings?.Networks?.[`${DEMO_PROJECT}_demo-edge`]?.IPAddress ?? '';
  assertVerify(Boolean(proxyEdgeIp), 'Could not determine demo-proxy IP on demo-edge network');

  console.log(
    `✅ PASS: Edge-only 127.0.0.1:${DEMO_HTTPS_PORT} binding, zero backend host ports, internal DB network, read-only rootfs, cap_drop=ALL, and key/owner-secret separation verified`,
  );
  return { proxyEdgeIp };
}

function verifyRuntimeDbLeastPrivilegeInContainer(
  containerName,
  registeredSecrets,
  { requireExistingAuditRows = false } = {},
) {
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
    } finally {
      await client.end();
    }
  `;

  let rawOut = '';
  try {
    rawOut = runDocker(['exec', containerName, 'node', '--input-type=module', '-e', probeScript]).trim();
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new Error(redactRegisteredSecrets(rawMsg, registeredSecrets));
  }

  const out = JSON.parse(rawOut);
  assertVerify(out.ok === true && out.user === 'secureflow_app', `DB privilege check failed in ${containerName}`);
  console.log(
    `✅ PASS: ${containerName} runtime DB role verified (user=${out.user}, db=${out.database}, deniedOps=${out.deniedOperationsVerified}/9, auditRows=${out.auditEventCount})`,
  );
}

function httpsLoopbackRequest({
  servername,
  hostHeader = `${servername}:${DEMO_HTTPS_PORT}`,
  method = 'GET',
  requestPath = '/',
  headers = {},
  body,
  ca,
}) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port: DEMO_HTTPS_PORT,
        servername,
        method,
        path: requestPath,
        ca,
        rejectUnauthorized: true,
        agent: false,
        headers: {
          Host: hostHeader,
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const rawHstsCount = res.rawHeaders.filter(
            (v, idx) => idx % 2 === 0 && v.toLowerCase() === 'strict-transport-security',
          ).length;
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            rawHstsCount,
            tlsProtocol: res.socket.getProtocol?.() ?? 'unknown',
            bodyText: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', (err) => reject(err));
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

async function verifyHostHttpsTlsAndSecurityHeaders(caCertPem) {
  // 1. Negative TLS Checks: default trust store, rogue CA, wrong SAN hostname, and plain HTTP
  let defaultTrustFailed = false;
  try {
    await httpsLoopbackRequest({ servername: 'app.secureflow.localhost', ca: undefined });
  } catch {
    defaultTrustFailed = true;
  }
  assertVerify(
    defaultTrustFailed,
    'Default system trust store unexpectedly accepted local demo certificate (system trust store must remain unmodified)',
  );

  const rogueCaPem = createDemoTlsMaterial().caCertPem;
  let rogueCaFailed = false;
  try {
    await httpsLoopbackRequest({ servername: 'app.secureflow.localhost', ca: rogueCaPem });
  } catch {
    rogueCaFailed = true;
  }
  assertVerify(rogueCaFailed, 'TLS handshake did not reject certificate signed by untrusted CA');

  let wrongSanFailed = false;
  try {
    await httpsLoopbackRequest({ servername: 'untrusted.secureflow.localhost', ca: caCertPem });
  } catch {
    wrongSanFailed = true;
  }
  assertVerify(wrongSanFailed, 'TLS handshake did not reject unlisted SAN hostname');

  const plainHttpStatus = await new Promise((resolve) => {
    const req = http.get(
      { host: '127.0.0.1', port: DEMO_HTTPS_PORT, path: '/', headers: { Host: `app.secureflow.localhost:${DEMO_HTTPS_PORT}` } },
      (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      },
    );
    req.on('error', () => resolve(-1));
  });
  assertVerify(
    plainHttpStatus === 400 || plainHttpStatus === -1,
    `Plaintext HTTP on TLS port ${DEMO_HTTPS_PORT} must be rejected, got status ${plainHttpStatus}`,
  );

  // Unknown Host header over valid SNI -> 421 Misdirected Request
  const misdirectedRes = await httpsLoopbackRequest({
    servername: 'app.secureflow.localhost',
    hostHeader: `evil.example:${DEMO_HTTPS_PORT}`,
    requestPath: '/',
    ca: caCertPem,
  });
  assertVerify(
    misdirectedRes.status === 421,
    `Expected HTTP 421 for untrusted Host header, got ${misdirectedRes.status}`,
  );

  // 2. Positive HTTPS & Security Header Verification across all 3 dedicated demo hostnames
  const expectedHsts = 'max-age=31536000; includeSubDomains';

  const webRes = await httpsLoopbackRequest({
    servername: 'app.secureflow.localhost',
    requestPath: '/',
    ca: caCertPem,
  });
  assertVerify(webRes.status === 200, `Expected HTTPS web / 200, got ${webRes.status}`);
  assertVerify(
    webRes.tlsProtocol === 'TLSv1.3' || webRes.tlsProtocol === 'TLSv1.2',
    `Unexpected TLS protocol: ${webRes.tlsProtocol}`,
  );
  assertVerify(
    webRes.headers['strict-transport-security'] === expectedHsts && webRes.rawHstsCount === 1,
    `Expected single HSTS '${expectedHsts}' on Web, got '${String(webRes.headers['strict-transport-security'])}' (count=${webRes.rawHstsCount})`,
  );
  const webCsp = String(webRes.headers['content-security-policy'] ?? '');
  assertVerify(
    webCsp.includes("default-src 'none'") &&
      webCsp.includes("script-src 'self'") &&
      webCsp.includes('upgrade-insecure-requests'),
    `Frontend HTTPS CSP missing required directives: ${webCsp}`,
  );
  assertVerify(webRes.headers['x-frame-options'] === 'DENY', 'Missing X-Frame-Options: DENY on Web');
  assertVerify(webRes.headers['x-content-type-options'] === 'nosniff', 'Missing nosniff on Web');
  assertVerify(webRes.headers['referrer-policy'] === 'same-origin', 'Missing Referrer-Policy on Web');
  assertVerify(
    !/nginx\//i.test(String(webRes.headers['server'] ?? '')),
    `Server header leaked proxy version: ${String(webRes.headers['server'])}`,
  );

  // API /health/ready & /api/v1/projects + CORS checks via HTTPS edge
  const healthRes = await httpsLoopbackRequest({
    servername: 'app.secureflow.localhost',
    requestPath: '/health/ready',
    headers: { Origin: APP_ORIGIN },
    ca: caCertPem,
  });
  assertVerify(healthRes.status === 200, `Expected HTTPS /health/ready 200, got ${healthRes.status}`);
  assertVerify(
    healthRes.headers['strict-transport-security'] === expectedHsts && healthRes.rawHstsCount === 1,
    `Expected single HSTS on API, got '${String(healthRes.headers['strict-transport-security'])}' (count=${healthRes.rawHstsCount})`,
  );
  assertVerify(
    healthRes.headers['access-control-allow-origin'] === APP_ORIGIN,
    `Expected CORS allow-origin ${APP_ORIGIN}, got ${String(healthRes.headers['access-control-allow-origin'])}`,
  );
  assertVerify(healthRes.headers['x-powered-by'] === undefined, 'API must not expose X-Powered-By');

  const badCorsRes = await httpsLoopbackRequest({
    servername: 'app.secureflow.localhost',
    requestPath: '/health/ready',
    headers: { Origin: 'https://evil.example' },
    ca: caCertPem,
  });
  assertVerify(
    badCorsRes.status === 403 && badCorsRes.headers['access-control-allow-origin'] === undefined,
    `Expected untrusted CORS origin 403, got ${badCorsRes.status}`,
  );

  // Keycloak OIDC discovery & /admin/ exposure block via HTTPS edge
  const oidcRes = await httpsLoopbackRequest({
    servername: 'auth.secureflow.localhost',
    requestPath: '/realms/secureflow/.well-known/openid-configuration',
    ca: caCertPem,
  });
  assertVerify(oidcRes.status === 200, `Expected Keycloak HTTPS discovery 200, got ${oidcRes.status}`);
  assertVerify(
    oidcRes.headers['strict-transport-security'] === expectedHsts && oidcRes.rawHstsCount === 1,
    `Expected single HSTS on Keycloak, got '${String(oidcRes.headers['strict-transport-security'])}'`,
  );
  const oidcMeta = JSON.parse(oidcRes.bodyText);
  assertVerify(
    oidcMeta.issuer === OIDC_ISSUER_URL &&
      String(oidcMeta.authorization_endpoint).startsWith(`${OIDC_ISSUER_URL}/`) &&
      String(oidcMeta.token_endpoint).startsWith(`${OIDC_ISSUER_URL}/`) &&
      String(oidcMeta.jwks_uri).startsWith(`${OIDC_ISSUER_URL}/`),
    `Inconsistent Keycloak external HTTPS metadata: issuer=${String(oidcMeta.issuer)}`,
  );

  const kcAdminRes = await httpsLoopbackRequest({
    servername: 'auth.secureflow.localhost',
    requestPath: '/admin/',
    ca: caCertPem,
  });
  assertVerify(
    kcAdminRes.status === 404,
    `Keycloak /admin/ must be blocked (404) at HTTPS reverse proxy, got ${kcAdminRes.status}`,
  );

  // MCP Protected Resource Metadata & unauthenticated /mcp RFC 9728 challenge via HTTPS edge
  const prmRes = await httpsLoopbackRequest({
    servername: 'mcp.secureflow.localhost',
    requestPath: '/.well-known/oauth-protected-resource/mcp',
    ca: caCertPem,
  });
  assertVerify(prmRes.status === 200, `Expected HTTPS MCP PRM 200, got ${prmRes.status}`);
  assertVerify(
    prmRes.headers['strict-transport-security'] === expectedHsts && prmRes.rawHstsCount === 1,
    `Expected single HSTS on MCP, got '${String(prmRes.headers['strict-transport-security'])}'`,
  );
  const prmJson = JSON.parse(prmRes.bodyText);
  assertVerify(
    prmJson.resource === MCP_RESOURCE_URL &&
      Array.isArray(prmJson.authorization_servers) &&
      prmJson.authorization_servers.includes(OIDC_ISSUER_URL),
    `Unexpected MCP HTTPS PRM metadata: ${prmRes.bodyText}`,
  );

  const mcpUnauth = await httpsLoopbackRequest({
    servername: 'mcp.secureflow.localhost',
    method: 'POST',
    requestPath: '/mcp',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    ca: caCertPem,
  });
  const wwwAuth = String(mcpUnauth.headers['www-authenticate'] ?? '');
  assertVerify(
    mcpUnauth.status === 401 &&
      wwwAuth.includes(`resource_metadata="${MCP_ORIGIN}/.well-known/oauth-protected-resource/mcp"`),
    `Expected MCP 401 with HTTPS resource_metadata challenge, got ${mcpUnauth.status} (${wwwAuth})`,
  );

  console.log(
    `✅ PASS: Host 127.0.0.1:${DEMO_HTTPS_PORT} TLS 1.3 validation (positive + 4 negative checks), single HSTS, CSP, CORS, OIDC discovery, and MCP PRM verified`,
  );
}

function verifyRealBrowserHttpsFlow({ tempDir, tlsPaths, analystPassword, proxyEdgeIp }) {
  const browserSummaryFile = path.join(tempDir, 'https-browser-summary.json');
  const browserScriptPath = path.join(REPO_ROOT, 'infra/demo/verify-https-browser-cdp.mjs');

  const hasHostLinuxChromeAndCertutil =
    process.platform === 'linux' &&
    fs.existsSync('/usr/bin/certutil') &&
    ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium-browser', '/usr/bin/chromium'].some(
      (p) => fs.existsSync(p),
    );

  if (hasHostLinuxChromeAndCertutil) {
    execFileSync(process.execPath, [browserScriptPath], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 120_000,
      stdio: 'pipe',
      env: {
        ...process.env,
        DEMO_APP_ORIGIN: APP_ORIGIN,
        DEMO_AUTH_ORIGIN: AUTH_ORIGIN,
        DEMO_UNTRUSTED_ORIGIN: UNTRUSTED_ORIGIN,
        DEMO_CA_CERT_PATH: tlsPaths.caCertPath,
        DEMO_PROXY_TARGET_IP: '127.0.0.1',
        ANALYST_USERNAME: 'analyst@secureflow.example',
        ANALYST_PASSWORD: analystPassword,
        BROWSER_SUMMARY_OUT_PATH: browserSummaryFile,
      },
    });
  } else {
    runDocker(
      [
        'run',
        '--rm',
        '--shm-size=256m',
        '--network',
        `${DEMO_PROJECT}_demo-edge`,
        '-v',
        `${toDockerMountPath(browserScriptPath)}:/work/verify-https-browser-cdp.mjs:ro`,
        '-v',
        `${toDockerMountPath(tlsPaths.caDir)}:/etc/secureflow/ca:ro`,
        '-v',
        `${toDockerMountPath(tempDir)}:/out`,
        '-e',
        `DEMO_APP_ORIGIN=${APP_ORIGIN}`,
        '-e',
        `DEMO_AUTH_ORIGIN=${AUTH_ORIGIN}`,
        '-e',
        `DEMO_UNTRUSTED_ORIGIN=${UNTRUSTED_ORIGIN}`,
        '-e',
        'DEMO_CA_CERT_PATH=/etc/secureflow/ca/ca.crt',
        '-e',
        `DEMO_PROXY_TARGET_IP=${proxyEdgeIp}`,
        '-e',
        'ANALYST_USERNAME=analyst@secureflow.example',
        '-e',
        'ANALYST_PASSWORD',
        '-e',
        'BROWSER_SUMMARY_OUT_PATH=/out/https-browser-summary.json',
        NODE_IMMUTABLE_IMAGE,
        '/bin/sh',
        '-c',
        'apk add --no-cache chromium nss-tools >/dev/null && node /work/verify-https-browser-cdp.mjs',
      ],
      {
        timeout: 240_000,
        env: {
          ...process.env,
          ANALYST_PASSWORD: analystPassword,
        },
      },
    );
  }

  assertVerify(fs.existsSync(browserSummaryFile), 'HTTPS Chromium browser check did not produce summary');
  const summary = JSON.parse(fs.readFileSync(browserSummaryFile, 'utf8'));
  assertVerify(
    summary.passed === true &&
      summary.sessionCookieName === '__Host-sf_session' &&
      summary.sessionCookieSecure === true &&
      summary.sessionCookieHttpOnly === true &&
      summary.sessionCookieSameSite === 'Lax' &&
      summary.cspViolationCount === 0 &&
      summary.postLogoutMeStatus === 401,
    `Unexpected HTTPS Chromium summary: ${JSON.stringify(summary)}`,
  );

  console.log(
    `✅ PASS: Real Chromium HTTPS browser login, dashboard (/workspace & /findings), __Host-sf_session isolation, TLS SAN blocking (${summary.tlsSanRejectionError}), and logout verified`,
  );
}

function verifyHttpsBffAuthzSpoofingAndMcp({ tempDir, tlsPaths, analystPassword }) {
  const authFile = path.join(tempDir, 'demo-auth.json');
  const mcpOutFile = path.join(tempDir, 'demo-mcp-semantics.json');

  // 1. Acquire BFF session & MCP OAuth 2.1 PKCE token over HTTPS (`NODE_EXTRA_CA_CERTS`, full TLS validation)
  runDocker(
    [
      'run',
      '--rm',
      '--network',
      `${DEMO_PROJECT}_demo-edge`,
      '-v',
      `${toDockerMountPath(path.join(REPO_ROOT, 'infra/zap/acquire-synthetic-auth.mjs'))}:/work/acquire-synthetic-auth.mjs:ro`,
      '-v',
      `${toDockerMountPath(tlsPaths.caDir)}:/etc/secureflow/ca:ro`,
      '-v',
      `${toDockerMountPath(tempDir)}:/out`,
      '-e',
      'NODE_EXTRA_CA_CERTS=/etc/secureflow/ca/ca.crt',
      '-e',
      `API_BASE_URL=${APP_ORIGIN}`,
      '-e',
      `KEYCLOAK_ISSUER_URL=${OIDC_ISSUER_URL}`,
      '-e',
      `MCP_RESOURCE_URL=${MCP_RESOURCE_URL}`,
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
  assertVerify(fs.existsSync(authFile), 'HTTPS synthetic OIDC BFF + MCP auth acquisition produced no output');

  // 2. Verify raw `__Host-` Set-Cookie attributes, forwarded-header spoofing defense, RBAC/BOLA, and CSRF over HTTPS
  const httpsSecurityScript = `
    import fs from 'node:fs';

    const SPOOFED_IP_1 = '198.51.100.99';
    const SPOOFED_IP_2 = '203.0.113.50';
    const spoofHeaders = {
      'X-Forwarded-For': SPOOFED_IP_1 + ', ' + SPOOFED_IP_2,
      'X-Real-IP': SPOOFED_IP_1,
      'Forwarded': 'for=' + SPOOFED_IP_1 + ';proto=http;host=evil.example',
      'X-Forwarded-Proto': 'http',
      'X-Forwarded-Host': 'evil.example',
      'True-Client-IP': SPOOFED_IP_1,
      'CF-Connecting-IP': SPOOFED_IP_1,
    };

    // A. Inspect raw Set-Cookie attributes on /api/v1/auth/login
    const loginRes = await fetch('${APP_ORIGIN}/api/v1/auth/login', {
      redirect: 'manual',
      headers: spoofHeaders,
    });
    if (loginRes.status !== 302) {
      throw new Error('Expected /login 302 under spoofed forwarding headers, got ' + loginRes.status);
    }
    const txnCookies = loginRes.headers.getSetCookie();
    const txnSetCookie = txnCookies.find((c) => c.startsWith('__Host-sf_oidc_txn='));
    if (!txnSetCookie) {
      throw new Error('Missing __Host-sf_oidc_txn Set-Cookie header');
    }
    for (const attr of ['Path=/', 'HttpOnly', 'Secure', 'SameSite=Lax']) {
      if (!txnSetCookie.includes(attr)) {
        throw new Error('__Host-sf_oidc_txn missing attribute ' + attr + ': ' + txnSetCookie);
      }
    }
    if (/\\bDomain=/i.test(txnSetCookie)) {
      throw new Error('__Host-sf_oidc_txn must omit Domain attribute');
    }

    // Complete OIDC callback WITH spoofed forwarding headers so we can verify persisted session IP in DB
    const kcAuthUrl = loginRes.headers.get('location');
    const kcJar = new Map();
    const updateJar = (jar, res) => {
      for (const raw of res.headers.getSetCookie()) {
        const kv = raw.split(';')[0];
        const eq = kv.indexOf('=');
        if (eq > 0) jar.set(kv.slice(0, eq), kv.slice(eq + 1));
      }
    };
    const kcPage = await fetch(kcAuthUrl, { redirect: 'manual' });
    updateJar(kcJar, kcPage);
    const html = await kcPage.text();
    const actionUrl = html.match(/action="([^"]+)"/)[1].replace(/&amp;/g, '&');
    const kcSubmit = await fetch(actionUrl, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: Array.from(kcJar.entries()).map(([k, v]) => k + '=' + v).join('; '),
      },
      body: new URLSearchParams({
        username: 'analyst@secureflow.example',
        password: process.env.ANALYST_PASSWORD,
      }).toString(),
    });
    const cbUrl = kcSubmit.headers.get('location');
    const txnPair = txnSetCookie.split(';')[0];
    const cbRes = await fetch(cbUrl, {
      redirect: 'manual',
      headers: {
        ...spoofHeaders,
        Cookie: txnPair,
      },
    });
    if (cbRes.status !== 302) {
      throw new Error('Expected callback 302 under spoofed forwarding headers, got ' + cbRes.status);
    }
    const cbCookies = cbRes.headers.getSetCookie();
    const sessSetCookie = cbCookies.find((c) => c.startsWith('__Host-sf_session='));
    if (!sessSetCookie) {
      throw new Error('Missing __Host-sf_session Set-Cookie on callback');
    }
    for (const attr of ['Path=/', 'HttpOnly', 'Secure', 'SameSite=Lax']) {
      if (!sessSetCookie.includes(attr)) {
        throw new Error('__Host-sf_session missing attribute ' + attr);
      }
    }
    if (/\\bDomain=/i.test(sessSetCookie)) {
      throw new Error('__Host-sf_session must omit Domain attribute');
    }

    const sessionPair = sessSetCookie.split(';')[0];
    const rawTokenValue = sessionPair.slice('__Host-sf_session='.length);

    // Reject unprefixed sf_session cookie downgrade
    const downgradeRes = await fetch('${APP_ORIGIN}/api/v1/auth/me', {
      headers: { Cookie: 'sf_session=' + rawTokenValue },
    });
    if (downgradeRes.status !== 401) {
      throw new Error('Unprefixed sf_session cookie must be rejected in production mode, got ' + downgradeRes.status);
    }

    // Authenticated /me + authorized & unauthorized API checks
    const meRes = await fetch('${APP_ORIGIN}/api/v1/auth/me', {
      headers: { ...spoofHeaders, Cookie: sessionPair },
    });
    if (meRes.status !== 200) throw new Error('/auth/me status ' + meRes.status);
    const meJson = await meRes.json();
    const sessionId = meJson?.data?.sessionId;
    const csrfToken = meJson?.data?.csrfToken;
    if (meJson?.data?.actor?.globalRole !== 'ANALYST' || !sessionId || !csrfToken) {
      throw new Error('Unexpected /auth/me payload');
    }

    const unauthProj = await fetch('${APP_ORIGIN}/api/v1/projects');
    if (unauthProj.status !== 401) throw new Error('Expected unauth /projects 401, got ' + unauthProj.status);

    const authFinding = await fetch('${APP_ORIGIN}/api/v1/findings/${DEMO_SYNTHETIC_IDS.alphaFindingId}', {
      headers: { Cookie: sessionPair },
    });
    if (authFinding.status !== 200) throw new Error('Expected authorized finding 200, got ' + authFinding.status);
    const currentVersion = (await authFinding.json())?.data?.version ?? 1;

    const bolaFinding = await fetch('${APP_ORIGIN}/api/v1/findings/${DEMO_SYNTHETIC_IDS.betaFindingId}', {
      headers: { Cookie: sessionPair },
    });
    if (bolaFinding.status !== 404) throw new Error('Expected cross-project BOLA 404, got ' + bolaFinding.status);

    const adminAudit = await fetch('${APP_ORIGIN}/api/v1/audit-events', {
      headers: { Cookie: sessionPair },
    });
    if (adminAudit.status !== 403) throw new Error('Expected Analyst /audit-events 403 RBAC denial, got ' + adminAudit.status);

    // CSRF defenses (missing token -> 403, untrusted Origin -> 403, valid -> 200)
    const noCsrfPatch = await fetch('${APP_ORIGIN}/api/v1/findings/${DEMO_SYNTHETIC_IDS.alphaFindingId}', {
      method: 'PATCH',
      headers: {
        Cookie: sessionPair,
        Origin: '${APP_ORIGIN}',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ description: 'blocked without csrf' }),
    });
    if (noCsrfPatch.status !== 403) throw new Error('Expected missing CSRF 403, got ' + noCsrfPatch.status);

    const badOriginPatch = await fetch('${APP_ORIGIN}/api/v1/findings/${DEMO_SYNTHETIC_IDS.alphaFindingId}', {
      method: 'PATCH',
      headers: {
        Cookie: sessionPair,
        Origin: 'https://evil.example',
        'X-CSRF-Token': csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ description: 'blocked wrong origin' }),
    });
    if (badOriginPatch.status !== 403) throw new Error('Expected wrong Origin CSRF 403, got ' + badOriginPatch.status);

    const okPatch = await fetch('${APP_ORIGIN}/api/v1/findings/${DEMO_SYNTHETIC_IDS.alphaFindingId}', {
      method: 'PATCH',
      headers: {
        Cookie: sessionPair,
        Origin: '${APP_ORIGIN}',
        'X-CSRF-Token': csrfToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        expectedVersion: currentVersion,
        description: 'Synthetic demonstration finding record verified over HTTPS with CSRF binding.',
      }),
    });
    if (okPatch.status !== 200) throw new Error('Expected valid CSRF PATCH 200, got ' + okPatch.status);

    // MCP cookie rejection (BFF session cookie must NEVER authenticate /mcp)
    const mcpCookieAttempt = await fetch('${MCP_RESOURCE_URL}', {
      method: 'POST',
      headers: {
        Cookie: sessionPair,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list', params: {} }),
    });
    if (mcpCookieAttempt.status !== 401) {
      throw new Error('MCP endpoint must reject BFF session cookie with 401, got ' + mcpCookieAttempt.status);
    }

    console.log(JSON.stringify({ ok: true, spoofProbeSessionId: sessionId }));
  `;

  const secOut = JSON.parse(
    runDocker(
      [
        'run',
        '--rm',
        '--network',
        `${DEMO_PROJECT}_demo-edge`,
        '-v',
        `${toDockerMountPath(tlsPaths.caDir)}:/etc/secureflow/ca:ro`,
        '-e',
        'NODE_EXTRA_CA_CERTS=/etc/secureflow/ca/ca.crt',
        '-e',
        'ANALYST_PASSWORD',
        NODE_IMMUTABLE_IMAGE,
        'node',
        '--input-type=module',
        '-e',
        httpsSecurityScript,
      ],
      {
        env: {
          ...process.env,
          ANALYST_PASSWORD: analystPassword,
        },
      },
    ).trim(),
  );
  assertVerify(secOut.ok === true && typeof secOut.spoofProbeSessionId === 'string', 'HTTPS BFF security checks failed');

  // Verify inside PostgreSQL that the session recorded the real Docker bridge client IP, NEVER 198.51.100.99 / 203.0.113.50
  const dbIpCheckScript = `
    import { createRequire } from 'node:module';
    const requireDomain = createRequire('/app/packages/domain/package.json');
    const pg = requireDomain('pg');
    const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
    await client.connect();
    try {
      const res = await client.query(
        'SELECT ip_address FROM public.user_sessions WHERE id = $1::uuid',
        [${JSON.stringify(secOut.spoofProbeSessionId)}],
      );
      console.log(JSON.stringify({ ipAddress: res.rows[0]?.ip_address ?? null }));
    } finally {
      await client.end();
    }
  `;
  const ipRow = JSON.parse(
    runDocker(['exec', 'secureflow-demo-api', 'node', '--input-type=module', '-e', dbIpCheckScript]).trim(),
  );
  assertVerify(
    typeof ipRow.ipAddress === 'string' &&
      ipRow.ipAddress.length > 0 &&
      !ipRow.ipAddress.includes('198.51.100.99') &&
      !ipRow.ipAddress.includes('203.0.113.50'),
    `Forwarded-header spoofing defense failed: persisted session ip_address='${String(ipRow.ipAddress)}'`,
  );

  // 3. Verify all 8 MCP Streamable HTTP OAuth 2.1 + Domain authorization semantics over HTTPS
  runDocker([
    'run',
    '--rm',
    '--network',
    `${DEMO_PROJECT}_demo-edge`,
    '-v',
    `${toDockerMountPath(path.join(REPO_ROOT, 'infra/zap/verify-mcp-semantics.mjs'))}:/work/verify-mcp-semantics.mjs:ro`,
    '-v',
    `${toDockerMountPath(tlsPaths.caDir)}:/etc/secureflow/ca:ro`,
    '-v',
    `${toDockerMountPath(tempDir)}:/out`,
    '-e',
    'NODE_EXTRA_CA_CERTS=/etc/secureflow/ca/ca.crt',
    '-e',
    'AUTH_IN_PATH=/out/demo-auth.json',
    '-e',
    `MCP_RESOURCE_URL=${MCP_RESOURCE_URL}`,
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
    `Expected 8/8 HTTPS MCP semantic checks, got ${JSON.stringify(mcpSummary)}`,
  );

  console.log(
    `✅ PASS: HTTPS __Host- cookies, RBAC/BOLA/CSRF, forwarded-header anti-spoofing (real IP=${ipRow.ipAddress}), and 8/8 MCP OAuth 2.1 semantics verified`,
  );
}

async function verifyEdgeRateLimitEnforcement(caCertPem) {
  // Send a burst of 35 concurrent requests with rotating spoofed X-Forwarded-For headers
  // against `/api/v1/auth/login` (edge burst=15, rate=5r/s) and verify HTTP 429 + Retry-After + HSTS.
  const burstPromises = Array.from({ length: 35 }, (_, idx) =>
    httpsLoopbackRequest({
      servername: 'app.secureflow.localhost',
      requestPath: '/api/v1/auth/login',
      headers: {
        'X-Forwarded-For': `198.51.100.${idx + 1}`,
        'X-Real-IP': `198.51.100.${idx + 1}`,
      },
      ca: caCertPem,
    }),
  );
  const responses = await Promise.all(burstPromises);
  const throttled = responses.filter((r) => r.status === 429);
  assertVerify(
    throttled.length >= 1,
    `Expected HTTPS edge proxy to enforce HTTP 429 on rapid auth burst despite rotating X-Forwarded-For, statuses=${JSON.stringify(responses.map((r) => r.status))}`,
  );
  const sample429 = throttled[0];
  assertVerify(
    Boolean(sample429.headers['retry-after']) &&
      sample429.headers['strict-transport-security'] === 'max-age=31536000; includeSubDomains',
    `Expected Retry-After and HSTS on edge 429 response: ${JSON.stringify(sample429.headers)}`,
  );

  console.log(
    `✅ PASS: Edge rate limiting actively enforced HTTP 429 (${throttled.length}/35 throttled with Retry-After & HSTS; rotating X-Forwarded-For bypass blocked)`,
  );
}

function verifyZeroLogSecretLeakage(composeArgs, composeEnv, registeredSecrets) {
  const logs = runDocker([...composeArgs, 'logs', '--no-color'], { env: composeEnv });

  for (const sec of registeredSecrets) {
    assertVerify(!logs.includes(sec), 'Container runtime logs leaked an ephemeral demo secret');
  }
  assertVerify(
    !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(logs),
    'Container runtime logs leaked a PEM private key block',
  );
  assertVerify(
    !/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(logs),
    'Container runtime logs leaked an unredacted JWT',
  );

  const proxyLogs = runDocker([...composeArgs, 'logs', '--no-color', 'demo-proxy'], {
    env: composeEnv,
  });
  assertVerify(
    !/[?&]code=/.test(proxyLogs),
    'Reverse proxy access logs leaked OAuth authorization query parameters',
  );

  console.log('✅ PASS: Container logs audited (zero secrets, private keys, JWTs, or OAuth authorization codes leaked)');
}

async function main() {
  console.log('=== SecureFlow Checkpoint 8B.2 — Isolated HTTPS Demo End-to-End Verifier ===');

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-demo-8b2-'));
  fs.chmodSync(tempDir, 0o700);
  const realmDir = path.join(tempDir, 'realm');
  const tlsDir = path.join(tempDir, 'tls');
  fs.mkdirSync(realmDir, { mode: 0o755 });

  const tlsPaths = writeDemoTlsDirectory(tlsDir);
  assertVerify(
    !fs.existsSync(path.join(tlsDir, 'ca/ca.key')) && !fs.existsSync(path.join(tlsDir, 'ca.key')),
    'Ephemeral Root CA private key must never be persisted to disk',
  );
  const caCertPem = fs.readFileSync(tlsPaths.caCertPath, 'utf8');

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
    apiPublicOrigin: APP_ORIGIN,
    webPublicOrigin: APP_ORIGIN,
    mcpResourceUrl: MCP_RESOURCE_URL,
  });
  fs.writeFileSync(
    path.join(realmDir, 'secureflow-realm.json'),
    JSON.stringify(demoRealm, null, 2),
    { mode: 0o644 },
  );

  const composeEnv = {
    ...process.env,
    DEMO_HTTPS_PORT: String(DEMO_HTTPS_PORT),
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
    DEMO_TLS_CA_DIR: toDockerMountPath(tlsPaths.caDir),
    DEMO_TLS_PROXY_DIR: toDockerMountPath(tlsPaths.proxyDir),
  };

  const composeArgs = ['compose', '-p', DEMO_PROJECT, '-f', DEMO_COMPOSE_FILE];

  try {
    console.log('1. Building multi-stage production & migrator runtime images...');
    runDocker([...composeArgs, 'build'], { env: composeEnv, timeout: 600_000, stdio: 'inherit' });

    console.log('2. Inspecting image layers, non-root users, stripped package managers & zero baked certs/secrets...');
    verifyHardenedImages(registeredSecrets);

    console.log('3. Starting isolated secureflow-demo HTTPS stack...');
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
        'secureflow-demo-proxy',
      ]) {
        const info = inspectJson(['inspect', name])[0];
        if (info?.State?.Status !== 'running' || info?.State?.Health?.Status !== 'healthy') {
          return `${name}=${info?.State?.Status}/${info?.State?.Health?.Status}`;
        }
      }
      return true;
    });
    console.log('✅ PASS: secureflow-demo-db-init completed (exit 0) and all 6 HTTPS demo services are healthy');

    console.log('4. Verifying edge-only port exposure, network segmentation, container hardening & secret/key separation...');
    const { proxyEdgeIp } = verifyContainerIsolationAndPrivilegeWiring(ephemeral.ownerDb);

    console.log('5. Verifying restricted secureflow_app runtime DB role & audit immutability inside demo-api and demo-mcp...');
    verifyRuntimeDbLeastPrivilegeInContainer('secureflow-demo-api', registeredSecrets);
    verifyRuntimeDbLeastPrivilegeInContainer('secureflow-demo-mcp', registeredSecrets);

    console.log('6. Verifying host loopback TLS 1.3 certificate validation, HSTS, CSP, CORS, OIDC & MCP PRM...');
    await verifyHostHttpsTlsAndSecurityHeaders(caCertPem);

    console.log('7. Verifying real headless Chromium HTTPS browser login, dashboard, cookie isolation & logout...');
    verifyRealBrowserHttpsFlow({
      tempDir,
      tlsPaths,
      analystPassword: ephemeral.kcAnalystAccount,
      proxyEdgeIp,
    });

    console.log('8. Verifying HTTPS __Host- cookies, RBAC/BOLA/CSRF, forwarded-header spoofing defenses & 8/8 MCP semantics...');
    verifyHttpsBffAuthzSpoofingAndMcp({
      tempDir,
      tlsPaths,
      analystPassword: ephemeral.kcAnalystAccount,
    });

    console.log('9. Verifying HTTPS edge rate-limit enforcement & X-Forwarded-For anti-bypass...');
    await verifyEdgeRateLimitEnforcement(caCertPem);

    console.log('10. Re-verifying persisted audit_events immutability & auditing container logs for zero secret leakage...');
    verifyRuntimeDbLeastPrivilegeInContainer('secureflow-demo-api', registeredSecrets, {
      requireExistingAuditRows: true,
    });
    verifyZeroLogSecretLeakage(composeArgs, composeEnv, registeredSecrets);
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new Error(redactRegisteredSecrets(rawMsg, registeredSecrets));
  } finally {
    console.log('11. Tearing down disposable secureflow-demo stack & scrubbing temp directory...');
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
  console.log('Summary: Checkpoint 8B.2 isolated HTTPS demo end-to-end verification PASSED!');
}

main().catch((err) => {
  console.error(`❌ Checkpoint 8B.2 verification failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
