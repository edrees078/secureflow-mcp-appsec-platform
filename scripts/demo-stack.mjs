/**
 * SecureFlow — Local HTTPS Demo Stack Lifecycle Manager (Checkpoints 8B.2 / 8B.3)
 *
 * Manages the isolated `secureflow-demo` HTTPS Docker Compose stack without
 * touching developer `compose.yaml` (`secureflow-postgres`, `secureflow-keycloak`),
 * without hardcoding secrets in Git, and without installing system-wide certificates.
 *
 * Operational guarantees:
 *   - Safe repeated startup (`demo:up`): reuses consistent `.runtime/` state if the
 *     isolated demo volume already exists, or performs fail-closed cleanup of orphaned
 *     `secureflow-demo` resources before a fresh boot.
 *   - Fail-closed cleanup on fresh startup failure (scoped strictly to `secureflow-demo`).
 *   - Bounded shutdown (`--timeout 15`) and safe repeated teardown (`demo:down`).
 *   - End-to-end container + HTTPS readiness verification (`demo:health`).
 *
 * Usage:
 *   pnpm run demo:up      (builds images, generates local `.runtime/` TLS & secrets, boots stack)
 *   pnpm run demo:health  (verifies container health + HTTPS readiness endpoints)
 *   pnpm run demo:status  (prints running `secureflow-demo` container status)
 *   pnpm run demo:down    (tears down `secureflow-demo` volumes/networks and scrubs `.runtime/`)
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDemoRealmConfig } from '../infra/demo/demo-db-safety.mjs';
import { writeDemoTlsDirectory } from '../infra/demo/generate-demo-tls.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEMO_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const REALM_TEMPLATE_FILE = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');
const RUNTIME_DIR = path.join(REPO_ROOT, 'infra/demo/.runtime');
const RUNTIME_ENV_FILE = path.join(RUNTIME_DIR, 'demo-compose-env.json');
const DEMO_PROJECT = 'secureflow-demo';
const SHUTDOWN_TIMEOUT_SECONDS = '15';
const STARTUP_HEALTH_TIMEOUT_MS = 150_000;

const REQUIRED_HEALTHY_CONTAINERS = [
  'secureflow-demo-postgres',
  'secureflow-demo-keycloak',
  'secureflow-demo-api',
  'secureflow-demo-mcp',
  'secureflow-demo-web',
  'secureflow-demo-proxy',
];

function toDockerMountPath(hostPath) {
  const resolved = path.resolve(hostPath);
  return process.platform === 'win32' ? resolved.replace(/\\/g, '/') : resolved;
}

function generateEphemeralNonce(tag) {
  return ['sfdemo', tag, crypto.randomBytes(24).toString('hex')].join('_');
}

function runDocker(args, { env = process.env, stdio = 'inherit', timeout = 600_000 } = {}) {
  return execFileSync('docker', args, {
    cwd: REPO_ROOT,
    env,
    encoding: 'utf8',
    stdio,
    timeout,
  });
}

function inspectContainer(name) {
  const raw = runDocker(['inspect', name], { stdio: 'pipe', timeout: 15_000 });
  return JSON.parse(raw)[0];
}

function listDemoResources() {
  const containers = runDocker(
    ['ps', '-a', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`, '-q'],
    { stdio: 'pipe', timeout: 15_000 },
  )
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  const networks = runDocker(
    ['network', 'ls', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`, '-q'],
    { stdio: 'pipe', timeout: 15_000 },
  )
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  const volumes = runDocker(
    ['volume', 'ls', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`, '-q'],
    { stdio: 'pipe', timeout: 15_000 },
  )
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  return { containers, networks, volumes };
}

function httpsGetJsonOrStatus(urlString, caCertPem, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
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
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error(`HTTPS readiness probe timed out after ${timeoutMs}ms for ${urlString}`));
    });
    req.on('error', reject);
    req.end();
  });
}

async function verifyHttpsReadiness({ httpsPort, caCertPath }) {
  const caCertPem = fs.readFileSync(caCertPath, 'utf8');
  const checks = [
    {
      name: 'api-health-ready',
      url: `https://app.secureflow.localhost:${httpsPort}/health/ready`,
    },
    {
      name: 'keycloak-oidc-discovery',
      url: `https://auth.secureflow.localhost:${httpsPort}/realms/secureflow/.well-known/openid-configuration`,
    },
    {
      name: 'mcp-protected-resource',
      url: `https://mcp.secureflow.localhost:${httpsPort}/.well-known/oauth-protected-resource/mcp`,
    },
  ];

  const results = [];
  for (const check of checks) {
    const res = await httpsGetJsonOrStatus(check.url, caCertPem);
    if (res.statusCode !== 200) {
      throw new Error(
        `HTTPS readiness check '${check.name}' returned HTTP ${res.statusCode} (${check.url})`,
      );
    }
    results.push({ name: check.name, statusCode: res.statusCode });
  }
  return results;
}

async function waitForHttpsReadiness({ httpsPort, caCertPath, timeoutMs = 45_000 }) {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'pending';
  while (Date.now() < deadline) {
    try {
      return await verifyHttpsReadiness({ httpsPort, caCertPath });
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 2_000));
  }
  throw new Error(`Timed out waiting for HTTPS readiness within ${timeoutMs}ms (${lastError})`);
}

async function waitForDemoStackHealthy(timeoutMs = STARTUP_HEALTH_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  let lastState = 'starting';

  while (Date.now() < deadline) {
    try {
      const initInfo = inspectContainer('secureflow-demo-db-init');
      if (initInfo?.State?.Status !== 'exited' || initInfo?.State?.ExitCode !== 0) {
        lastState = `db-init=${initInfo?.State?.Status}:${initInfo?.State?.ExitCode}`;
      } else {
        let allHealthy = true;
        for (const container of REQUIRED_HEALTHY_CONTAINERS) {
          const info = inspectContainer(container);
          const status = info?.State?.Status;
          const health = info?.State?.Health?.Status;
          if (status !== 'running' || health !== 'healthy') {
            lastState = `${container}=${status}/${health}`;
            allHealthy = false;
            break;
          }
        }
        if (allHealthy) {
          return;
        }
      }
    } catch (err) {
      lastState = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 2_000));
  }
  throw new Error(`Timed out waiting for ${DEMO_PROJECT} readiness (${lastState})`);
}

function buildTeardownPlaceholderEnv() {
  const ephemeralTeardown = generateEphemeralNonce('tdn');
  return {
    ...process.env,
    DEMO_POSTGRES_USER: 'secureflow_demo_owner',
    DEMO_POSTGRES_PASSWORD: ephemeralTeardown,
    DEMO_APP_DB_PASSWORD: ephemeralTeardown,
    DEMO_KEYCLOAK_ADMIN_USER: 'demo_kc_bootstrap',
    DEMO_KEYCLOAK_ADMIN_PASSWORD: ephemeralTeardown,
    DEMO_OIDC_CLIENT_SECRET: ephemeralTeardown,
    DEMO_KEYCLOAK_ADMIN_USER_PASSWORD: ephemeralTeardown,
    DEMO_KEYCLOAK_ANALYST_USER_PASSWORD: ephemeralTeardown,
    DEMO_KEYCLOAK_DEV_USER_PASSWORD: ephemeralTeardown,
    DEMO_REALM_IMPORT_DIR: toDockerMountPath(RUNTIME_DIR),
    DEMO_TLS_CA_DIR: toDockerMountPath(RUNTIME_DIR),
    DEMO_TLS_PROXY_DIR: toDockerMountPath(RUNTIME_DIR),
  };
}

function loadExistingRuntimeEnvIfConsistent() {
  if (!fs.existsSync(RUNTIME_ENV_FILE)) {
    return null;
  }
  try {
    const saved = JSON.parse(fs.readFileSync(RUNTIME_ENV_FILE, 'utf8'));
    const requiredKeys = [
      'DEMO_HTTPS_PORT',
      'DEMO_POSTGRES_USER',
      'DEMO_POSTGRES_PASSWORD',
      'DEMO_POSTGRES_DB',
      'DEMO_APP_DB_USER',
      'DEMO_APP_DB_PASSWORD',
      'DEMO_KEYCLOAK_ADMIN_USER',
      'DEMO_KEYCLOAK_ADMIN_PASSWORD',
      'DEMO_OIDC_CLIENT_SECRET',
      'DEMO_KEYCLOAK_ADMIN_USER_PASSWORD',
      'DEMO_KEYCLOAK_ANALYST_USER_PASSWORD',
      'DEMO_KEYCLOAK_DEV_USER_PASSWORD',
      'DEMO_REALM_IMPORT_DIR',
      'DEMO_TLS_CA_DIR',
      'DEMO_TLS_PROXY_DIR',
    ];
    for (const key of requiredKeys) {
      if (typeof saved[key] !== 'string' || saved[key].length === 0) {
        return null;
      }
    }
    const caCertPath = path.join(RUNTIME_DIR, 'tls', 'ca', 'ca.crt');
    const serverCertPath = path.join(RUNTIME_DIR, 'tls', 'proxy', 'server.crt');
    const realmFilePath = path.join(RUNTIME_DIR, 'realm', 'secureflow-realm.json');
    if (
      !fs.existsSync(caCertPath) ||
      !fs.existsSync(serverCertPath) ||
      !fs.existsSync(realmFilePath)
    ) {
      return null;
    }
    return saved;
  } catch {
    return null;
  }
}

async function startDemoStack() {
  const existingResources = listDemoResources();
  const hasExistingResources =
    existingResources.containers.length > 0 ||
    existingResources.networks.length > 0 ||
    existingResources.volumes.length > 0;

  let composeVars = null;
  let freshStart = true;

  if (hasExistingResources) {
    const savedEnv = loadExistingRuntimeEnvIfConsistent();
    if (savedEnv) {
      console.log(
        '[demo:up] Existing secureflow-demo resources and consistent .runtime state detected; reusing runtime configuration safely.',
      );
      composeVars = savedEnv;
      freshStart = false;
    } else {
      console.log(
        '[demo:up] Orphaned secureflow-demo resources detected without matching .runtime state; performing fail-closed demo cleanup before fresh boot.',
      );
      stopDemoStack({ silent: true });
    }
  }

  let httpsPort = process.env['DEMO_HTTPS_PORT']?.trim() || '8443';
  let appOrigin = `https://app.secureflow.localhost:${httpsPort}`;
  let authOrigin = `https://auth.secureflow.localhost:${httpsPort}`;
  let mcpResourceUrl = `https://mcp.secureflow.localhost:${httpsPort}/mcp`;
  let caCertPath = path.join(RUNTIME_DIR, 'tls', 'ca', 'ca.crt');
  let caFingerprint256 = '';
  const accessFile = path.join(RUNTIME_DIR, 'demo-access.json');

  if (freshStart) {
    fs.mkdirSync(RUNTIME_DIR, { recursive: true, mode: 0o700 });
    fs.chmodSync(RUNTIME_DIR, 0o700);

    const tlsDir = path.join(RUNTIME_DIR, 'tls');
    const realmDir = path.join(RUNTIME_DIR, 'realm');
    fs.mkdirSync(realmDir, { recursive: true, mode: 0o755 });

    const tlsPaths = writeDemoTlsDirectory(tlsDir);
    caCertPath = tlsPaths.caCertPath;
    caFingerprint256 = tlsPaths.caFingerprint256;

    const baseRealm = JSON.parse(fs.readFileSync(REALM_TEMPLATE_FILE, 'utf8'));
    const demoRealm = buildDemoRealmConfig(baseRealm, {
      apiPublicOrigin: appOrigin,
      webPublicOrigin: appOrigin,
      mcpResourceUrl,
    });
    fs.writeFileSync(
      path.join(realmDir, 'secureflow-realm.json'),
      JSON.stringify(demoRealm, null, 2),
      { encoding: 'utf8', mode: 0o644 },
    );

    const ephemeral = {
      ownerDb: generateEphemeralNonce('own'),
      appDb: generateEphemeralNonce('app'),
      kcBootstrap: generateEphemeralNonce('kca'),
      oidcBff: generateEphemeralNonce('bff'),
      kcAdminAccount: generateEphemeralNonce('usr'),
      kcAnalystAccount: generateEphemeralNonce('anl'),
      kcDevAccount: generateEphemeralNonce('dev'),
    };

    composeVars = {
      DEMO_HTTPS_PORT: httpsPort,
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
      DEMO_KC_HOSTNAME: authOrigin,
      DEMO_CORS_ORIGIN: appOrigin,
      DEMO_OIDC_ISSUER_URL: `${authOrigin}/realms/secureflow`,
      DEMO_OIDC_REDIRECT_URI: `${appOrigin}/api/v1/auth/callback`,
      DEMO_OIDC_ALLOWED_REDIRECT_URIS: `${appOrigin}/api/v1/auth/callback`,
      DEMO_OIDC_POST_LOGOUT_REDIRECT_URI: `${appOrigin}/login`,
      DEMO_OIDC_ALLOWED_POST_LOGOUT_REDIRECT_URIS: `${appOrigin}/login`,
      DEMO_MCP_RESOURCE_URL: mcpResourceUrl,
      DEMO_MCP_EXPECTED_AUDIENCES: mcpResourceUrl,
      DEMO_REALM_IMPORT_DIR: toDockerMountPath(realmDir),
      DEMO_TLS_CA_DIR: toDockerMountPath(tlsPaths.caDir),
      DEMO_TLS_PROXY_DIR: toDockerMountPath(tlsPaths.proxyDir),
    };

    fs.writeFileSync(RUNTIME_ENV_FILE, JSON.stringify(composeVars, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
    fs.chmodSync(RUNTIME_ENV_FILE, 0o600);

    fs.writeFileSync(
      accessFile,
      JSON.stringify(
        {
          browserUrl: appOrigin,
          oidcIssuerUrl: `${authOrigin}/realms/secureflow`,
          mcpResourceUrl,
          caCertificatePath: tlsPaths.caCertPath,
          caFingerprint256: tlsPaths.caFingerprint256,
          syntheticAccounts: {
            analyst: {
              username: 'analyst@secureflow.example',
              ephemeralCredential: ephemeral.kcAnalystAccount,
            },
            developer: {
              username: 'dev@secureflow.example',
              ephemeralCredential: ephemeral.kcDevAccount,
            },
            admin: {
              username: 'admin@secureflow.example',
              ephemeralCredential: ephemeral.kcAdminAccount,
            },
          },
        },
        null,
        2,
      ),
      { encoding: 'utf8', mode: 0o600 },
    );
    fs.chmodSync(accessFile, 0o600);
  } else {
    httpsPort = composeVars.DEMO_HTTPS_PORT;
    appOrigin = `https://app.secureflow.localhost:${httpsPort}`;
    authOrigin = `https://auth.secureflow.localhost:${httpsPort}`;
    mcpResourceUrl = `https://mcp.secureflow.localhost:${httpsPort}/mcp`;
    if (fs.existsSync(accessFile)) {
      try {
        const access = JSON.parse(fs.readFileSync(accessFile, 'utf8'));
        caFingerprint256 = String(access.caFingerprint256 ?? '');
      } catch {
        // non-fatal
      }
    }
  }

  const composeEnv = { ...process.env, ...composeVars };

  try {
    runDocker(
      ['compose', '-p', DEMO_PROJECT, '-f', DEMO_COMPOSE_FILE, 'up', '-d', '--build'],
      { env: composeEnv },
    );

    await waitForDemoStackHealthy();
    await waitForHttpsReadiness({ httpsPort, caCertPath });
  } catch (err) {
    if (freshStart) {
      console.error(
        '[demo:up] Fresh startup failed; performing fail-closed cleanup of secureflow-demo resources only.',
      );
      try {
        stopDemoStack({ silent: true });
      } catch (cleanupErr) {
        console.error(
          '[demo:up] Fail-closed cleanup warning:',
          cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr),
        );
      }
    }
    throw err;
  }

  console.log('\n=== SecureFlow Isolated HTTPS Demo Ready ===');
  console.log(`Browser URL:          ${appOrigin}`);
  console.log(`OIDC Issuer URL:      ${authOrigin}/realms/secureflow`);
  console.log(`MCP Resource URL:     ${mcpResourceUrl}`);
  console.log(`Local Root CA Cert:   ${caCertPath}`);
  if (caFingerprint256) {
    console.log(`CA SHA-256:           ${caFingerprint256}`);
  }
  console.log(`Synthetic Logins:     ${accessFile} (gitignored, 0600)`);
  console.log(
    'System Trust Store:   UNCHANGED (see docs/guides/https-demo-runbook.md for optional manual user trust)',
  );
}

function stopDemoStack({ silent = false } = {}) {
  runDocker(
    [
      'compose',
      '-p',
      DEMO_PROJECT,
      '-f',
      DEMO_COMPOSE_FILE,
      'down',
      '-v',
      '--remove-orphans',
      '--timeout',
      SHUTDOWN_TIMEOUT_SECONDS,
    ],
    { env: buildTeardownPlaceholderEnv(), timeout: 90_000 },
  );
  fs.rmSync(RUNTIME_DIR, { recursive: true, force: true });

  const remaining = listDemoResources();
  if (
    remaining.containers.length > 0 ||
    remaining.networks.length > 0 ||
    remaining.volumes.length > 0
  ) {
    throw new Error(
      `Leftover ${DEMO_PROJECT} Docker resources detected after teardown: ${JSON.stringify(remaining)}`,
    );
  }
  if (!silent) {
    console.log('=== SecureFlow Isolated HTTPS Demo Torn Down Cleanly (zero leftovers) ===');
  }
}

async function healthDemoStack() {
  const savedEnv = loadExistingRuntimeEnvIfConsistent();
  if (!savedEnv) {
    throw new Error(
      'Demo runtime state is missing or incomplete. Start the demo stack first with `pnpm run demo:up`.',
    );
  }

  const initInfo = inspectContainer('secureflow-demo-db-init');
  if (initInfo?.State?.Status !== 'exited' || initInfo?.State?.ExitCode !== 0) {
    throw new Error(
      `secureflow-demo-db-init did not complete cleanly (${initInfo?.State?.Status}:${initInfo?.State?.ExitCode})`,
    );
  }

  const containerStates = [];
  for (const name of REQUIRED_HEALTHY_CONTAINERS) {
    const info = inspectContainer(name);
    const status = info?.State?.Status ?? 'missing';
    const health = info?.State?.Health?.Status ?? 'unknown';
    containerStates.push({ name, status, health });
    if (status !== 'running' || health !== 'healthy') {
      throw new Error(`Container ${name} is not healthy (${status}/${health})`);
    }
  }

  const caCertPath = path.join(RUNTIME_DIR, 'tls', 'ca', 'ca.crt');
  const httpsChecks = await verifyHttpsReadiness({
    httpsPort: savedEnv.DEMO_HTTPS_PORT,
    caCertPath,
  });

  console.log('=== SecureFlow Isolated HTTPS Demo Health Verified ===');
  for (const c of containerStates) {
    console.log(`  container ${c.name}: ${c.status} (${c.health})`);
  }
  for (const h of httpsChecks) {
    console.log(`  https     ${h.name}: HTTP ${h.statusCode}`);
  }
}

function statusDemoStack() {
  runDocker(['ps', '-a', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`]);
}

async function main() {
  const action = (process.argv[2] ?? '').trim().toLowerCase();
  if (action === 'up') {
    await startDemoStack();
    return;
  }
  if (action === 'down') {
    stopDemoStack();
    return;
  }
  if (action === 'health') {
    await healthDemoStack();
    return;
  }
  if (action === 'status') {
    statusDemoStack();
    return;
  }
  throw new Error('Usage: node scripts/demo-stack.mjs <up|down|health|status>');
}

main().catch((err) => {
  console.error(`Demo stack command failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
