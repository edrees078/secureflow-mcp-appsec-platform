/**
 * SecureFlow — Local HTTPS Demo Stack Lifecycle Manager (Checkpoint 8B.2)
 *
 * Manages the isolated `secureflow-demo` HTTPS Docker Compose stack without
 * touching developer `compose.yaml` (`secureflow-postgres`, `secureflow-keycloak`),
 * without hardcoding secrets in Git, and without installing system-wide certificates.
 *
 * Usage:
 *   pnpm run demo:up      (builds images, generates local `.runtime/` TLS & secrets, boots stack)
 *   pnpm run demo:status  (prints running `secureflow-demo` container status)
 *   pnpm run demo:down    (tears down `secureflow-demo` volumes/networks and scrubs `.runtime/`)
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDemoRealmConfig } from '../infra/demo/demo-db-safety.mjs';
import { writeDemoTlsDirectory } from '../infra/demo/generate-demo-tls.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const DEMO_COMPOSE_FILE = path.join(REPO_ROOT, 'infra/demo/compose.demo.yaml');
const REALM_TEMPLATE_FILE = path.join(REPO_ROOT, 'infra/keycloak/secureflow-realm.json');
const RUNTIME_DIR = path.join(REPO_ROOT, 'infra/demo/.runtime');
const DEMO_PROJECT = 'secureflow-demo';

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
  const raw = runDocker(['inspect', name], { stdio: 'pipe' });
  return JSON.parse(raw)[0];
}

async function waitForDemoStackHealthy(timeoutMs = 150_000) {
  const deadline = Date.now() + timeoutMs;
  let lastState = 'starting';
  const requiredHealthy = [
    'secureflow-demo-postgres',
    'secureflow-demo-keycloak',
    'secureflow-demo-api',
    'secureflow-demo-mcp',
    'secureflow-demo-web',
    'secureflow-demo-proxy',
  ];

  while (Date.now() < deadline) {
    try {
      const initInfo = inspectContainer('secureflow-demo-db-init');
      if (initInfo?.State?.Status !== 'exited' || initInfo?.State?.ExitCode !== 0) {
        lastState = `db-init=${initInfo?.State?.Status}:${initInfo?.State?.ExitCode}`;
      } else {
        let allHealthy = true;
        for (const container of requiredHealthy) {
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

async function startDemoStack() {
  const httpsPort = process.env['DEMO_HTTPS_PORT']?.trim() || '8443';
  const appOrigin = `https://app.secureflow.localhost:${httpsPort}`;
  const authOrigin = `https://auth.secureflow.localhost:${httpsPort}`;
  const mcpResourceUrl = `https://mcp.secureflow.localhost:${httpsPort}/mcp`;

  fs.mkdirSync(RUNTIME_DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(RUNTIME_DIR, 0o700);

  const tlsDir = path.join(RUNTIME_DIR, 'tls');
  const realmDir = path.join(RUNTIME_DIR, 'realm');
  fs.mkdirSync(realmDir, { recursive: true, mode: 0o755 });

  const tlsPaths = writeDemoTlsDirectory(tlsDir);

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

  const composeEnv = {
    ...process.env,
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

  const accessFile = path.join(RUNTIME_DIR, 'demo-access.json');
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
          analyst: { username: 'analyst@secureflow.example', ephemeralCredential: ephemeral.kcAnalystAccount },
          developer: { username: 'dev@secureflow.example', ephemeralCredential: ephemeral.kcDevAccount },
          admin: { username: 'admin@secureflow.example', ephemeralCredential: ephemeral.kcAdminAccount },
        },
      },
      null,
      2,
    ),
    { encoding: 'utf8', mode: 0o600 },
  );

  runDocker(
    ['compose', '-p', DEMO_PROJECT, '-f', DEMO_COMPOSE_FILE, 'up', '-d', '--build'],
    { env: composeEnv },
  );

  await waitForDemoStackHealthy();

  console.log('\n=== SecureFlow Isolated HTTPS Demo Ready ===');
  console.log(`Browser URL:          ${appOrigin}`);
  console.log(`OIDC Issuer URL:      ${authOrigin}/realms/secureflow`);
  console.log(`MCP Resource URL:     ${mcpResourceUrl}`);
  console.log(`Local Root CA Cert:   ${tlsPaths.caCertPath}`);
  console.log(`CA SHA-256:           ${tlsPaths.caFingerprint256}`);
  console.log(`Synthetic Logins:     ${accessFile} (gitignored, 0600)`);
  console.log('System Trust Store:   UNCHANGED (see docs/guides/https-demo-runbook.md for optional manual user trust)');
}

function stopDemoStack() {
  runDocker(
    ['compose', '-p', DEMO_PROJECT, '-f', DEMO_COMPOSE_FILE, 'down', '-v', '--remove-orphans'],
    { env: buildTeardownPlaceholderEnv() },
  );
  fs.rmSync(RUNTIME_DIR, { recursive: true, force: true });

  const leftContainers = runDocker(
    ['ps', '-a', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`, '-q'],
    { stdio: 'pipe' },
  ).trim();
  const leftNetworks = runDocker(
    ['network', 'ls', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`, '-q'],
    { stdio: 'pipe' },
  ).trim();
  const leftVolumes = runDocker(
    ['volume', 'ls', '--filter', `label=com.docker.compose.project=${DEMO_PROJECT}`, '-q'],
    { stdio: 'pipe' },
  ).trim();

  if (leftContainers || leftNetworks || leftVolumes) {
    throw new Error(`Leftover ${DEMO_PROJECT} Docker resources detected after teardown`);
  }
  console.log('=== SecureFlow Isolated HTTPS Demo Torn Down Cleanly (zero leftovers) ===');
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
  if (action === 'status') {
    statusDemoStack();
    return;
  }
  throw new Error("Usage: node scripts/demo-stack.mjs <up|down|status>");
}

main().catch((err) => {
  console.error(`Demo stack command failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
