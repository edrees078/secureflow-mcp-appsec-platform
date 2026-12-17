/**
 * SecureFlow — Runtime Docker Infrastructure & Service Endpoint Smoke Test (P7-01)
 *
 * Performs genuine runtime verification against the running Docker Compose infrastructure
 * (`secureflow-postgres` and `secureflow-keycloak`) and compiled Node.js service entrypoints:
 *   1. Verifies Docker containers `secureflow-postgres` (PostgreSQL 17 Alpine) and
 *      `secureflow-keycloak` (Keycloak 26.8.2) are running, healthy, and bound exclusively
 *      to `127.0.0.1` loopback interfaces (never `0.0.0.0` or `::`).
 *   2. Executes the existing `pnpm run db:smoke` script to verify authenticated PostgreSQL 17
 *      connectivity against `secureflow_dev` on port 5433.
 *   3. Verifies `secureflow_test` connectivity and confirms all 3 Prisma migrations are applied.
 *   4. Verifies Keycloak 26.8.2 realm readiness (`/.well-known/openid-configuration` & JWKS keys).
 *   5. Starts compiled `@secureflow/api` (`apps/api/dist/server.js`) and `@secureflow/mcp-server`
 *      (`apps/mcp-server/dist/server.js`) as temporary Node.js processes on ephemeral loopback
 *      ports, probes `/health/ready` (200), `/api/v1/projects` (fail-closed 401),
 *      `/.well-known/oauth-protected-resource/mcp` (200), and `/mcp` (fail-closed 401 with
 *      RFC 9728 `WWW-Authenticate` challenge), and terminates both processes cleanly.
 *
 * Architectural Note:
 *   `compose.yaml` defines infrastructure containers (`postgres` and `keycloak`) only;
 *   `@secureflow/api` and `@secureflow/mcp-server` are verified as Node.js 24 host processes
 *   connected to those live containers (not as application containers).
 *   Never logs credentials, secrets, or connection strings.
 */

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const requireDomain = createRequire(path.join(REPO_ROOT, 'packages/domain/package.json'));
const dotenv = requireDomain('dotenv');
const pg = requireDomain('pg');

dotenv.config({ path: path.join(REPO_ROOT, '.env') });

function assertSmoke(condition, message) {
  if (!condition) {
    throw new Error(`SMOKE CHECK FAILED: ${message}`);
  }
}

async function allocateEphemeralLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr !== null ? addr.port : 0;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

function inspectDockerContainer(containerName) {
  const raw = execFileSync('docker', ['inspect', containerName], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 15_000,
  });
  const parsed = JSON.parse(raw);
  assertSmoke(Array.isArray(parsed) && parsed.length === 1, `Container ${containerName} not found`);
  const info = parsed[0];
  const state = info?.State?.Status;
  const health = info?.State?.Health?.Status;
  assertSmoke(
    state === 'running',
    `Container ${containerName} expected state 'running', got '${String(state)}'`,
  );
  assertSmoke(
    health === 'healthy',
    `Container ${containerName} expected health 'healthy', got '${String(health)}'`,
  );

  const ports = info?.NetworkSettings?.Ports ?? {};
  const bindingsSummary = [];
  for (const [containerPort, hostBindings] of Object.entries(ports)) {
    if (!Array.isArray(hostBindings)) continue;
    for (const b of hostBindings) {
      assertSmoke(
        b.HostIp === '127.0.0.1',
        `Container ${containerName} port ${containerPort} exposed on non-loopback interface '${String(b.HostIp)}'`,
      );
      bindingsSummary.push(`${b.HostIp}:${b.HostPort}->${containerPort}`);
    }
  }
  assertSmoke(
    bindingsSummary.length > 0,
    `Container ${containerName} has no published loopback port bindings`,
  );

  return {
    name: containerName,
    image: info?.Config?.Image,
    state,
    health,
    bindings: bindingsSummary,
  };
}

async function waitForHttpStatus(url, options, expectedStatus, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'no response';
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, options);
      if (res.status === expectedStatus) {
        return res;
      }
      lastError = `HTTP ${res.status}`;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url} to return HTTP ${expectedStatus} (last: ${lastError})`);
}

async function stopChildProcess(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) {
    return;
  }
  await new Promise((resolve) => {
    const killTimer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore if already exited
      }
    }, 5_000);
    child.once('exit', () => {
      clearTimeout(killTimer);
      resolve();
    });
    child.kill('SIGTERM');
  });
}

async function main() {
  console.log('=== SecureFlow Runtime Docker Infrastructure & Service Smoke Test ===');
  console.log(
    'Note: Verifying Docker Compose infrastructure containers (postgres, keycloak) and compiled Node.js 24 host services (@secureflow/api, @secureflow/mcp-server).',
  );

  // 1. Inspect running Docker infrastructure containers & loopback network isolation
  const pgContainer = inspectDockerContainer('secureflow-postgres');
  const kcContainer = inspectDockerContainer('secureflow-keycloak');
  console.log(
    `✅ PASS: Docker container ${pgContainer.name} (${pgContainer.image}) is ${pgContainer.state}/${pgContainer.health} [${pgContainer.bindings.join(', ')}]`,
  );
  console.log(
    `✅ PASS: Docker container ${kcContainer.name} (${kcContainer.image}) is ${kcContainer.state}/${kcContainer.health} [${kcContainer.bindings.join(', ')}]`,
  );

  // 2. Execute existing project PostgreSQL smoke script (`packages/domain/src/db/smoke-check.ts`)
  const tsxCli = createRequire(path.join(REPO_ROOT, 'package.json')).resolve('tsx/cli');
  execFileSync(process.execPath, [tsxCli, 'packages/domain/src/db/smoke-check.ts'], {
    cwd: REPO_ROOT,
    stdio: 'inherit',
    timeout: 15_000,
  });
  console.log('✅ PASS: Authenticated PostgreSQL 17 connectivity verified on secureflow_dev (db:smoke)');

  // 3. Verify `secureflow_test` connectivity and applied Prisma migrations
  const testDbUrl = process.env['TEST_DATABASE_URL'];
  assertSmoke(
    typeof testDbUrl === 'string' && testDbUrl.includes('/secureflow_test'),
    'TEST_DATABASE_URL targeting secureflow_test is required for smoke verification',
  );

  const testPgClient = new pg.Client({
    connectionString: testDbUrl,
    connectionTimeoutMillis: 5_000,
  });
  await testPgClient.connect();
  try {
    const migRes = await testPgClient.query(
      `SELECT migration_name
       FROM public._prisma_migrations
       WHERE finished_at IS NOT NULL AND rolled_back_at IS NULL
       ORDER BY started_at ASC;`,
    );
    assertSmoke(
      migRes.rows.length === 3,
      `Expected 3 applied Prisma migrations in secureflow_test, found ${migRes.rows.length}`,
    );
    console.log(
      `✅ PASS: secureflow_test verified with ${migRes.rows.length} applied Prisma migrations`,
    );
  } finally {
    await testPgClient.end();
  }

  // 4. Verify Keycloak 26.8.2 OIDC discovery & JWKS endpoints
  const issuerUrl = (
    process.env['OIDC_ISSUER_URL'] || 'http://127.0.0.1:8080/realms/secureflow'
  ).replace(/\/$/, '');
  const oidcRes = await waitForHttpStatus(
    `${issuerUrl}/.well-known/openid-configuration`,
    { method: 'GET' },
    200,
    15_000,
  );
  const oidcDoc = await oidcRes.json();
  assertSmoke(oidcDoc.issuer === issuerUrl, `Unexpected Keycloak issuer: ${String(oidcDoc.issuer)}`);
  assertSmoke(
    Array.isArray(oidcDoc.code_challenge_methods_supported) &&
      oidcDoc.code_challenge_methods_supported.includes('S256'),
    'Keycloak realm does not advertise PKCE S256 support',
  );

  const jwksRes = await waitForHttpStatus(oidcDoc.jwks_uri, { method: 'GET' }, 200, 10_000);
  const jwksDoc = await jwksRes.json();
  assertSmoke(
    Array.isArray(jwksDoc.keys) && jwksDoc.keys.length > 0,
    'Keycloak JWKS endpoint returned zero signing keys',
  );
  console.log(
    `✅ PASS: Keycloak 26.8.2 realm '${issuerUrl}' OIDC discovery & JWKS (${jwksDoc.keys.length} keys) ready`,
  );

  // 5. Verify compiled @secureflow/api and @secureflow/mcp-server runtime entrypoints against live infra
  const apiEntrypoint = path.join(REPO_ROOT, 'apps/api/dist/server.js');
  const mcpEntrypoint = path.join(REPO_ROOT, 'apps/mcp-server/dist/server.js');
  assertSmoke(
    fs.existsSync(apiEntrypoint) && fs.existsSync(mcpEntrypoint),
    'Compiled dist/server.js artifacts missing; run `pnpm run build` before `pnpm run smoke:docker`',
  );

  const [apiPort, mcpPort] = await Promise.all([
    allocateEphemeralLoopbackPort(),
    allocateEphemeralLoopbackPort(),
  ]);

  let apiChild;
  let mcpChild;
  const runtimeDatabaseUrl = process.env['APP_DATABASE_URL'] || process.env['DATABASE_URL'];
  if (process.env['APP_DATABASE_URL']) {
    const appPg = new pg.Client({
      connectionString: process.env['APP_DATABASE_URL'],
      connectionTimeoutMillis: 10_000,
    });
    await appPg.connect();
    try {
      const roleCheck = await appPg.query(
        'SELECT current_user, r.rolsuper FROM pg_roles r WHERE r.rolname = current_user',
      );
      const row = roleCheck.rows[0];
      assertSmoke(
        row && row.rolsuper === false,
        `APP_DATABASE_URL must connect as a non-superuser role, got ${JSON.stringify(row)}`,
      );
    } finally {
      await appPg.end();
    }
  }
  try {
    apiChild = spawn(process.execPath, [apiEntrypoint], {
      cwd: path.join(REPO_ROOT, 'apps/api'),
      env: {
        ...process.env,
        ...(runtimeDatabaseUrl ? { DATABASE_URL: runtimeDatabaseUrl } : {}),
        NODE_ENV: 'development',
        PORT: String(apiPort),
        AUTH_ENABLED: 'true',
        OIDC_ISSUER_URL: issuerUrl,
        OIDC_ALLOW_INSECURE_HTTP: 'true',
        CORS_ORIGIN: 'http://127.0.0.1:5173',
        LOG_LEVEL: 'warn',
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });

    const mcpResourceUrl = `http://127.0.0.1:${mcpPort}/mcp`;
    mcpChild = spawn(process.execPath, [mcpEntrypoint], {
      cwd: path.join(REPO_ROOT, 'apps/mcp-server'),
      env: {
        ...process.env,
        ...(runtimeDatabaseUrl ? { DATABASE_URL: runtimeDatabaseUrl } : {}),
        NODE_ENV: 'development',
        MCP_HOST: '127.0.0.1',
        MCP_PORT: String(mcpPort),
        MCP_RESOURCE_URL: mcpResourceUrl,
        MCP_EXPECTED_AUDIENCES: mcpResourceUrl,
        OIDC_ISSUER_URL: issuerUrl,
        OIDC_ALLOW_INSECURE_HTTP: 'true',
        LOG_LEVEL: 'warn',
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });

    const apiReadyRes = await waitForHttpStatus(
      `http://127.0.0.1:${apiPort}/health/ready`,
      { method: 'GET' },
      200,
      15_000,
    );
    const apiReadyBody = await apiReadyRes.json();
    assertSmoke(
      apiReadyBody.status === 'ready' && apiReadyBody.service === 'secureflow-api',
      'Unexpected /health/ready response payload from @secureflow/api',
    );

    const apiProtectedRes = await fetch(`http://127.0.0.1:${apiPort}/api/v1/projects`, {
      method: 'GET',
    });
    assertSmoke(
      apiProtectedRes.status === 401,
      `Expected unauthenticated /api/v1/projects to return 401, got ${apiProtectedRes.status}`,
    );
    console.log(
      `✅ PASS: @secureflow/api runtime verified (/health/ready -> 200, unauthenticated /api/v1/projects -> 401)`,
    );

    const mcpPrmRes = await waitForHttpStatus(
      `http://127.0.0.1:${mcpPort}/.well-known/oauth-protected-resource/mcp`,
      { method: 'GET' },
      200,
      15_000,
    );
    const mcpPrmBody = await mcpPrmRes.json();
    assertSmoke(
      mcpPrmBody.resource === mcpResourceUrl &&
        Array.isArray(mcpPrmBody.authorization_servers) &&
        mcpPrmBody.authorization_servers.includes(issuerUrl),
      'Unexpected RFC 9728 Protected Resource Metadata from @secureflow/mcp-server',
    );

    const mcpProtectedRes = await fetch(mcpResourceUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    const wwwAuth = mcpProtectedRes.headers.get('www-authenticate') || '';
    assertSmoke(
      mcpProtectedRes.status === 401 && wwwAuth.includes('resource_metadata='),
      `Expected unauthenticated POST /mcp to return 401 + WWW-Authenticate, got ${mcpProtectedRes.status}`,
    );
    console.log(
      `✅ PASS: @secureflow/mcp-server runtime verified (RFC 9728 PRM -> 200, unauthenticated /mcp -> 401 + WWW-Authenticate)`,
    );
  } finally {
    await Promise.all([stopChildProcess(apiChild), stopChildProcess(mcpChild)]);
  }

  console.log('=====================================================================');
  console.log('Summary: All runtime Docker infrastructure & service smoke checks PASSED!');
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`❌ Runtime Docker smoke test failed: ${msg}`);
  process.exit(1);
});
