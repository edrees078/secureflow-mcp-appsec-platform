/**
 * SecureFlow — Isolated Demo Infrastructure Safety & Synthetic Fixture Definitions (8B.1)
 *
 * Enforces strict database/role isolation so the disposable demo stack (`secureflow-demo`)
 * can never target developer `secureflow_dev`, canonical `secureflow_test`, host port 5432,
 * or developer port 5433, and ensures privileged schema migration ownership remains strictly
 * separated from the restricted `secureflow_app` runtime role.
 */

export const FORBIDDEN_DEMO_DATABASE_NAMES = new Set([
  'secureflow_dev',
  'secureflow_test',
  'postgres',
  'template0',
  'template1',
]);

export const FORBIDDEN_DEMO_HOST_PORTS = new Set([5432, 5433]);

const PG_IDENTIFIER_REGEX = /^[a-z][a-z0-9_]{1,62}$/;

/**
 * Deterministic synthetic UUIDs used exclusively for disposable demo data seeding
 * and Keycloak realm import alignment (zero real users, credentials, or vulnerabilities).
 */
export const DEMO_SYNTHETIC_IDS = Object.freeze({
  adminUserId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01',
  analystUserId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa02',
  developerUserId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa03',
  foreignAnalystUserId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa04',
  alphaProjectId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01',
  betaProjectId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb02',
  alphaFindingId: 'cccccccc-cccc-4ccc-8ccc-cccccccccc01',
  betaFindingId: 'cccccccc-cccc-4ccc-8ccc-cccccccccc02',
  alphaTaskId: 'dddddddd-dddd-4ddd-8ddd-dddddddddd01',
});

/**
 * Validates that the privileged demo migration target URL points exclusively to an isolated
 * demo database (never `secureflow_dev` or `secureflow_test`, and never loopback 5432/5433)
 * and that the runtime application role (`secureflow_app`) is distinct from the owner role.
 */
export function validateDemoDatabaseInitConfig({
  adminDatabaseUrl,
  appRoleName = 'secureflow_app',
  appPassword,
}) {
  if (typeof adminDatabaseUrl !== 'string' || adminDatabaseUrl.trim().length === 0) {
    throw new Error('DEMO SAFETY REFUSAL: ADMIN_DATABASE_URL is required.');
  }

  let parsed;
  try {
    parsed = new URL(adminDatabaseUrl);
  } catch {
    throw new Error('DEMO SAFETY REFUSAL: ADMIN_DATABASE_URL is not a valid PostgreSQL URL.');
  }

  if (parsed.protocol !== 'postgresql:' && parsed.protocol !== 'postgres:') {
    throw new Error('DEMO SAFETY REFUSAL: ADMIN_DATABASE_URL must use postgresql:// protocol.');
  }

  const dbName = decodeURIComponent(parsed.pathname.replace(/^\//, '').trim());
  if (!dbName || FORBIDDEN_DEMO_DATABASE_NAMES.has(dbName.toLowerCase())) {
    throw new Error(
      `DEMO SAFETY REFUSAL: Demo initializer is forbidden from targeting database '${dbName || '<empty>'}'.`,
    );
  }

  const host = parsed.hostname.toLowerCase();
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : 5432;
  const isHostLoopback =
    host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (isHostLoopback && FORBIDDEN_DEMO_HOST_PORTS.has(port)) {
    throw new Error(
      `DEMO SAFETY REFUSAL: Demo initializer refuses loopback port ${port} reserved for host/developer PostgreSQL.`,
    );
  }

  const ownerRole = decodeURIComponent(parsed.username || '').trim();
  if (!ownerRole || !PG_IDENTIFIER_REGEX.test(ownerRole)) {
    throw new Error('DEMO SAFETY REFUSAL: ADMIN_DATABASE_URL must specify a valid owner role.');
  }

  if (typeof appRoleName !== 'string' || !PG_IDENTIFIER_REGEX.test(appRoleName)) {
    throw new Error(`DEMO SAFETY REFUSAL: Invalid runtime role identifier '${String(appRoleName)}'.`);
  }

  if (ownerRole === appRoleName) {
    throw new Error(
      'DEMO SAFETY REFUSAL: Runtime role must be distinct from the privileged migration owner role.',
    );
  }

  if (typeof appPassword !== 'string' || appPassword.length < 16) {
    throw new Error(
      'DEMO SAFETY REFUSAL: APP_DB_PASSWORD must be an ephemeral runtime secret of at least 16 characters.',
    );
  }

  return {
    database: dbName,
    host,
    port,
    ownerRole,
    appRoleName,
  };
}

/**
 * Derives an isolated Keycloak realm import configuration from `infra/keycloak/secureflow-realm.json`
 * without duplicating static realm JSON in source control or hardcoding secrets.
 */
export function buildDemoRealmConfig(
  baseRealmTemplate,
  {
    apiPublicOrigin = 'https://app.secureflow.localhost:8443',
    webPublicOrigin = 'https://app.secureflow.localhost:8443',
    mcpResourceUrl = 'https://mcp.secureflow.localhost:8443/mcp',
    extraWebOrigins = [],
  } = {},
) {
  const realm = structuredClone(baseRealmTemplate);

  const origins = Array.from(new Set([webPublicOrigin, apiPublicOrigin, ...extraWebOrigins]));
  for (const candidateOrigin of origins) {
    if (candidateOrigin.includes('*')) {
      throw new Error(`Wildcard origin '${candidateOrigin}' is forbidden in demo realm configuration`);
    }
  }
  if (mcpResourceUrl.includes('*')) {
    throw new Error('Wildcard MCP resource URL is forbidden in demo realm configuration');
  }

  const allHttps =
    origins.every((o) => new URL(o).protocol === 'https:') &&
    new URL(mcpResourceUrl).protocol === 'https:';
  realm.sslRequired = allHttps ? 'all' : 'external';

  const mcpScope = (realm.clientScopes ?? []).find((s) => s.name === 'mcp:tools:read');
  if (!mcpScope) {
    throw new Error('Expected mcp:tools:read clientScope in base realm template');
  }
  for (const mapper of mcpScope.protocolMappers ?? []) {
    if (mapper.name === 'mcp-resource-uri-audience' && mapper.config) {
      mapper.config['included.custom.audience'] = mcpResourceUrl;
    }
  }

  const bffClient = (realm.clients ?? []).find((c) => c.clientId === 'secureflow-bff');
  if (!bffClient) {
    throw new Error('Expected secureflow-bff client in base realm template');
  }
  bffClient.redirectUris = origins.map((o) => `${o}/api/v1/auth/callback`);
  bffClient.webOrigins = origins;
  bffClient.attributes = {
    ...(bffClient.attributes ?? {}),
    'post.logout.redirect.uris': origins.map((o) => `${o}/login`).join('##'),
  };

  const mcpClient = (realm.clients ?? []).find((c) => c.clientId === 'secureflow-mcp-client');
  if (!mcpClient) {
    throw new Error('Expected secureflow-mcp-client in base realm template');
  }
  const mcpOrigin = new URL(mcpResourceUrl).origin;
  mcpClient.redirectUris = Array.from(
    new Set([`${mcpOrigin}/oauth/callback`, 'http://127.0.0.1:6274/oauth/callback']),
  );
  mcpClient.webOrigins = Array.from(new Set([mcpOrigin, 'http://127.0.0.1:6274']));

  // Bind deterministic synthetic subject UUIDs so one-shot demo DB seeding aligns with OIDC `sub`
  // without requiring any post-login privileged database connection.
  const userIdByEmail = new Map([
    ['admin@secureflow.example', DEMO_SYNTHETIC_IDS.adminUserId],
    ['analyst@secureflow.example', DEMO_SYNTHETIC_IDS.analystUserId],
    ['dev@secureflow.example', DEMO_SYNTHETIC_IDS.developerUserId],
  ]);
  for (const user of realm.users ?? []) {
    const deterministicId = userIdByEmail.get(String(user.email ?? '').toLowerCase());
    if (deterministicId) {
      user.id = deterministicId;
    }
  }

  return realm;
}
