import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import { decodeJwt } from 'jose';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import {
  ActorContext,
  computePkceS256Challenge,
  createDomainServices,
  generateOpaqueToken,
  type DomainServices,
} from '@secureflow/domain';
import {
  createTestDatabaseClient,
  validateTestDatabaseUrl,
  type TestDatabaseClient,
} from '@secureflow/domain/testing';
import {
  loadMcpConfig,
  startMcpServer,
  type McpAuthenticatedSessionContext,
  type RunningMcpServer,
} from '../../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../../../../.env') });
dotenv.config({ path: path.resolve(__dirname, '../../../.env') });

function requireEnvVar(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(
      `Required environment variable '${name}' must be set in gitignored local .env for MCP Keycloak integration tests`,
    );
  }
  return value;
}

const KEYCLOAK_BASE_URL = 'http://127.0.0.1:8080';
const KEYCLOAK_ISSUER =
  process.env['OIDC_ISSUER_URL']?.trim() || `${KEYCLOAK_BASE_URL}/realms/secureflow`;
const KEYCLOAK_ADMIN_USER = requireEnvVar('KEYCLOAK_ADMIN_USER');
const KEYCLOAK_ADMIN_PASSWORD = requireEnvVar('KEYCLOAK_ADMIN_PASSWORD');
const BFF_CLIENT_ID = process.env['OIDC_CLIENT_ID']?.trim() || 'secureflow-bff';
const BFF_CLIENT_SECRET = requireEnvVar('OIDC_CLIENT_SECRET');
const DEV_DEVELOPER_PASSWORD = requireEnvVar('KEYCLOAK_DEV_DEVELOPER_PASSWORD');
const DEV_ANALYST_PASSWORD = requireEnvVar('KEYCLOAK_DEV_ANALYST_PASSWORD');

const MCP_CLIENT_ID = 'secureflow-mcp-client';
const MCP_REDIRECT_URI = 'http://127.0.0.1:3001/oauth/callback';
const BFF_REDIRECT_URI = 'http://127.0.0.1:3000/api/v1/auth/callback';
const MCP_CANONICAL_RESOURCE_URL = 'http://127.0.0.1:3001/mcp';
const MCP_READ_SCOPE = 'mcp:tools:read';

function updateCookieJar(jar: Map<string, string>, res: globalThis.Response): void {
  const setCookies = res.headers.getSetCookie
    ? res.headers.getSetCookie()
    : [res.headers.get('set-cookie') as string];
  for (const rawPair of setCookies.filter(Boolean)) {
    const kv = rawPair.split(';')[0] ?? '';
    const eqIdx = kv.indexOf('=');
    if (eqIdx <= 0) continue;
    const name = kv.slice(0, eqIdx).trim();
    const value = kv.slice(eqIdx + 1).trim();
    const lowerRaw = rawPair.toLowerCase();
    if (!value || lowerRaw.includes('max-age=0') || lowerRaw.includes('expires=thu, 01 jan 1970')) {
      jar.delete(name);
    } else {
      jar.set(name, value);
    }
  }
}

function serializeCookieJar(jar: Map<string, string>): string {
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

async function getKeycloakAdminToken(): Promise<string> {
  const tokenRes = await fetch(
    `${KEYCLOAK_BASE_URL}/realms/master/protocol/openid-connect/token`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: KEYCLOAK_ADMIN_USER,
        password: KEYCLOAK_ADMIN_PASSWORD,
      }).toString(),
    },
  );
  if (!tokenRes.ok) {
    throw new Error(`Failed to obtain Keycloak master admin token (HTTP ${tokenRes.status})`);
  }
  const body = (await tokenRes.json()) as { access_token?: string };
  if (!body.access_token) {
    throw new Error('Keycloak master admin token response missing access_token');
  }
  return body.access_token;
}

/**
 * Non-destructively ensures that the `mcp:tools:read` client scope (with RFC 8707 / MCP
 * audience mappers) and `secureflow-mcp-client` public PKCE client exist in the live
 * `secureflow` realm, without resetting or recreating the realm or altering `secureflow-bff`.
 */
async function ensureMcpKeycloakRealmConfiguration(): Promise<{
  readonly scopeId: string;
  readonly mcpClientUuid: string;
  readonly bffClientUntouched: boolean;
}> {
  const adminToken = await getKeycloakAdminToken();
  const authHeaders = {
    Authorization: `Bearer ${adminToken}`,
    'Content-Type': 'application/json',
  };

  // 1. Verify secureflow-bff exists and remains untouched
  const bffSearchRes = await fetch(
    `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients?clientId=${encodeURIComponent(BFF_CLIENT_ID)}`,
    { headers: authHeaders },
  );
  if (!bffSearchRes.ok) {
    throw new Error(`Failed to query secureflow-bff client (HTTP ${bffSearchRes.status})`);
  }
  const bffClients = (await bffSearchRes.json()) as Array<{ id: string; clientId: string }>;
  const bffClientUntouched = bffClients.some((c) => c.clientId === BFF_CLIENT_ID);

  // 2. Ensure clientScope `mcp:tools:read` exists
  const scopesRes = await fetch(
    `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/client-scopes`,
    { headers: authHeaders },
  );
  if (!scopesRes.ok) {
    throw new Error(`Failed to list client scopes (HTTP ${scopesRes.status})`);
  }
  const existingScopes = (await scopesRes.json()) as Array<{ id: string; name: string }>;
  let mcpScope = existingScopes.find((s) => s.name === MCP_READ_SCOPE);

  if (!mcpScope) {
    const createScopeRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/client-scopes`,
      {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          name: MCP_READ_SCOPE,
          description:
            'Least-privilege OAuth 2.1 scope granting read-only access to SecureFlow MCP tools',
          protocol: 'openid-connect',
          attributes: {
            'include.in.token.scope': 'true',
            'display.on.consent.screen': 'true',
            'consent.screen.text': 'Read authorized SecureFlow security findings via MCP',
          },
        }),
      },
    );
    if (!createScopeRes.ok && createScopeRes.status !== 409) {
      throw new Error(`Failed to create ${MCP_READ_SCOPE} client scope (HTTP ${createScopeRes.status})`);
    }
    const refreshedScopesRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/client-scopes`,
      { headers: authHeaders },
    );
    const refreshedScopes = (await refreshedScopesRes.json()) as Array<{ id: string; name: string }>;
    mcpScope = refreshedScopes.find((s) => s.name === MCP_READ_SCOPE);
  }

  if (!mcpScope) {
    throw new Error(`Unable to locate ${MCP_READ_SCOPE} client scope in Keycloak`);
  }

  // 3. Ensure audience and subject (sub) protocol mappers exist on `mcp:tools:read`
  const mappersRes = await fetch(
    `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/client-scopes/${mcpScope.id}/protocol-mappers/models`,
    { headers: authHeaders },
  );
  const existingMappers = (await mappersRes.json()) as Array<{ name: string }>;
  const desiredMappers: Array<{
    readonly name: string;
    readonly protocolMapper: string;
    readonly config: Record<string, string>;
  }> = [
    {
      name: 'mcp-resource-uri-audience',
      protocolMapper: 'oidc-audience-mapper',
      config: {
        'included.custom.audience': MCP_CANONICAL_RESOURCE_URL,
        'id.token.claim': 'false',
        'access.token.claim': 'true',
        'introspection.token.claim': 'true',
      },
    },
    {
      name: 'mcp-logical-audience',
      protocolMapper: 'oidc-audience-mapper',
      config: {
        'included.custom.audience': 'secureflow-mcp',
        'id.token.claim': 'false',
        'access.token.claim': 'true',
        'introspection.token.claim': 'true',
      },
    },
    {
      name: 'mcp-subject-sub',
      protocolMapper: 'oidc-sub-mapper',
      config: {
        'access.token.claim': 'true',
        'introspection.token.claim': 'true',
      },
    },
  ];

  for (const desired of desiredMappers) {
    if (!existingMappers.some((m) => m.name === desired.name)) {
      const addMapperRes = await fetch(
        `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/client-scopes/${mcpScope.id}/protocol-mappers/models`,
        {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({
            name: desired.name,
            protocol: 'openid-connect',
            protocolMapper: desired.protocolMapper,
            consentRequired: false,
            config: desired.config,
          }),
        },
      );
      if (!addMapperRes.ok && addMapperRes.status !== 409) {
        throw new Error(`Failed to add protocol mapper ${desired.name} (HTTP ${addMapperRes.status})`);
      }
    }
  }

  // 4. Ensure `secureflow-mcp-client` public PKCE client exists
  const mcpClientSearchRes = await fetch(
    `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients?clientId=${encodeURIComponent(MCP_CLIENT_ID)}`,
    { headers: authHeaders },
  );
  const existingMcpClients = (await mcpClientSearchRes.json()) as Array<{
    id: string;
    clientId: string;
  }>;
  let mcpClient = existingMcpClients.find((c) => c.clientId === MCP_CLIENT_ID);

  if (!mcpClient) {
    const createClientRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients`,
      {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          clientId: MCP_CLIENT_ID,
          name: 'SecureFlow MCP OAuth 2.1 Client',
          description:
            'Public OAuth 2.1 PKCE client for MCP Inspector, Claude Desktop, and authorized MCP harnesses',
          enabled: true,
          protocol: 'openid-connect',
          publicClient: true,
          bearerOnly: false,
          standardFlowEnabled: true,
          implicitFlowEnabled: false,
          directAccessGrantsEnabled: false,
          serviceAccountsEnabled: false,
          attributes: {
            'pkce.code.challenge.method': 'S256',
          },
          redirectUris: [
            'http://127.0.0.1:6274/oauth/callback',
            'http://localhost:6274/oauth/callback',
            MCP_REDIRECT_URI,
            'http://localhost:3001/oauth/callback',
          ],
          webOrigins: [
            'http://127.0.0.1:6274',
            'http://localhost:6274',
            'http://127.0.0.1:3001',
            'http://localhost:3001',
          ],
          defaultClientScopes: ['basic', 'web-origins', 'acr', 'profile', 'roles', 'email'],
          optionalClientScopes: [MCP_READ_SCOPE, 'offline_access'],
        }),
      },
    );
    if (!createClientRes.ok && createClientRes.status !== 409) {
      throw new Error(`Failed to create ${MCP_CLIENT_ID} (HTTP ${createClientRes.status})`);
    }
    const refreshedClientRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients?clientId=${encodeURIComponent(MCP_CLIENT_ID)}`,
      { headers: authHeaders },
    );
    const refreshedClients = (await refreshedClientRes.json()) as Array<{
      id: string;
      clientId: string;
    }>;
    mcpClient = refreshedClients.find((c) => c.clientId === MCP_CLIENT_ID);
  }

  if (!mcpClient) {
    throw new Error(`Unable to locate ${MCP_CLIENT_ID} in Keycloak`);
  }

  // Ensure `basic` scope (which carries oidc-sub-mapper in Keycloak 26.x) is in defaultClientScopes
  const basicScope = existingScopes.find((s) => s.name === 'basic');
  if (basicScope) {
    const defScopesRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients/${mcpClient.id}/default-client-scopes`,
      { headers: authHeaders },
    );
    const defScopes = (await defScopesRes.json()) as Array<{ id: string; name: string }>;
    if (!defScopes.some((s) => s.id === basicScope.id || s.name === 'basic')) {
      await fetch(
        `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients/${mcpClient.id}/default-client-scopes/${basicScope.id}`,
        { method: 'PUT', headers: authHeaders },
      );
    }
  }

  // Ensure `mcp:tools:read` is attached as an optional client scope on `secureflow-mcp-client`
  const optScopesRes = await fetch(
    `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients/${mcpClient.id}/optional-client-scopes`,
    { headers: authHeaders },
  );
  const optScopes = (await optScopesRes.json()) as Array<{ id: string; name: string }>;
  if (!optScopes.some((s) => s.id === mcpScope.id || s.name === MCP_READ_SCOPE)) {
    const attachScopeRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients/${mcpClient.id}/optional-client-scopes/${mcpScope.id}`,
      {
        method: 'PUT',
        headers: authHeaders,
      },
    );
    if (!attachScopeRes.ok && attachScopeRes.status !== 204) {
      throw new Error(
        `Failed to attach ${MCP_READ_SCOPE} optional scope to ${MCP_CLIENT_ID} (HTTP ${attachScopeRes.status})`,
      );
    }
  }

  return {
    scopeId: mcpScope.id,
    mcpClientUuid: mcpClient.id,
    bffClientUntouched,
  };
}

/**
 * Performs a real OAuth 2.1 Authorization Code + PKCE (`S256`) flow against Keycloak 26.8.2
 * and exchanges the authorization code for real Keycloak-signed tokens.
 */
async function performKeycloakPkceTokenExchange(options: {
  readonly clientId: string;
  readonly clientSecret?: string | undefined;
  readonly redirectUri: string;
  readonly scope: string;
  readonly username: string;
  readonly password: string;
}): Promise<{
  readonly accessToken: string;
  readonly idToken?: string | undefined;
  readonly scope?: string | undefined;
}> {
  const codeVerifier = generateOpaqueToken(32);
  const codeChallenge = computePkceS256Challenge(codeVerifier);
  const state = generateOpaqueToken(24);
  const nonce = generateOpaqueToken(24);

  const authUrl = new URL(`${KEYCLOAK_ISSUER}/protocol/openid-connect/auth`);
  authUrl.searchParams.set('client_id', options.clientId);
  authUrl.searchParams.set('redirect_uri', options.redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', options.scope);
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', nonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  const cookieJar = new Map<string, string>();
  const pageRes = await fetch(authUrl.href, { redirect: 'manual' });
  updateCookieJar(cookieJar, pageRes);

  const html = await pageRes.text();
  const match = html.match(/action="([^"]+)"/);
  if (!match || !match[1]) {
    throw new Error(`Keycloak login form not found for client ${options.clientId}`);
  }
  const actionUrl = match[1].replace(/&amp;/g, '&');

  const loginRes = await fetch(actionUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Cookie: serializeCookieJar(cookieJar),
    },
    body: new URLSearchParams({
      username: options.username,
      password: options.password,
    }).toString(),
    redirect: 'manual',
  });

  const location = loginRes.headers.get('location');
  if (!location) {
    throw new Error(`Keycloak login did not redirect (status ${loginRes.status})`);
  }
  const callbackUrl = new URL(location);
  const code = callbackUrl.searchParams.get('code');
  if (!code) {
    throw new Error(`Keycloak redirect missing authorization code: ${location}`);
  }

  const tokenParams = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: options.clientId,
    redirect_uri: options.redirectUri,
    code,
    code_verifier: codeVerifier,
  });
  if (options.clientSecret) {
    tokenParams.set('client_secret', options.clientSecret);
  }

  const tokenRes = await fetch(`${KEYCLOAK_ISSUER}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenParams.toString(),
  });
  if (!tokenRes.ok) {
    const errText = await tokenRes.text();
    throw new Error(`Keycloak token exchange failed (${tokenRes.status}): ${errText}`);
  }

  const tokenBody = (await tokenRes.json()) as {
    access_token: string;
    id_token?: string;
    scope?: string;
  };
  return {
    accessToken: tokenBody.access_token,
    idToken: tokenBody.id_token,
    scope: tokenBody.scope,
  };
}

describe('Phase 6 (P6-01 to P6-03) — Live Keycloak 26.8.2 & PostgreSQL 17.11 MCP Resource Server Integration', () => {
  let domainServices: DomainServices;
  let testDbClient: TestDatabaseClient;
  let runningMcp: RunningMcpServer;
  let mcpBaseOrigin: string;

  const createdUserIds = new Set<string>();
  const createdSessionIds = new Set<string>();
  const createdProjectIds = new Set<string>();
  const recordedAuthContexts: McpAuthenticatedSessionContext[] = [];

  let initialTableCounts: Record<string, number>;
  let initialMaxAuditCreatedAt: Date;

  const seedAdminActor = new ActorContext({
    id: '59c69e57-4a9f-42fd-8e6b-40a357ca9cb5',
    globalRole: 'ADMIN',
    isActive: true,
  });

  beforeAll(async () => {
    const rawTestUrl = validateTestDatabaseUrl(process.env['TEST_DATABASE_URL']);
    testDbClient = await createTestDatabaseClient(rawTestUrl);
    domainServices = createDomainServices({
      connectionString: rawTestUrl,
      maxConnections: 5,
      connectionTimeoutMillis: 5000,
      statementTimeoutMillis: 10000,
    });

    const [
      users,
      userSessions,
      oidcTxns,
      projects,
      projectMembers,
      findings,
      tasks,
      findingEvents,
      auditEvents,
      maxAuditRes,
    ] = await Promise.all([
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.users;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.user_sessions;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.oidc_transactions;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.projects;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.project_members;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.findings;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.remediation_tasks;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.finding_events;'),
      testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.audit_events;'),
      testDbClient.query<{ max_created: Date | null }>(
        'SELECT MAX(created_at) AS max_created FROM public.audit_events;',
      ),
    ]);

    initialMaxAuditCreatedAt = maxAuditRes.rows[0]?.max_created ?? new Date(0);
    initialTableCounts = {
      users: parseInt(users.rows[0]?.count ?? '0', 10),
      user_sessions: parseInt(userSessions.rows[0]?.count ?? '0', 10),
      oidc_transactions: parseInt(oidcTxns.rows[0]?.count ?? '0', 10),
      projects: parseInt(projects.rows[0]?.count ?? '0', 10),
      project_members: parseInt(projectMembers.rows[0]?.count ?? '0', 10),
      findings: parseInt(findings.rows[0]?.count ?? '0', 10),
      remediation_tasks: parseInt(tasks.rows[0]?.count ?? '0', 10),
      finding_events: parseInt(findingEvents.rows[0]?.count ?? '0', 10),
      audit_events: parseInt(auditEvents.rows[0]?.count ?? '0', 10),
    };

    const baseConfig = loadMcpConfig({
      NODE_ENV: 'test',
      MCP_HOST: '127.0.0.1',
      MCP_PORT: '3001',
      MCP_RESOURCE_URL: MCP_CANONICAL_RESOURCE_URL,
      OIDC_ISSUER_URL: KEYCLOAK_ISSUER,
      OIDC_ALLOW_INSECURE_HTTP: 'true',
      DATABASE_URL: rawTestUrl,
    });

    runningMcp = await startMcpServer({
      config: { ...baseConfig, port: 0 },
      services: domainServices,
      onAuthenticatedRequest: (ctx) => {
        recordedAuthContexts.push(ctx);
      },
    });
    mcpBaseOrigin = `http://127.0.0.1:${runningMcp.port}`;
  });

  afterAll(async () => {
    try {
      if (runningMcp) {
        await runningMcp.close();
      }
      for (const projectId of createdProjectIds) {
        await testDbClient.cleanupProjectHierarchy(projectId);
      }
      if (createdSessionIds.size > 0) {
        const sids = Array.from(createdSessionIds);
        await testDbClient.query(
          'DELETE FROM public.audit_events WHERE resource_id = ANY($1::uuid[]);',
          [sids],
        );
        await testDbClient.query(
          'DELETE FROM public.user_sessions WHERE id = ANY($1::uuid[]);',
          [sids],
        );
      }
      if (createdUserIds.size > 0) {
        const uids = Array.from(createdUserIds);
        await testDbClient.query(
          'DELETE FROM public.audit_events WHERE actor_id = ANY($1::uuid[]) OR resource_id = ANY($1::uuid[]);',
          [uids],
        );
        await testDbClient.query(
          'DELETE FROM public.user_sessions WHERE user_id = ANY($1::uuid[]);',
          [uids],
        );
        await testDbClient.query(
          'DELETE FROM public.users WHERE id = ANY($1::uuid[]);',
          [uids],
        );
      }
      await testDbClient.query(
        'DELETE FROM public.audit_events WHERE created_at > $1::timestamptz;',
        [initialMaxAuditCreatedAt],
      );

      const [
        users,
        userSessions,
        oidcTxns,
        projects,
        projectMembers,
        findings,
        tasks,
        findingEvents,
        auditEvents,
      ] = await Promise.all([
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.users;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.user_sessions;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.oidc_transactions;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.projects;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.project_members;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.findings;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.remediation_tasks;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.finding_events;'),
        testDbClient.query<{ count: string }>('SELECT COUNT(*) FROM public.audit_events;'),
      ]);

      const finalCounts = {
        users: parseInt(users.rows[0]?.count ?? '0', 10),
        user_sessions: parseInt(userSessions.rows[0]?.count ?? '0', 10),
        oidc_transactions: parseInt(oidcTxns.rows[0]?.count ?? '0', 10),
        projects: parseInt(projects.rows[0]?.count ?? '0', 10),
        project_members: parseInt(projectMembers.rows[0]?.count ?? '0', 10),
        findings: parseInt(findings.rows[0]?.count ?? '0', 10),
        remediation_tasks: parseInt(tasks.rows[0]?.count ?? '0', 10),
        finding_events: parseInt(findingEvents.rows[0]?.count ?? '0', 10),
        audit_events: parseInt(auditEvents.rows[0]?.count ?? '0', 10),
      };

      expect(finalCounts).toEqual(initialTableCounts);
    } finally {
      if (testDbClient) {
        await testDbClient.close();
      }
      if (domainServices) {
        await domainServices.close();
      }
    }
  });

  it('1. Non-destructively configures mcp:tools:read scope and secureflow-mcp-client in Keycloak, verifies committed secureflow-realm.json reproducibility via isolated temporary realm import, and preserves secureflow-bff', async () => {
    const realmSetup = await ensureMcpKeycloakRealmConfiguration();
    expect(realmSetup.bffClientUntouched).toBe(true);
    expect(realmSetup.scopeId).toBeTruthy();
    expect(realmSetup.mcpClientUuid).toBeTruthy();

    const adminToken = await getKeycloakAdminToken();
    const authHeaders = {
      Authorization: `Bearer ${adminToken}`,
      'Content-Type': 'application/json',
    };

    // 1. Compare committed infra/keycloak/secureflow-realm.json against live secureflow realm
    const realmJsonPath = path.resolve(__dirname, '../../../../infra/keycloak/secureflow-realm.json');
    const committedRealm = JSON.parse(fs.readFileSync(realmJsonPath, 'utf8')) as {
      realm: string;
      clientScopes: Array<{
        name: string;
        protocolMappers: Array<{ name: string; protocolMapper: string; config: Record<string, string> }>;
      }>;
      clients: Array<{
        clientId: string;
        publicClient: boolean;
        standardFlowEnabled: boolean;
        directAccessGrantsEnabled: boolean;
        implicitFlowEnabled: boolean;
        attributes?: Record<string, string>;
        defaultClientScopes?: string[];
        optionalClientScopes?: string[];
      }>;
    };

    const committedMcpScope = committedRealm.clientScopes.find((s) => s.name === MCP_READ_SCOPE);
    expect(committedMcpScope).toBeDefined();
    expect(committedMcpScope?.protocolMappers.map((m) => m.name).sort()).toEqual([
      'mcp-logical-audience',
      'mcp-resource-uri-audience',
      'mcp-subject-sub',
    ]);

    const committedMcpClient = committedRealm.clients.find((c) => c.clientId === MCP_CLIENT_ID);
    expect(committedMcpClient).toBeDefined();
    expect(committedMcpClient?.publicClient).toBe(true);
    expect(committedMcpClient?.standardFlowEnabled).toBe(true);
    expect(committedMcpClient?.directAccessGrantsEnabled).toBe(false);
    expect(committedMcpClient?.implicitFlowEnabled).toBe(false);
    expect(committedMcpClient?.attributes?.['pkce.code.challenge.method']).toBe('S256');
    expect(committedMcpClient?.optionalClientScopes).toContain(MCP_READ_SCOPE);

    const committedBffClient = committedRealm.clients.find((c) => c.clientId === BFF_CLIENT_ID);
    expect(committedBffClient?.defaultClientScopes).not.toContain(MCP_READ_SCOPE);
    expect(committedBffClient?.optionalClientScopes).not.toContain(MCP_READ_SCOPE);

    // Verify in live Keycloak that ONLY secureflow-mcp-client (and NOT secureflow-bff) has mcp:tools:read
    const liveBffClientsRes = await fetch(
      `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients?clientId=${encodeURIComponent(BFF_CLIENT_ID)}`,
      { headers: authHeaders },
    );
    const liveBffClients = (await liveBffClientsRes.json()) as Array<{ id: string }>;
    const liveBffId = liveBffClients[0]!.id;
    const liveBffDefaultScopes = (await (
      await fetch(
        `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients/${liveBffId}/default-client-scopes`,
        { headers: authHeaders },
      )
    ).json()) as Array<{ name: string }>;
    const liveBffOptionalScopes = (await (
      await fetch(
        `${KEYCLOAK_BASE_URL}/admin/realms/secureflow/clients/${liveBffId}/optional-client-scopes`,
        { headers: authHeaders },
      )
    ).json()) as Array<{ name: string }>;
    expect(liveBffDefaultScopes.map((s) => s.name)).not.toContain(MCP_READ_SCOPE);
    expect(liveBffOptionalScopes.map((s) => s.name)).not.toContain(MCP_READ_SCOPE);

    // 2. Fresh-import reproducibility check in an isolated temporary realm (deleted immediately in finally)
    const tempRealmName = `secureflow_repro_${Date.now()}`;
    const tempRealmPayload = {
      ...committedRealm,
      realm: tempRealmName,
      users: [], // Omit user password placeholders for fast schema/client/scope import check
    };
    const importRes = await fetch(`${KEYCLOAK_BASE_URL}/admin/realms`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify(tempRealmPayload),
    });
    expect(importRes.status).toBe(201);

    try {
      const importedClientRes = await fetch(
        `${KEYCLOAK_BASE_URL}/admin/realms/${tempRealmName}/clients?clientId=${encodeURIComponent(MCP_CLIENT_ID)}`,
        { headers: authHeaders },
      );
      const importedClients = (await importedClientRes.json()) as Array<{
        id: string;
        clientId: string;
        publicClient: boolean;
        standardFlowEnabled: boolean;
        directAccessGrantsEnabled: boolean;
        attributes?: Record<string, string>;
        optionalClientScopes?: string[];
      }>;
      expect(importedClients).toHaveLength(1);
      expect(importedClients[0]?.publicClient).toBe(true);
      expect(importedClients[0]?.directAccessGrantsEnabled).toBe(false);
      expect(importedClients[0]?.attributes?.['pkce.code.challenge.method']).toBe('S256');
      expect(importedClients[0]?.optionalClientScopes).toContain(MCP_READ_SCOPE);

      const importedScopesRes = await fetch(
        `${KEYCLOAK_BASE_URL}/admin/realms/${tempRealmName}/client-scopes`,
        { headers: authHeaders },
      );
      const importedScopes = (await importedScopesRes.json()) as Array<{
        name: string;
        protocolMappers?: Array<{ name: string }>;
      }>;
      const importedMcpScope = importedScopes.find((s) => s.name === MCP_READ_SCOPE);
      expect(importedMcpScope).toBeDefined();
      expect(importedMcpScope?.protocolMappers?.map((m) => m.name).sort()).toEqual([
        'mcp-logical-audience',
        'mcp-resource-uri-audience',
        'mcp-subject-sub',
      ]);
    } finally {
      const delRes = await fetch(`${KEYCLOAK_BASE_URL}/admin/realms/${tempRealmName}`, {
        method: 'DELETE',
        headers: authHeaders,
      });
      expect(delRes.status).toBe(204);
    }

    // 3. Verify RFC 9728 Protected Resource Metadata on live MCP server matches Keycloak issuer
    const prmRes = await request(runningMcp.mcpApp.app)
      .get('/.well-known/oauth-protected-resource/mcp')
      .set('Host', '127.0.0.1:3001');

    expect(prmRes.status).toBe(200);
    expect(prmRes.body).toMatchObject({
      resource: MCP_CANONICAL_RESOURCE_URL,
      authorization_servers: [KEYCLOAK_ISSUER],
      scopes_supported: [MCP_READ_SCOPE],
      bearer_methods_supported: ['header'],
    });
  });

  it('2. Issues resource-specific MCP access tokens via OAuth 2.1 PKCE S256 and connects real @modelcontextprotocol/client with authoritative PostgreSQL ActorContext', async () => {
    const tokens = await performKeycloakPkceTokenExchange({
      clientId: MCP_CLIENT_ID,
      redirectUri: MCP_REDIRECT_URI,
      scope: `openid email profile ${MCP_READ_SCOPE}`,
      username: 'analyst@secureflow.example',
      password: DEV_ANALYST_PASSWORD,
    });

    const decodedAccess = decodeJwt(tokens.accessToken);
    expect(decodedAccess.iss).toBe(KEYCLOAK_ISSUER);
    expect(decodedAccess.sub).toBeTruthy();
    expect(decodedAccess['typ']).toBe('Bearer');
    expect(decodedAccess['azp']).toBe(MCP_CLIENT_ID);

    const audList = Array.isArray(decodedAccess.aud)
      ? decodedAccess.aud
      : [decodedAccess.aud];
    expect(audList).toContain(MCP_CANONICAL_RESOURCE_URL);
    expect(audList).toContain('secureflow-mcp');
    expect(String(decodedAccess['scope'] ?? '')).toContain(MCP_READ_SCOPE);

    // Register the Keycloak user in secureflow_test via domain AuthService and assign to a test project
    const established = await domainServices.authService!.establishAuthenticatedSession({
      sub: decodedAccess.sub!,
      email: 'analyst@secureflow.example',
      emailVerified: true,
      displayName: 'Alice Analyst',
    });
    createdUserIds.add(established.user.id);
    createdSessionIds.add(established.session.id);

    await domainServices.authService!.updateUserGlobalRole(
      seedAdminActor,
      established.user.id,
      {
        globalRole: 'ANALYST',
        justification: 'Promote Keycloak analyst for Phase 6 MCP integration test',
      },
    );

    const project = await domainServices.projectService.createProject(seedAdminActor, {
      name: `Phase 6 MCP Integration Project ${Date.now()}`,
      description: 'Project for verifying MCP ActorContext membership resolution',
    });
    testDbClient.registerSyntheticProject(project.id);
    createdProjectIds.add(project.id);

    await domainServices.projectService.addMember(seedAdminActor, project.id, {
      userId: established.user.id,
      role: 'ANALYST',
    });

    // Connect real @modelcontextprotocol/client v2.4.0 StreamableHTTPClientTransport over live HTTP!
    const transport = new StreamableHTTPClientTransport(new URL(`${mcpBaseOrigin}/mcp`), {
      requestInit: {
        headers: {
          Authorization: `Bearer ${tokens.accessToken}`,
        },
      },
    });
    const client = new Client({ name: 'phase6-integration-client', version: '2.4.0' });
    await client.connect(transport);

    expect(client.getServerVersion()).toEqual({
      name: 'secureflow-mcp-server',
      version: '0.1.0',
    });

    const toolsResult = await client.listTools();
    expect(toolsResult.tools).toEqual([]);
    await client.close();

    // Also verify 2026-07-28 server/discover over HTTP with the real Keycloak token
    const discoverRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${tokens.accessToken}`)
      .set('Content-Type', 'application/json')
      .set('Accept', 'application/json, text/event-stream')
      .set('MCP-Protocol-Version', '2026-07-28')
      .set('Mcp-Method', 'server/discover')
      .send({
        jsonrpc: '2.0',
        id: 2,
        method: 'server/discover',
        params: {
          _meta: {
            'io.modelcontextprotocol/protocolVersion': '2026-07-28',
            'io.modelcontextprotocol/clientInfo': { name: 'keycloak-2026-client', version: '2.4.0' },
            'io.modelcontextprotocol/clientCapabilities': {},
          },
        },
      });
    expect(discoverRes.status).toBe(200);
    expect(discoverRes.body.result.supportedVersions).toContain('2026-07-28');

    expect(recordedAuthContexts.length).toBeGreaterThanOrEqual(3);
    const firstCtx = recordedAuthContexts[0]!;
    expect(firstCtx.actor.id).toBe(established.user.id);
    expect(firstCtx.actor.globalRole).toBe('ANALYST');
    expect(firstCtx.actor.getRoleInProject(project.id)).toBe('ANALYST');
    expect(recordedAuthContexts.some((c) => c.era === 'legacy')).toBe(true);
    expect(recordedAuthContexts.some((c) => c.era === 'modern')).toBe(true);

    // Also verify 2025-11-25 initialize over HTTP with the real Keycloak token
    const initRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${tokens.accessToken}`)
      .set('Content-Type', 'application/json')
      .set('Accept', 'application/json, text/event-stream')
      .send({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'keycloak-2025-client', version: '1.0.0' },
        },
      });
    expect(initRes.status).toBe(200);
    expect(initRes.text).toContain('"protocolVersion":"2025-11-25"');
  });

  it('3. Rejects real Keycloak OIDC ID tokens, real secureflow-bff access tokens, un-scoped MCP tokens, and deactivated users', async () => {
    const countBeforeTest3 = recordedAuthContexts.length;
    // A. Obtain real tokens for `secureflow-mcp-client` WITH scope (to test ID token rejection)
    const mcpTokensWithScope = await performKeycloakPkceTokenExchange({
      clientId: MCP_CLIENT_ID,
      redirectUri: MCP_REDIRECT_URI,
      scope: `openid email profile ${MCP_READ_SCOPE}`,
      username: 'dev@secureflow.example',
      password: DEV_DEVELOPER_PASSWORD,
    });
    expect(mcpTokensWithScope.idToken).toBeTruthy();

    // 1. Real Keycloak OIDC ID token presented as Bearer token -> rejected 401
    const idTokenRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${mcpTokensWithScope.idToken}`)
      .set('Content-Type', 'application/json')
      .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

    expect(idTokenRes.status).toBe(401);
    expect(idTokenRes.headers['www-authenticate']).toContain('error="invalid_token"');

    // B. Obtain real access token for `secureflow-bff` (the React BFF client) -> rejected 401
    const bffTokens = await performKeycloakPkceTokenExchange({
      clientId: BFF_CLIENT_ID,
      clientSecret: BFF_CLIENT_SECRET,
      redirectUri: BFF_REDIRECT_URI,
      scope: 'openid email profile',
      username: 'dev@secureflow.example',
      password: DEV_DEVELOPER_PASSWORD,
    });

    const bffTokenRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${bffTokens.accessToken}`)
      .set('Content-Type', 'application/json')
      .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

    expect(bffTokenRes.status).toBe(401);
    expect(bffTokenRes.headers['www-authenticate']).toContain('error="invalid_token"');

    // C. Obtain real access token for `secureflow-mcp-client` WITHOUT `mcp:tools:read` scope -> rejected 401
    // (because without `mcp:tools:read` optional scope requested, Keycloak omits both the MCP audience and scope)
    const unScopedMcpTokens = await performKeycloakPkceTokenExchange({
      clientId: MCP_CLIENT_ID,
      redirectUri: MCP_REDIRECT_URI,
      scope: 'openid email profile',
      username: 'dev@secureflow.example',
      password: DEV_DEVELOPER_PASSWORD,
    });

    const unScopedRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${unScopedMcpTokens.accessToken}`)
      .set('Content-Type', 'application/json')
      .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

    expect(unScopedRes.status).toBe(401);
    expect(unScopedRes.headers['www-authenticate']).toContain('error="invalid_token"');

    // D. Unknown user (`dev@secureflow.example` not yet registered in `secureflow_test`) -> rejected 401
    const unregisteredDevRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${mcpTokensWithScope.accessToken}`)
      .set('Content-Type', 'application/json')
      .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

    expect(unregisteredDevRes.status).toBe(401);

    // E. Provision `dev@secureflow.example` in `secureflow_test`, then deactivate -> rejected 403 access_denied
    const devDecoded = decodeJwt(mcpTokensWithScope.accessToken);
    const establishedDev = await domainServices.authService!.establishAuthenticatedSession({
      sub: devDecoded.sub!,
      email: 'dev@secureflow.example',
      emailVerified: true,
      displayName: 'Bob Developer',
    });
    createdUserIds.add(establishedDev.user.id);
    createdSessionIds.add(establishedDev.session.id);

    await domainServices.authService!.deactivateUser(seedAdminActor, establishedDev.user.id, {
      justification: 'Deactivate developer account for MCP integration negative check',
    });

    const deactivatedDevRes = await request(runningMcp.mcpApp.app)
      .post('/mcp')
      .set('Host', '127.0.0.1:3001')
      .set('Authorization', `Bearer ${mcpTokensWithScope.accessToken}`)
      .set('Content-Type', 'application/json')
      .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

    expect(deactivatedDevRes.status).toBe(403);
    expect(deactivatedDevRes.body.error).toBe('access_denied');
    expect(recordedAuthContexts.length).toBe(countBeforeTest3);
  });
});
