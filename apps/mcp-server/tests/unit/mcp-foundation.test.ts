import { Writable } from 'node:stream';
import net from 'node:net';
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import request from 'supertest';
import {
  exportJWK,
  generateKeyPair,
  SignJWT,
  UnsecuredJWT,
  createLocalJWKSet,
  type GenerateKeyPairResult,
  type JWK,
  type KeyLike,
} from 'jose';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import {
  ActorContext,
  type DomainServices,
  type IAuthService,
  type UserProfileEntity,
} from '@secureflow/domain';
import { ForbiddenError, UnauthorizedError } from '@secureflow/shared';
import {
  createMcpApp,
  createMcpLogger,
  loadMcpConfig,
  McpDaemon,
  McpJwtTokenVerifier,
  normalizeUrlComparisonKey,
  redactSensitiveStringPatterns,
  sanitizeMcpLogValue,
  startMcpServer,
  stripTrailingSlashes,
  type McpAuthenticatedSessionContext,
  type McpRuntimeConfig,
} from '../../src/index.js';

const TRUSTED_ISSUER = 'http://127.0.0.1:8080/realms/secureflow';
const MCP_RESOURCE_URL = 'http://127.0.0.1:3001/mcp';
const MCP_PRM_URL = 'http://127.0.0.1:3001/.well-known/oauth-protected-resource/mcp';
const USER_ID = '11111111-1111-4111-8111-111111111111';
const PROJECT_ID = '22222222-2222-4222-8222-222222222222';
const SUBJECT_DEV = 'kc-sub-dev-001';

function createTestMcpConfig(overrides?: Partial<McpRuntimeConfig>): McpRuntimeConfig {
  const base = loadMcpConfig({
    NODE_ENV: 'test',
    MCP_HOST: '127.0.0.1',
    MCP_PORT: '3001',
    MCP_RESOURCE_URL,
    OIDC_ISSUER_URL: TRUSTED_ISSUER,
    OIDC_ALLOW_INSECURE_HTTP: 'true',
    MCP_MAX_BODY_BYTES: '4096',
  });
  return {
    ...base,
    ...overrides,
  };
}

describe('Phase 6 (P6-01 to P6-03) — MCP Transport Foundation, RFC 9728 PRM & OAuth 2.1 Verification', () => {
  let kpPrimary: GenerateKeyPairResult;
  let kpRotated: GenerateKeyPairResult;
  let kpWrong: GenerateKeyPairResult;
  let primaryJwk: JWK;
  let rotatedJwk: JWK;
  let localJwks: ReturnType<typeof createLocalJWKSet>;

  let mockAuthService: IAuthService;
  let mockServices: Pick<DomainServices, 'authService'>;
  let sampleUser: UserProfileEntity;
  let sampleActor: ActorContext;

  beforeAll(async () => {
    kpPrimary = await generateKeyPair('RS256');
    kpRotated = await generateKeyPair('RS256');
    kpWrong = await generateKeyPair('RS256');

    primaryJwk = await exportJWK(kpPrimary.publicKey);
    primaryJwk.kid = 'kc-key-primary';
    primaryJwk.alg = 'RS256';
    primaryJwk.use = 'sig';

    rotatedJwk = await exportJWK(kpRotated.publicKey);
    rotatedJwk.kid = 'kc-key-rotated';
    rotatedJwk.alg = 'RS256';
    rotatedJwk.use = 'sig';

    localJwks = createLocalJWKSet({
      keys: [primaryJwk, rotatedJwk],
    });
  });

  beforeEach(() => {
    const fixedDate = new Date('2026-11-18T12:00:00Z');
    sampleUser = {
      id: USER_ID,
      sub: SUBJECT_DEV,
      email: 'dev@secureflow.example',
      displayName: 'Bob Developer',
      globalRole: 'DEVELOPER',
      isActive: true,
      createdAt: fixedDate,
      updatedAt: fixedDate,
    };
    sampleActor = new ActorContext({
      id: USER_ID,
      globalRole: 'DEVELOPER',
      isActive: true,
      memberships: [{ projectId: PROJECT_ID, role: 'DEVELOPER' }],
    });

    mockAuthService = {
      createOidcTransaction: vi.fn(),
      consumeOidcTransaction: vi.fn(),
      establishAuthenticatedSession: vi.fn(),
      resolveSessionActor: vi.fn(),
      resolveMcpTokenActor: vi.fn().mockImplementation(async (input) => {
        if (input.issuer !== input.expectedIssuer) {
          throw new UnauthorizedError('MCP token issuer does not match trusted OIDC issuer');
        }
        if (input.emailVerified === false) {
          throw new ForbiddenError('Verified email claim is required for MCP authentication');
        }
        if (input.sub === 'kc-sub-unknown') {
          throw new UnauthorizedError('No registered SecureFlow user found for token subject');
        }
        if (input.sub === 'kc-sub-deactivated') {
          throw new ForbiddenError('User account is deactivated');
        }
        if (input.email && input.email.toLowerCase() !== sampleUser.email.toLowerCase()) {
          throw new ForbiddenError(
            'MCP token email claim is inconsistent with registered subject identity',
          );
        }
        return {
          actor: sampleActor,
          user: sampleUser,
        };
      }),
      revokeSession: vi.fn(),
      revokeAllUserSessions: vi.fn(),
      revokeSessionsByOidcSid: vi.fn(),
      bootstrapInitialAdmin: vi.fn(),
      updateUserGlobalRole: vi.fn(),
      deactivateUser: vi.fn(),
      recordAuthenticationFailure: vi.fn(),
    };

    mockServices = {
      authService: mockAuthService,
    };
  });

  async function mintSignedJwt(options?: {
    readonly key?: KeyLike;
    readonly kid?: string;
    readonly headerTyp?: string;
    readonly iss?: string;
    readonly sub?: string;
    readonly aud?: string | string[];
    readonly azp?: string;
    readonly scope?: string;
    readonly payloadTyp?: string;
    readonly email?: string;
    readonly emailVerified?: boolean;
    readonly nonce?: string;
    readonly expOffsetSeconds?: number;
    readonly omitExp?: boolean;
    readonly nbfOffsetSeconds?: number;
    readonly extraClaims?: Record<string, unknown>;
  }): Promise<string> {
    const nowSec = Math.floor(Date.now() / 1000);
    const expSec = nowSec + (options?.expOffsetSeconds ?? 300);

    const payload: Record<string, unknown> = {
      typ: options?.payloadTyp ?? 'Bearer',
      azp: options?.azp ?? 'secureflow-mcp-client',
      scope: options?.scope ?? 'openid profile email mcp:tools:read',
      email: options?.email ?? 'dev@secureflow.example',
      email_verified: options?.emailVerified ?? true,
      ...(options?.nonce !== undefined ? { nonce: options.nonce } : {}),
      ...(options?.extraClaims ?? {}),
    };

    const jwt = new SignJWT(payload)
      .setProtectedHeader({
        alg: 'RS256',
        kid: options?.kid ?? 'kc-key-primary',
        typ: options?.headerTyp ?? 'JWT',
      })
      .setIssuer(options?.iss ?? TRUSTED_ISSUER)
      .setSubject(options?.sub ?? SUBJECT_DEV)
      .setAudience(options?.aud ?? [MCP_RESOURCE_URL, 'secureflow-mcp'])
      .setIssuedAt(nowSec);

    if (!options?.omitExp) {
      jwt.setExpirationTime(expSec);
    }

    if (options?.nbfOffsetSeconds !== undefined) {
      jwt.setNotBefore(nowSec + options.nbfOffsetSeconds);
    }

    return await jwt.sign(options?.key ?? kpPrimary.privateKey);
  }

  describe('1. Runtime Configuration & Security Boundaries (loadMcpConfig)', () => {
    it('loads valid development and test configurations with loopback and RFC 8707 defaults', () => {
      const cfg = loadMcpConfig({
        NODE_ENV: 'development',
        OIDC_ALLOW_INSECURE_HTTP: 'true',
      });

      expect(cfg.mode).toBe('development');
      expect(cfg.host).toBe('127.0.0.1');
      expect(cfg.port).toBe(3001);
      expect(cfg.resourceServerUrl.href).toBe('http://127.0.0.1:3001/mcp');
      expect(cfg.oauth.issuerUrl).toBe('http://127.0.0.1:8080/realms/secureflow');
      expect(cfg.oauth.expectedAudiences).toEqual(['http://127.0.0.1:3001/mcp']);
      expect(cfg.oauth.allowedClientIds).toEqual(['secureflow-mcp-client']);
      expect(cfg.oauth.requiredScopes).toEqual(['mcp:tools:read']);
    });

    it('rejects insecure HTTP, localhost issuers, test DBs, root paths, and BFF audience/client reuse in production mode', () => {
      expect(() =>
        loadMcpConfig({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgresql://u:synthetic_prod_fixture_placeholder@db.internal:5432/secureflow_prod',
          MCP_RESOURCE_URL: 'https://mcp.secureflow.example/mcp',
          OIDC_ISSUER_URL: 'https://idp.secureflow.example/realms/secureflow',
          OIDC_ALLOW_INSECURE_HTTP: 'true',
        }),
      ).toThrow(/OIDC_ALLOW_INSECURE_HTTP=true is strictly forbidden/i);

      expect(() =>
        loadMcpConfig({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgresql://u:synthetic_prod_fixture_placeholder@db.internal:5432/secureflow_test',
          MCP_RESOURCE_URL: 'https://mcp.secureflow.example/mcp',
          OIDC_ISSUER_URL: 'https://idp.secureflow.example/realms/secureflow',
        }),
      ).toThrow(/cannot target test database secureflow_test/i);

      expect(() =>
        loadMcpConfig({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgresql://u:synthetic_prod_fixture_placeholder@db.internal:5432/secureflow_prod',
          MCP_RESOURCE_URL: 'http://mcp.secureflow.example/mcp',
          OIDC_ISSUER_URL: 'https://idp.secureflow.example/realms/secureflow',
        }),
      ).toThrow(/MCP_RESOURCE_URL must use https:\/\//i);

      expect(() =>
        loadMcpConfig({
          NODE_ENV: 'development',
          OIDC_ALLOW_INSECURE_HTTP: 'true',
          MCP_RESOURCE_URL: 'http://127.0.0.1:3001/',
        }),
      ).toThrow(/path must be a canonical MCP endpoint/i);

      expect(() =>
        loadMcpConfig({
          NODE_ENV: 'development',
          OIDC_ALLOW_INSECURE_HTTP: 'true',
          MCP_EXPECTED_AUDIENCES: 'secureflow-bff',
        }),
      ).toThrow(/reserved for non-MCP clients/i);

      expect(() =>
        loadMcpConfig({
          NODE_ENV: 'development',
          OIDC_ALLOW_INSECURE_HTTP: 'true',
          MCP_ALLOWED_CLIENT_IDS: 'secureflow-bff',
        }),
      ).toThrow(/reserved for non-MCP flows/i);
    });
  });

  describe('2. Token & Credential Redaction (logger.ts)', () => {
    it('redacts Authorization headers, Bearer tokens, compact JWTs, cookies, and DB URLs without mutating inputs', async () => {
      const sampleJwt = await mintSignedJwt();
      const inputObj = {
        headers: {
          Authorization: `Bearer ${sampleJwt}`,
          Cookie: 'sf_session=super_secret_session_cookie_value',
        },
        nested: {
          accessToken: sampleJwt,
          clientSecret: 'top_secret_client_secret',
          note: `Failed header Bearer ${sampleJwt} against postgresql://user:pass@127.0.0.1:5433/db`,
        },
      };

      const sanitized = sanitizeMcpLogValue(inputObj) as typeof inputObj;
      expect(redactSensitiveStringPatterns(`Bearer ${sampleJwt}`)).toBe('Bearer [REDACTED]');
      expect(sanitized.headers.Authorization).toBe('[REDACTED]');
      expect(sanitized.headers.Cookie).toBe('[REDACTED]');
      expect(sanitized.nested.accessToken).toBe('[REDACTED]');
      expect(sanitized.nested.clientSecret).toBe('[REDACTED]');
      expect(sanitized.nested.note).toContain('Bearer [REDACTED]');
      expect(sanitized.nested.note).toContain('postgresql://[REDACTED]');
      expect(sanitized.nested.note).not.toContain(sampleJwt);
      // Original object is never mutated
      expect(inputObj.headers.Authorization).toContain(sampleJwt);

      const logLines: string[] = [];
      const stream = new Writable({
        write(chunk, _encoding, cb) {
          logLines.push(chunk.toString('utf8'));
          cb();
        },
      });
      const testLogger = createMcpLogger({ level: 'info', destination: stream });
      testLogger.info(
        {
          authorization: `Bearer ${sampleJwt}`,
          err: new Error(`Token ${sampleJwt} failed with access_token=secret123`),
        },
        `Rejected request with Bearer ${sampleJwt}`,
      );

      const combinedLogs = logLines.join('\n');
      expect(combinedLogs).toContain('[REDACTED]');
      expect(combinedLogs).not.toContain(sampleJwt);
      expect(combinedLogs).not.toContain('secret123');
    });
  });

  describe('3. RFC 9728 Protected Resource Metadata Discovery', () => {
    it('serves RFC 9728 Protected Resource Metadata at /.well-known/oauth-protected-resource/mcp and root fallback, rejects non-GET/OPTIONS with 405, and does not act as an AS', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        const pathRes = await request(mcpInstance.app)
          .get('/.well-known/oauth-protected-resource/mcp')
          .set('Host', '127.0.0.1:3001');

        expect(pathRes.status).toBe(200);
        expect(pathRes.headers['cache-control']).toBe('no-store');
        expect(pathRes.body).toMatchObject({
          resource: MCP_RESOURCE_URL,
          authorization_servers: [TRUSTED_ISSUER],
          scopes_supported: ['mcp:tools:read'],
          bearer_methods_supported: ['header'],
          resource_name: 'SecureFlow MCP Resource Server',
        });

        const rootRes = await request(mcpInstance.app)
          .get('/.well-known/oauth-protected-resource')
          .set('Host', '127.0.0.1:3001');
        expect(rootRes.status).toBe(200);
        expect(rootRes.body.resource).toBe(MCP_RESOURCE_URL);

        const postMethodRes = await request(mcpInstance.app)
          .post('/.well-known/oauth-protected-resource/mcp')
          .set('Host', '127.0.0.1:3001');
        expect(postMethodRes.status).toBe(405);
        expect(postMethodRes.headers['allow']).toContain('GET');

        // Confirm MCP server is strictly a Resource Server, not an Authorization Server
        const asDiscoveryRes = await request(mcpInstance.app)
          .get('/.well-known/oauth-authorization-server')
          .set('Host', '127.0.0.1:3001');
        expect(asDiscoveryRes.status).toBe(404);
      } finally {
        await mcpInstance.close();
      }
    });
  });

  describe('4. OAuth 2.1 Bearer Token Validation, Negative Security Matrix & Identity Mapping', () => {
    it('rejects missing Bearer token and browser session cookies with 401 and RFC 9728 WWW-Authenticate resource_metadata challenge', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        // 1. Missing Authorization header
        const missingRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

        expect(missingRes.status).toBe(401);
        expect(missingRes.headers['www-authenticate']).toContain('Bearer');
        expect(missingRes.headers['www-authenticate']).toContain(
          `resource_metadata="${MCP_PRM_URL}"`,
        );

        // 2. Browser session cookie presented without Bearer token -> rejected 401
        const cookieOnlyRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Cookie', 'sf_session=valid_looking_browser_session_cookie_value_123456')
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

        expect(cookieOnlyRes.status).toBe(401);
        expect(cookieOnlyRes.headers['www-authenticate']).toContain(
          `resource_metadata="${MCP_PRM_URL}"`,
        );
        expect(mockAuthService.resolveSessionActor).not.toHaveBeenCalled();
      } finally {
        await mcpInstance.close();
      }
    });

    it('rejects malformed, alg=none, missing-exp, expired, future-nbf, wrong-signature, wrong-issuer, wrong-audience, logical-only-audience, unintended-client, BFF-client, and OIDC ID tokens with 401', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        const unsecuredToken = new UnsecuredJWT({
          iss: TRUSTED_ISSUER,
          sub: SUBJECT_DEV,
          aud: MCP_RESOURCE_URL,
          scope: 'mcp:tools:read',
        }).encode();

        const missingExpToken = await mintSignedJwt({ omitExp: true });
        const expiredToken = await mintSignedJwt({ expOffsetSeconds: -120 });
        const futureNbfToken = await mintSignedJwt({ nbfOffsetSeconds: 600 });
        const wrongSigToken = await mintSignedJwt({ key: kpWrong.privateKey });
        const wrongIssuerToken = await mintSignedJwt({
          iss: 'http://127.0.0.1:8080/realms/untrusted',
        });
        const wrongAudienceToken = await mintSignedJwt({
          aud: ['http://127.0.0.1:3000/api/v1'],
        });
        const wrongPathAudienceToken = await mintSignedJwt({
          aud: ['http://127.0.0.1:3001/other'],
        });
        const logicalAudienceOnlyToken = await mintSignedJwt({
          aud: 'secureflow-mcp',
        });
        const bffClientToken = await mintSignedJwt({
          azp: 'secureflow-bff',
          aud: [MCP_RESOURCE_URL, 'secureflow-bff'],
        });
        const unintendedClientToken = await mintSignedJwt({
          azp: 'unintended-other-client',
          aud: [MCP_RESOURCE_URL, 'secureflow-mcp'],
        });
        const contradictoryClientToken = await mintSignedJwt({
          azp: 'secureflow-mcp-client',
          extraClaims: { client_id: 'different-client-id' },
        });
        const idTokenPayloadTyp = await mintSignedJwt({
          payloadTyp: 'ID',
          nonce: 'oidc-nonce-123',
        });
        const idTokenHeaderTyp = await mintSignedJwt({
          headerTyp: 'id+jwt',
        });

        const invalidTokens = [
          { label: 'malformed non-JWT', token: 'not-a-jwt-token' },
          { label: 'alg=none unsecured JWT', token: unsecuredToken },
          { label: 'JWT without exp claim', token: missingExpToken },
          { label: 'expired token', token: expiredToken },
          { label: 'future nbf token', token: futureNbfToken },
          { label: 'wrong signature key', token: wrongSigToken },
          { label: 'wrong issuer', token: wrongIssuerToken },
          { label: 'wrong audience (API origin)', token: wrongAudienceToken },
          { label: 'wrong audience (different path on same origin)', token: wrongPathAudienceToken },
          { label: 'logical audience only (secureflow-mcp without canonical resource URI)', token: logicalAudienceOnlyToken },
          { label: 'BFF client token', token: bffClientToken },
          { label: 'unintended non-allowlisted client token', token: unintendedClientToken },
          { label: 'contradictory azp and client_id claims', token: contradictoryClientToken },
          { label: 'OIDC ID token (payload typ=ID)', token: idTokenPayloadTyp },
          { label: 'OIDC ID token (header typ=id+jwt)', token: idTokenHeaderTyp },
        ];

        for (const item of invalidTokens) {
          const res = await request(mcpInstance.app)
            .post('/mcp')
            .set('Host', '127.0.0.1:3001')
            .set('Authorization', `Bearer ${item.token}`)
            .set('Content-Type', 'application/json')
            .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

          expect(res.status, `Expected 401 for ${item.label}`).toBe(401);
          expect(res.headers['www-authenticate']).toContain('error="invalid_token"');
          expect(res.headers['www-authenticate']).toContain(`resource_metadata="${MCP_PRM_URL}"`);
        }

        expect(mockAuthService.resolveMcpTokenActor).not.toHaveBeenCalled();
      } finally {
        await mcpInstance.close();
      }
    });

    it('enforces canonical RFC 8707 resource binding: derives AuthInfo.resource strictly from token aud claims, accepts canonical-only and multi-audience tokens, and rejects logical-only audience', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        // 1. Logical audience only ('secureflow-mcp' without 'http://127.0.0.1:3001/mcp') -> rejected directly by verifier
        const logicalOnlyToken = await mintSignedJwt({ aud: 'secureflow-mcp' });
        await expect(verifier.verifyAccessToken(logicalOnlyToken)).rejects.toThrow(/audience/i);

        // 2. Canonical resource audience only ('http://127.0.0.1:3001/mcp') -> accepted, AuthInfo.resource derived from token
        const canonicalOnlyToken = await mintSignedJwt({ aud: MCP_RESOURCE_URL });
        const canonicalAuthInfo = await verifier.verifyAccessToken(canonicalOnlyToken);
        expect(canonicalAuthInfo.resource).toBeInstanceOf(URL);
        expect(canonicalAuthInfo.resource?.href).toBe(MCP_RESOURCE_URL);

        const canonicalRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${canonicalOnlyToken}`)
          .set('Content-Type', 'application/json')
          .set('Accept', 'application/json, text/event-stream')
          .send({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
              protocolVersion: '2025-11-25',
              capabilities: {},
              clientInfo: { name: 'canonical-only-client', version: '1.0.0' },
            },
          });
        expect(canonicalRes.status).toBe(200);

        // 3. Multiple audiences including the canonical resource ('http://127.0.0.1:3001/mcp', 'secureflow-mcp', 'account') -> accepted
        const multiAudToken = await mintSignedJwt({
          aud: ['secureflow-mcp', MCP_RESOURCE_URL, 'account'],
        });
        const multiAuthInfo = await verifier.verifyAccessToken(multiAudToken);
        expect(multiAuthInfo.resource?.href).toBe(MCP_RESOURCE_URL);
      } finally {
        await mcpInstance.close();
      }
    });

    it('rejects tokens missing required mcp:tools:read scope with 403 insufficient_scope and WWW-Authenticate challenge', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        const missingScopeToken = await mintSignedJwt({
          scope: 'openid profile email',
        });

        const res = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${missingScopeToken}`)
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

        expect(res.status).toBe(403);
        expect(res.headers['www-authenticate']).toContain('error="insufficient_scope"');
        expect(res.headers['www-authenticate']).toContain('scope="mcp:tools:read"');
        expect(res.headers['www-authenticate']).toContain(`resource_metadata="${MCP_PRM_URL}"`);
        expect(res.body.error).toBe('insufficient_scope');
        expect(mockAuthService.resolveMcpTokenActor).not.toHaveBeenCalled();
      } finally {
        await mcpInstance.close();
      }
    });

    it('rejects unknown token subjects with 401 and deactivated or unverified-email users with 403', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        const unknownSubToken = await mintSignedJwt({ sub: 'kc-sub-unknown' });
        const unknownRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${unknownSubToken}`)
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

        expect(unknownRes.status).toBe(401);
        expect(unknownRes.headers['www-authenticate']).toContain('error="invalid_token"');

        const deactivatedToken = await mintSignedJwt({ sub: 'kc-sub-deactivated' });
        const deactivatedRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${deactivatedToken}`)
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

        expect(deactivatedRes.status).toBe(403);
        expect(deactivatedRes.body.error).toBe('access_denied');

        const unverifiedEmailToken = await mintSignedJwt({ emailVerified: false });
        const unverifiedRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${unverifiedEmailToken}`)
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });

        expect(unverifiedRes.status).toBe(403);
        expect(unverifiedRes.body.error).toBe('access_denied');
      } finally {
        await mcpInstance.close();
      }
    });
  });

  describe('5. MCP Protocol Initialization (2026-07-28 & 2025-11-25), Key Rotation & HTTP Hygiene', () => {
    it('completes MCP initialization, server/discover (2026-07-28), initialize (2025-11-25), and tools/list with rotated JWKS keys and authoritative ActorContext', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const authenticatedContexts: McpAuthenticatedSessionContext[] = [];
      const mcpInstance = createMcpApp(mockServices, {
        config,
        verifier,
        onAuthenticatedRequest: (ctx) => authenticatedContexts.push(ctx),
      });

      try {
        // Sign token with rotated key (kc-key-rotated) and inject ADMIN role claim in JWT payload
        // to prove that ActorContext derives globalRole strictly from domain service ('DEVELOPER'), never token claims!
        const validRotatedToken = await mintSignedJwt({
          key: kpRotated.privateKey,
          kid: 'kc-key-rotated',
          extraClaims: {
            realm_access: { roles: ['ADMIN'] },
            role: 'ADMIN',
          },
        });

        // 1. Test 2026-07-28 modern protocol server/discover
        const discoverRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${validRotatedToken}`)
          .set('Content-Type', 'application/json')
          .set('Accept', 'application/json, text/event-stream')
          .set('MCP-Protocol-Version', '2026-07-28')
          .set('Mcp-Method', 'server/discover')
          .send({
            jsonrpc: '2.0',
            id: 10,
            method: 'server/discover',
            params: {
              _meta: {
                'io.modelcontextprotocol/protocolVersion': '2026-07-28',
                'io.modelcontextprotocol/clientInfo': { name: 'unit-test-client', version: '1.0.0' },
                'io.modelcontextprotocol/clientCapabilities': {},
              },
            },
          });

        expect(discoverRes.status).toBe(200);
        expect(discoverRes.body.result.supportedVersions).toContain('2026-07-28');
        expect(discoverRes.body.result.capabilities).toMatchObject({
          tools: { listChanged: true },
        });
        expect(discoverRes.body.result._meta['io.modelcontextprotocol/serverInfo']).toEqual({
          name: 'secureflow-mcp-server',
          version: '0.1.0',
        });

        // 2. Test full @modelcontextprotocol/client StreamableHTTPClientTransport connection & listTools()
        const clientTransport = new StreamableHTTPClientTransport(new URL(MCP_RESOURCE_URL), {
          requestInit: {
            headers: {
              Authorization: `Bearer ${validRotatedToken}`,
            },
          },
          fetch: async (url, init) => {
            const headers = new Headers(init?.headers);
            const authHeader = headers.get('authorization') ?? `Bearer ${validRotatedToken}`;
            const authInfo = await verifier.verifyAccessToken(
              authHeader.replace(/^Bearer\s+/i, ''),
            );
            const resolved = await mockAuthService.resolveMcpTokenActor!({
              issuer: TRUSTED_ISSUER,
              expectedIssuer: TRUSTED_ISSUER,
              sub: SUBJECT_DEV,
              email: 'dev@secureflow.example',
              emailVerified: true,
            });
            const enrichedAuth = {
              ...authInfo,
              extra: {
                ...(authInfo.extra as Record<string, unknown>),
                actor: resolved.actor,
                user: resolved.user,
              },
            };
            return await mcpInstance.mcpHandler.fetch(new Request(url, init), {
              authInfo: enrichedAuth,
            });
          },
        });

        const mcpClient = new Client({ name: 'secureflow-sdk-test-client', version: '2.4.0' });
        await mcpClient.connect(clientTransport);
        const toolsList = await mcpClient.listTools();
        expect(toolsList.tools.map((t) => t.name)).toEqual([
          'list_my_findings',
          'get_finding_details',
          'get_remediation_summary',
        ]);
        await mcpClient.close();

        // Confirm authoritative ActorContext preserved DEVELOPER role and project membership (ignoring JWT ADMIN claim)
        expect(authenticatedContexts.length).toBeGreaterThanOrEqual(2);
        const recorded = authenticatedContexts[0]!;
        expect(recorded.actor.id).toBe(USER_ID);
        expect(recorded.actor.globalRole).toBe('DEVELOPER');
        expect(recorded.actor.getRoleInProject(PROJECT_ID)).toBe('DEVELOPER');
        expect(recorded.era).toBe('modern');

        // 3. Test 2025-11-25 initialize handshake via HTTP POST
        const init2025Res = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${validRotatedToken}`)
          .set('Content-Type', 'application/json')
          .set('Accept', 'application/json, text/event-stream')
          .send({
            jsonrpc: '2.0',
            id: 20,
            method: 'initialize',
            params: {
              protocolVersion: '2025-11-25',
              capabilities: {},
              clientInfo: { name: 'legacy-2025-client', version: '1.0.0' },
            },
          });

        expect(init2025Res.status).toBe(200);
        expect(init2025Res.text).toContain('"protocolVersion":"2025-11-25"');
        expect(init2025Res.text).toContain('"name":"secureflow-mcp-server"');
      } finally {
        await mcpInstance.close();
      }
    });

    it('enforces HTTP method, content-type, payload size, DNS rebinding Host/Origin, and 404 boundaries', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        const validToken = await mintSignedJwt();

        // 1. Disallowed Host header (DNS rebinding protection) -> 403
        const badHostRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', 'evil-rebind.attacker.example')
          .set('Authorization', `Bearer ${validToken}`)
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });
        expect(badHostRes.status).toBe(403);

        // 2. Disallowed Origin header -> 403
        const badOriginRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Origin', 'https://evil.attacker.example')
          .set('Authorization', `Bearer ${validToken}`)
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });
        expect(badOriginRes.status).toBe(403);

        // 3. Unsupported HTTP method PUT on /mcp -> 405
        const putRes = await request(mcpInstance.app)
          .put('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${validToken}`);
        expect(putRes.status).toBe(405);

        // 4. Non-JSON Content-Type on POST /mcp -> 415
        const textPlainRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${validToken}`)
          .set('Content-Type', 'text/plain')
          .send('not json');
        expect(textPlainRes.status).toBe(415);

        // 5. Oversized request body (> 4096 bytes configured in test config) -> 413
        const oversizedBody = JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'ping',
          params: { padding: 'x'.repeat(8192) },
        });
        const tooLargeRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Authorization', `Bearer ${validToken}`)
          .set('Content-Type', 'application/json')
          .send(oversizedBody);
        expect(tooLargeRes.status).toBe(413);

        // 6. Unrelated route -> 404
        const notFoundRes = await request(mcpInstance.app)
          .get('/api/v1/findings')
          .set('Host', '127.0.0.1:3001');
        expect(notFoundRes.status).toBe(404);
      } finally {
        await mcpInstance.close();
      }
    });

    it('restricts cross-origin access globally while serving credential-free public RFC 9728 discovery metadata (ZAP 10098)', async () => {
      const config = createTestMcpConfig();
      const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
      const mcpInstance = createMcpApp(mockServices, { config, verifier });

      try {
        for (const prmPath of [
          '/.well-known/oauth-protected-resource',
          '/.well-known/oauth-protected-resource/mcp',
        ]) {
          const getRes = await request(mcpInstance.app)
            .get(prmPath)
            .set('Host', '127.0.0.1:3001')
            .set('Origin', 'http://localhost');

          expect(getRes.status).toBe(200);
          expect(getRes.headers['access-control-allow-origin']).toBe('*');
          expect(getRes.headers['access-control-allow-credentials']).toBeUndefined();
          expect(getRes.headers['cache-control']).toBe('no-store');
          expect(Object.keys(getRes.body as Record<string, unknown>).sort()).toEqual([
            'authorization_servers',
            'bearer_methods_supported',
            'resource',
            'resource_name',
            'scopes_supported',
          ]);

          const blockedOriginRes = await request(mcpInstance.app)
            .get(prmPath)
            .set('Host', '127.0.0.1:3001')
            .set('Origin', 'https://untrusted.attacker.example');
          expect(blockedOriginRes.status).toBe(403);

          const postRes = await request(mcpInstance.app)
            .post(prmPath)
            .set('Host', '127.0.0.1:3001')
            .send({});
          expect(postRes.status).toBe(405);
          expect(postRes.headers['allow']).toBe('GET, OPTIONS');
        }

        const unauthMcpRes = await request(mcpInstance.app)
          .post('/mcp')
          .set('Host', '127.0.0.1:3001')
          .set('Content-Type', 'application/json')
          .send({ jsonrpc: '2.0', id: 1, method: 'ping' });
        expect(unauthMcpRes.status).toBe(401);
        expect(unauthMcpRes.headers['access-control-allow-origin']).not.toBe('*');
      } finally {
        await mcpInstance.close();
      }
    });

    it('starts, detects EADDRINUSE port-binding conflicts cleanly, and disposes resources on close()', async () => {
      const closeServicesSpy = vi.fn().mockResolvedValue(undefined);
      const fullServices = {
        ...mockServices,
        projectService: {} as DomainServices['projectService'],
        findingService: {} as DomainServices['findingService'],
        taskService: {} as DomainServices['taskService'],
        auditService: {} as DomainServices['auditService'],
        close: closeServicesSpy,
      } satisfies DomainServices;

      // Occupy an ephemeral port on 127.0.0.1 to test EADDRINUSE startup error handling
      const blocker = net.createServer();
      const occupiedPort = await new Promise<number>((resolve, reject) => {
        blocker.once('error', reject);
        blocker.listen(0, '127.0.0.1', () => {
          const addr = blocker.address();
          resolve(typeof addr === 'object' && addr !== null ? addr.port : 0);
        });
      });

      try {
        const conflictConfig = createTestMcpConfig({ port: occupiedPort });
        const verifier = new McpJwtTokenVerifier({ config: conflictConfig, jwks: localJwks });

        await expect(
          startMcpServer({
            config: conflictConfig,
            services: fullServices,
            verifier,
          }),
        ).rejects.toThrow(/failed to bind 127\.0\.0\.1/i);
      } finally {
        await new Promise<void>((resolve) => blocker.close(() => resolve()));
      }

      // Start on ephemeral port 0 and shut down cleanly
      const ephemeralConfig = createTestMcpConfig({ port: 0 });
      const verifier = new McpJwtTokenVerifier({ config: ephemeralConfig, jwks: localJwks });
      const running = await startMcpServer({
        config: ephemeralConfig,
        services: fullServices,
        verifier,
      });

      expect(running.port).toBeGreaterThan(0);
      await running.close();
      // Idempotent second close
      await running.close();

      // Verify McpDaemon domain error propagation
      const daemon = new McpDaemon();
      await expect(daemon.handleGetFinding(sampleActor, 'invalid-uuid')).rejects.toThrow();
    });

    it('normalizes token resource comparison keys and strips repeated trailing slashes in linear time (CodeQL #1)', () => {
      expect(normalizeUrlComparisonKey('http://127.0.0.1:3001/mcp/')).toBe('http://127.0.0.1:3001/mcp');
      expect(normalizeUrlComparisonKey('http://127.0.0.1:3001/mcp')).toBe('http://127.0.0.1:3001/mcp');
      expect(normalizeUrlComparisonKey('http://127.0.0.1:3001/')).toBe('http://127.0.0.1:3001/');
      expect(normalizeUrlComparisonKey('https://mcp.secureflow.example/tenant/café///')).toBe(
        'https://mcp.secureflow.example/tenant/caf%C3%A9//',
      );
      expect(stripTrailingSlashes('https://mcp.secureflow.example/tenant/café///')).toBe(
        'https://mcp.secureflow.example/tenant/café',
      );
      expect(normalizeUrlComparisonKey('  not-a-url/café///  ')).toBe('not-a-url/café');
      expect(normalizeUrlComparisonKey('   ')).toBe('');
      expect(normalizeUrlComparisonKey('')).toBe('');
      expect(normalizeUrlComparisonKey('  not-a-url///  ')).toBe('not-a-url');
      expect(stripTrailingSlashes('///')).toBe('');

      const adversarialUrlInput = `not-a-valid-url${'/'.repeat(50_000)}`;
      const startedAt = performance.now();
      const normalized = normalizeUrlComparisonKey(adversarialUrlInput);
      const elapsedMs = performance.now() - startedAt;

      expect(normalized).toBe('not-a-valid-url');
      expect(elapsedMs).toBeLessThan(1000);
    });
  });
});
