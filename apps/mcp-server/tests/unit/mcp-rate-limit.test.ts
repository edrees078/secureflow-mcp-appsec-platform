import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import request from 'supertest';
import type { Store } from 'express-rate-limit';
import {
  exportJWK,
  generateKeyPair,
  SignJWT,
  createLocalJWKSet,
  type GenerateKeyPairResult,
  type JWK,
} from 'jose';
import {
  ActorContext,
  type DomainServices,
  type IAuthService,
  type UserProfileEntity,
} from '@secureflow/domain';
import {
  BoundedMcpMemoryRateLimitStore,
  createMcpApp,
  loadMcpConfig,
  McpJwtTokenVerifier,
  resolveMcpNormalizedNetworkIpKey,
  resolveValidatedMcpTrustProxySetting,
  type McpRuntimeConfig,
} from '../../src/index.js';

const TRUSTED_ISSUER = 'http://127.0.0.1:8080/realms/secureflow';
const MCP_RESOURCE_URL = 'http://127.0.0.1:3001/mcp';
const USER_A_ID = '11111111-1111-4111-8111-111111111111';
const USER_B_ID = '22222222-2222-4222-8222-222222222222';
const SUBJECT_A = 'kc-sub-ratelimit-a';
const SUBJECT_B = 'kc-sub-ratelimit-b';

function createConfig(): McpRuntimeConfig {
  return loadMcpConfig({
    NODE_ENV: 'test',
    MCP_HOST: '127.0.0.1',
    MCP_PORT: '3001',
    MCP_RESOURCE_URL,
    OIDC_ISSUER_URL: TRUSTED_ISSUER,
    OIDC_ALLOW_INSECURE_HTTP: 'true',
  });
}

describe('MCP Server Rate Limiting Security Controls (CodeQL #7)', () => {
  let kp: GenerateKeyPairResult;
  let localJwks: ReturnType<typeof createLocalJWKSet>;
  let mockAuthService: IAuthService;
  let mockServices: DomainServices;

  beforeAll(async () => {
    kp = await generateKeyPair('RS256');
    const jwk: JWK = await exportJWK(kp.publicKey);
    jwk.kid = 'mcp-rl-key';
    jwk.alg = 'RS256';
    jwk.use = 'sig';
    localJwks = createLocalJWKSet({ keys: [jwk] });
  });

  beforeEach(() => {
    const userA: UserProfileEntity = {
      id: USER_A_ID,
      email: 'alice@secureflow.example',
      displayName: 'Alice Dev',
      globalRole: 'DEVELOPER',
      isActive: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    const userB: UserProfileEntity = {
      id: USER_B_ID,
      email: 'bob@secureflow.example',
      displayName: 'Bob Dev',
      globalRole: 'DEVELOPER',
      isActive: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const actorA = new ActorContext({
      id: USER_A_ID,
      globalRole: 'DEVELOPER',
      isActive: true,
      memberships: [],
    });
    const actorB = new ActorContext({
      id: USER_B_ID,
      globalRole: 'DEVELOPER',
      isActive: true,
      memberships: [],
    });

    mockAuthService = {
      resolveMcpTokenActor: vi.fn().mockImplementation(async ({ sub }: { sub: string }) => {
        if (sub === SUBJECT_A) return { user: userA, actor: actorA };
        if (sub === SUBJECT_B) return { user: userB, actor: actorB };
        throw new Error('Unknown test subject');
      }),
    } as unknown as IAuthService;

    mockServices = {
      authService: mockAuthService,
      projectService: {} as DomainServices['projectService'],
      findingService: {
        listFindings: vi.fn().mockResolvedValue({ items: [], total: 0, page: 1, limit: 20, totalPages: 0 }),
      } as unknown as DomainServices['findingService'],
      taskService: {} as DomainServices['taskService'],
      auditService: {} as DomainServices['auditService'],
      close: vi.fn().mockResolvedValue(undefined),
    };
  });

  async function issueToken(sub: string): Promise<string> {
    return new SignJWT({
      typ: 'Bearer',
      azp: 'secureflow-mcp-client',
      scope: 'openid mcp:tools:read',
      email_verified: true,
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'mcp-rl-key', typ: 'JWT' })
      .setIssuer(TRUSTED_ISSUER)
      .setAudience([MCP_RESOURCE_URL, 'secureflow-mcp'])
      .setSubject(sub)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(kp.privateKey);
  }

  it('enforces bounded in-memory keys, rate-limits RFC 9728 PRM discovery, emits draft-8 headers, and resets after window expiration', async () => {
    const prmStore = new BoundedMcpMemoryRateLimitStore({ maxEntries: 2, prefix: 'mcp-prm-test:' });
    const config = createConfig();
    const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });

    const mcp = createMcpApp(mockServices, {
      config,
      verifier,
      rateLimit: {
        prm: { windowMs: 150, limit: 2, store: prmStore },
      },
    });

    try {
      const r1 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001');
      expect(r1.status).toBe(200);
      expect(r1.headers['ratelimit']).toBeDefined();

      const r2 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001');
      expect(r2.status).toBe(200);

      // Spoofing X-Forwarded-For does not evade the loopback network bucket
      const r3 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('X-Forwarded-For', '203.0.113.55');
      expect(r3.status).toBe(429);
      expect(r3.headers['retry-after']).toBeDefined();
      expect(r3.body.error.code).toBe('RATE_LIMIT_EXCEEDED');

      await new Promise((resolve) => setTimeout(resolve, 180));

      const r4 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001');
      expect(r4.status).toBe(200);
    } finally {
      await mcp.close();
    }
  });

  it('enforces per-principal throttling on /mcp (CodeQL #7), isolates principals, rejects unauthenticated floods, and preserves MCP tool calls under limit', async () => {
    const config = createConfig();
    const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });

    const mcp = createMcpApp(mockServices, {
      config,
      verifier,
      rateLimit: {
        network: { windowMs: 60_000, limit: 15 },
        principal: { windowMs: 60_000, limit: 2 },
      },
    });

    const tokenA = await issueToken(SUBJECT_A);
    const tokenB = await issueToken(SUBJECT_B);

    const callListFindings = (token: string, extraHeaders?: Record<string, string>) => {
      const req = request(mcp.app)
        .post('/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('Authorization', `Bearer ${token}`)
        .set('Content-Type', 'application/json')
        .set('Accept', 'application/json, text/event-stream');
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          req.set(k, v);
        }
      }
      return req.send({
        jsonrpc: '2.0',
        id: '1',
        method: 'tools/call',
        params: {
          name: 'list_my_findings',
          arguments: {},
        },
      });
    };

    try {
      // Missing token still fails with HTTP 401 before principal limiter
      const unauthRes = await request(mcp.app)
        .post('/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('Content-Type', 'application/json')
        .send({ jsonrpc: '2.0', id: '0', method: 'tools/list' });
      expect(unauthRes.status).toBe(401);

      const okA1 = await callListFindings(tokenA);
      expect(okA1.status).toBe(200);
      expect(okA1.headers['ratelimit']).toBeDefined();

      const okA2 = await callListFindings(tokenA);
      expect(okA2.status).toBe(200);

      // Principal A exceeds quota even with spoofed forwarding/identity headers
      const blockedA = await callListFindings(tokenA, {
        'X-Forwarded-For': '198.51.100.200',
        'X-User-Id': USER_B_ID,
      });
      expect(blockedA.status).toBe(429);
      expect(blockedA.headers['retry-after']).toBeDefined();
      expect(blockedA.body.error.code).toBe('RATE_LIMIT_EXCEEDED');

      // Full MCP initialize + tools/list + principal isolation remain intact under rate limits
      const initB = await request(mcp.app)
        .post('/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('Authorization', `Bearer ${tokenB}`)
        .set('Content-Type', 'application/json')
        .set('Accept', 'application/json, text/event-stream')
        .send({
          jsonrpc: '2.0',
          id: 'b-init',
          method: 'initialize',
          params: {
            protocolVersion: '2025-11-25',
            capabilities: {},
            clientInfo: { name: 'mcp-rate-limit-test', version: '1.0.0' },
          },
        });
      expect(initB.status).toBe(200);
      expect(initB.text).toContain('"protocolVersion":"2025-11-25"');

      // Principal B still has remaining quota for tools/call under isolated principal bucket
      const okB = await callListFindings(tokenB);
      expect(okB.status).toBe(200);
    } finally {
      await mcp.close();
    }
  });

  it('fails closed on active MCP store saturation, normalizes IPv6 /56 subnets, and rejects malformed rate-limit env strings', async () => {
    const satStore = new BoundedMcpMemoryRateLimitStore({ maxEntries: 2, prefix: 'mcp-sat:' });
    satStore.init({ windowMs: 120, limit: 1 } as never);
    try {
      expect(satStore.increment('net-a').totalHits).toBe(1);
      expect(satStore.increment('net-a').totalHits).toBe(2); // over limit=1
      expect(satStore.increment('net-b').totalHits).toBe(1);
      expect(satStore.size).toBe(2);

      // Rotation key must shed without evicting active net-a or net-b
      expect(satStore.increment('net-attacker').totalHits).toBeGreaterThan(1);
      expect(satStore.get('net-a')?.totalHits).toBe(2);
      expect(satStore.size).toBe(2);

      await new Promise((resolve) => setTimeout(resolve, 150));
      expect(satStore.increment('net-after-expiry').totalHits).toBe(1);
      expect(satStore.size).toBe(1);
    } finally {
      satStore.shutdown();
    }

    const mkReq = (ip: string) => ({ ip, socket: { remoteAddress: ip }, headers: {} }) as never;
    expect(resolveMcpNormalizedNetworkIpKey(mkReq('2001:db8:cafe:0001::1'))).toBe(
      resolveMcpNormalizedNetworkIpKey(mkReq('2001:db8:cafe:00ff::2')),
    );
    expect(resolveMcpNormalizedNetworkIpKey(mkReq('2001:db8:cafe:0001::1'))).not.toBe(
      resolveMcpNormalizedNetworkIpKey(mkReq('2001:db8:caff:0001::1')),
    );

    expect(() =>
      loadMcpConfig({
        NODE_ENV: 'test',
        MCP_RATE_LIMIT_MAX: '12abc',
      }),
    ).toThrow(/MCP_RATE_LIMIT_MAX/i);
  });

  it('fails closed with HTTP 500 when the MCP rate-limit store errors (passOnStoreError: false)', async () => {
    const failingStore: Store = {
      localKeys: true,
      increment: () => {
        throw new Error('MCP store unavailable');
      },
      decrement: () => undefined,
      resetKey: () => undefined,
    };

    const config = createConfig();
    const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });

    const mcp = createMcpApp(mockServices, {
      config,
      verifier,
      rateLimit: {
        prm: { windowMs: 60_000, limit: 5, store: failingStore },
      },
    });

    try {
      const res = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001');
      expect(res.status).toBe(500);
      expect(res.body.error.code).toBe('INTERNAL_ERROR');
      expect(JSON.stringify(res.body)).not.toContain('MCP store unavailable');
    } finally {
      await mcp.close();
    }
  });

  it('enforces bounded numeric TRUST_PROXY_HOPS on MCP server and ignores forged leftmost X-Forwarded-For hops', async () => {
    expect(resolveValidatedMcpTrustProxySetting(undefined)).toBe(false);
    expect(resolveValidatedMcpTrustProxySetting(0)).toBe(false);
    expect(resolveValidatedMcpTrustProxySetting(1)).toBe(1);
    expect(() => resolveValidatedMcpTrustProxySetting(-1)).toThrow(/between 0 and 10/);
    expect(() => resolveValidatedMcpTrustProxySetting(11)).toThrow(/between 0 and 10/);
    expect(() =>
      loadMcpConfig({
        NODE_ENV: 'test',
        TRUST_PROXY_HOPS: 'true',
      }),
    ).toThrow(/TRUST_PROXY_HOPS/i);

    const config = createConfig();
    const verifier = new McpJwtTokenVerifier({ config, jwks: localJwks });
    const mcp = createMcpApp(mockServices, {
      config,
      verifier,
      trustProxyHops: 1,
      rateLimit: {
        prm: { windowMs: 60_000, limit: 2 },
      },
    });

    try {
      const r1 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('X-Forwarded-For', '198.51.100.10, 203.0.113.20');
      const r2 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('X-Forwarded-For', '198.51.100.11, 203.0.113.20');
      const r3 = await request(mcp.app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('Host', '127.0.0.1:3001')
        .set('X-Forwarded-For', '198.51.100.12, 203.0.113.20');

      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r3.status).toBe(429);
    } finally {
      await mcp.close();
    }
  });
});
