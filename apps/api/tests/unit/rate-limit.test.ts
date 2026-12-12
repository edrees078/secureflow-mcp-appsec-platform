import { describe, it, expect, vi, afterEach } from 'vitest';
import request from 'supertest';
import type { Store } from 'express-rate-limit';
import type { DomainServices, FindingEntity, IAuthService } from '@secureflow/domain';
import { createApp } from '../../src/app.js';
import type { IOidcClient } from '../../src/auth/oidc-client.js';
import type { AuthRuntimeConfig } from '../../src/config/auth.js';
import { COOKIE_NAME_DEV_OIDC_TXN, COOKIE_NAME_DEV_SESSION } from '../../src/auth/cookies.js';
import {
  BoundedMemoryRateLimitStore,
  resolveNormalizedNetworkIpKey,
} from '../../src/middleware/rate-limit.js';
import { createMockDomainServices } from '../helpers/mock-services.js';
import { createTestActor } from '../helpers/test-actor.js';

const ISSUER_URL = 'http://127.0.0.1:8080/realms/secureflow';
const ALLOWED_ORIGIN = 'http://127.0.0.1:5173';
const FINDING_ID = '33333333-3333-3333-3333-333333333333';
const PROJECT_ID = '11111111-1111-1111-1111-111111111111';

function createTestAuthConfig(): AuthRuntimeConfig {
  return {
    mode: 'development',
    authEnabled: true,
    oidc: {
      issuerUrl: ISSUER_URL,
      clientId: 'secureflow-bff',
      clientSecret: 'test-client-secret-value-at-least-16-chars',
      clientAuthMethod: 'client_secret_basic',
      redirectUri: 'http://127.0.0.1:3000/api/v1/auth/callback',
      allowedRedirectUris: ['http://127.0.0.1:3000/api/v1/auth/callback'],
      postLogoutRedirectUri: `${ALLOWED_ORIGIN}/login`,
      allowedPostLogoutRedirectUris: [`${ALLOWED_ORIGIN}/login`],
      scopes: 'openid email profile',
      clockToleranceSeconds: 30,
      allowInsecureHttp: true,
      requestTimeoutSeconds: 5,
    },
    session: {
      idleTimeoutSeconds: 1800,
      absoluteTimeoutSeconds: 28800,
      oidcTxnTtlSeconds: 300,
    },
    cookies: {
      mode: 'development',
      sessionCookieName: COOKIE_NAME_DEV_SESSION,
      oidcTxnCookieName: COOKIE_NAME_DEV_OIDC_TXN,
      secure: false,
      httpOnly: true,
      sameSite: 'Lax',
      path: '/',
    },
    allowedOrigins: [ALLOWED_ORIGIN],
  };
}

describe('Express API Rate Limiting Security Controls (CodeQL #4, #5, #6)', () => {
  const storesToClose: BoundedMemoryRateLimitStore[] = [];

  afterEach(() => {
    while (storesToClose.length > 0) {
      storesToClose.pop()?.shutdown();
    }
  });

  it('fails closed on active store saturation without evicting unexpired throttled keys, supports decrement/reset, and admits after expiry', async () => {
    const store = new BoundedMemoryRateLimitStore({ maxEntries: 3, prefix: 'cap:' });
    storesToClose.push(store);
    store.init({ windowMs: 120, limit: 2 } as never);

    expect(store.increment('ip-1').totalHits).toBe(1);
    expect(store.increment('ip-1').totalHits).toBe(2);
    expect(store.increment('ip-1').totalHits).toBe(3); // ip-1 is over limit=2
    expect(store.increment('ip-2').totalHits).toBe(1);
    expect(store.increment('ip-3').totalHits).toBe(1);
    expect(store.size).toBe(3);

    // Saturation: brand-new untracked keys must fail closed WITHOUT evicting ip-1..ip-3 or growing map
    const shedRes = store.increment('ip-attacker-rotation');
    expect(store.size).toBe(3);
    expect(shedRes.totalHits).toBeGreaterThan(2);
    expect(store.get('ip-1')?.totalHits).toBe(3);
    expect(store.get('ip-2')?.totalHits).toBe(1);
    expect(store.increment('ip-2').totalHits).toBe(2); // existing tracked key stays accurate

    // Decrement & explicit resetKey behave cleanly
    store.decrement('ip-2');
    expect(store.get('ip-2')?.totalHits).toBe(1);

    await new Promise((resolve) => setTimeout(resolve, 150));

    // Once active entries expire, store prunes them and admits fresh keys
    const freshAfterExpiry = store.increment('ip-fresh');
    expect(freshAfterExpiry.totalHits).toBe(1);
    expect(store.size).toBe(1);
    store.resetKey('ip-fresh');
    expect(store.size).toBe(0);
  });

  it('normalizes IPv6 /56 prefixes, strips ::ffff: IPv4 mapping, and ignores spoofable forwarding headers', () => {
    const mkReq = (ip: string, headers: Record<string, string> = {}) =>
      ({
        ip,
        socket: { remoteAddress: ip },
        headers,
      }) as unknown as Parameters<typeof resolveNormalizedNetworkIpKey>[0];

    const v6SameSubnetA = resolveNormalizedNetworkIpKey(
      mkReq('2001:db8:abcd:0012::1', {
        'x-forwarded-for': '203.0.113.10',
        forwarded: 'for=198.51.100.1',
      }),
    );
    const v6SameSubnetB = resolveNormalizedNetworkIpKey(mkReq('2001:db8:abcd:00ff::9999'));
    const v6DifferentSubnet = resolveNormalizedNetworkIpKey(mkReq('2001:db8:abce:0012::1'));
    const mappedV4 = resolveNormalizedNetworkIpKey(mkReq('::ffff:127.0.0.1'));
    const plainV4 = resolveNormalizedNetworkIpKey(mkReq('127.0.0.1'));

    expect(v6SameSubnetA).toBe(v6SameSubnetB);
    expect(v6SameSubnetA).not.toBe(v6DifferentSubnet);
    expect(mappedV4).toBe(plainV4);
  });

  it('rate-limits unauthenticated floods on /api/v1/auth/me before calling resolveSessionActor', async () => {
    const netStore = new BoundedMemoryRateLimitStore({ prefix: 'auth-me-net:' });
    storesToClose.push(netStore);

    const services = createMockDomainServices();
    const resolveSessionActor = vi.fn().mockRejectedValue(new Error('Invalid session'));
    const authService: IAuthService = {
      createOidcTransaction: vi.fn(),
      consumeOidcTransaction: vi.fn(),
      establishAuthenticatedSession: vi.fn(),
      resolveSessionActor,
      revokeSession: vi.fn(),
      resolveMcpTokenActor: vi.fn(),
    } as unknown as IAuthService;

    const app = createApp({ ...services, authService } as DomainServices, {
      authConfig: createTestAuthConfig(),
      oidcClient: {} as IOidcClient,
      rateLimit: {
        unauthenticatedApi: { windowMs: 60_000, limit: 2, store: netStore },
      },
    });

    const callMe = () =>
      request(app)
        .get('/api/v1/auth/me')
        .set('Cookie', `${COOKIE_NAME_DEV_SESSION}=forged-cookie-token-12345`);

    expect((await callMe()).status).toBe(401);
    expect((await callMe()).status).toBe(401);
    const throttled = await callMe();
    expect(throttled.status).toBe(429);
    expect(throttled.headers['retry-after']).toBeDefined();
    expect(resolveSessionActor).toHaveBeenCalledTimes(2);
  });

  it('enforces network rate limiting on /health/ready, emits draft-8 headers, skips OPTIONS preflight, and resets after window expiration', async () => {
    const store = new BoundedMemoryRateLimitStore({ prefix: 'health-test:' });
    storesToClose.push(store);

    const app = createApp(undefined, {
      rateLimit: {
        health: {
          windowMs: 150,
          limit: 2,
          store,
        },
      },
    });

    // OPTIONS CORS preflight must bypass counting
    const preflightRes = await request(app)
      .options('/health/ready')
      .set('Origin', 'http://localhost:5173')
      .set('Access-Control-Request-Method', 'GET');
    expect([200, 204]).toContain(preflightRes.status);

    const first = await request(app).get('/health/ready');
    expect(first.status).toBe(200);
    expect(first.headers['ratelimit']).toBeDefined();
    expect(first.headers['ratelimit-policy']).toBeDefined();

    const second = await request(app).get('/health/ready');
    expect(second.status).toBe(200);

    // Spoofing X-Forwarded-For must NOT bypass single-hop IP bucket when trust proxy is disabled
    const blocked = await request(app)
      .get('/health/ready')
      .set('X-Forwarded-For', '203.0.113.99');
    expect(blocked.status).toBe(429);
    expect(blocked.headers['retry-after']).toBeDefined();
    expect(blocked.body).toEqual({
      error: {
        code: 'RATE_LIMIT_EXCEEDED',
        message: expect.stringContaining('Too many requests'),
      },
    });

    await new Promise((resolve) => setTimeout(resolve, 180));

    const resetRes = await request(app).get('/health/ready');
    expect(resetRes.status).toBe(200);
  });

  it('enforces strict auth rate limiting on GET /api/v1/auth/login and GET /api/v1/auth/callback (CodeQL #4 & #5) while preserving OIDC flow under limit', async () => {
    const authStore = new BoundedMemoryRateLimitStore({ prefix: 'auth-test:' });
    storesToClose.push(authStore);

    const services = createMockDomainServices();
    const authConfig = createTestAuthConfig();

    const authService: IAuthService = {
      createOidcTransaction: vi.fn().mockResolvedValue({
        id: '11111111-1111-4111-8111-111111111111',
        rawTxnToken: 'raw-txn-token-test-123456',
        state: 'state-123456',
        nonce: 'nonce-123456',
        codeVerifier: 'verifier-123456',
        returnTo: '/',
        expiresAt: new Date(Date.now() + 300_000),
      }),
      consumeOidcTransaction: vi.fn(),
      establishAuthenticatedSession: vi.fn(),
      validateSession: vi.fn(),
      revokeSession: vi.fn(),
      resolveMcpTokenActor: vi.fn(),
    } as unknown as IAuthService;

    const oidcClient: IOidcClient = {
      buildAuthorizationUrl: vi
        .fn()
        .mockResolvedValue(new URL('http://127.0.0.1:8080/realms/secureflow/protocol/openid-connect/auth?state=s')),
      exchangeAuthorizationCode: vi.fn(),
      buildEndSessionUrl: vi.fn(),
    } as unknown as IOidcClient;

    const app = createApp({ ...services, authService } as DomainServices, {
      authConfig,
      oidcClient,
      rateLimit: {
        auth: {
          windowMs: 60_000,
          limit: 2,
          store: authStore,
        },
      },
    });

    const loginRes = await request(app).get('/api/v1/auth/login');
    expect(loginRes.status).toBe(302);
    expect(loginRes.headers['ratelimit']).toBeDefined();

    // Missing cookie triggers 401 from auth controller (consumes 2nd token in auth budget)
    const callbackRes = await request(app).get('/api/v1/auth/callback');
    expect(callbackRes.status).toBe(401);

    // 3rd request across auth initiation/callback triggers 429 even with spoofed forwarding headers
    const throttledCallback = await request(app)
      .get('/api/v1/auth/callback')
      .set('X-Forwarded-For', '198.51.100.77');
    expect(throttledCallback.status).toBe(429);
    expect(throttledCallback.headers['retry-after']).toBeDefined();
    expect(throttledCallback.body.error.code).toBe('RATE_LIMIT_EXCEEDED');

    const throttledLogin = await request(app).get('/api/v1/auth/login');
    expect(throttledLogin.status).toBe(429);
  });

  it('isolates authenticated principal rate limits on POST /api/v1/findings/:id/verify (CodeQL #6) and rejects spoofed identity headers', async () => {
    const netStore = new BoundedMemoryRateLimitStore({ prefix: 'net-iso:' });
    const principalStore = new BoundedMemoryRateLimitStore({ prefix: 'user-iso:' });
    storesToClose.push(netStore, principalStore);

    const services = createMockDomainServices();
    const authConfig = createTestAuthConfig();

    const analystA = createTestActor({
      id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      globalRole: 'ANALYST',
      memberships: [{ projectId: PROJECT_ID, role: 'ANALYST' }],
    });
    const analystB = createTestActor({
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      globalRole: 'ANALYST',
      memberships: [{ projectId: PROJECT_ID, role: 'ANALYST' }],
    });

    const verifiedFinding = {
      id: FINDING_ID,
      projectId: PROJECT_ID,
      title: 'Test Finding',
      description: 'Description',
      severity: 'HIGH',
      category: 'INJECTION',
      cvssScore: 8.1,
      status: 'VERIFIED',
      createdById: analystA.id,
      assignedToId: null,
      version: 2,
      createdAt: new Date(),
      updatedAt: new Date(),
    } as unknown as FindingEntity;

    (services.findingService.verifyFinding as ReturnType<typeof vi.fn>).mockResolvedValue(verifiedFinding);

    const resolveSessionActor = vi.fn().mockImplementation(async ({ rawSessionToken }: { rawSessionToken: string }) => {
      if (rawSessionToken === 'token-user-a') {
        return {
          session: {
            id: 'sess-a',
            csrfToken: 'csrf-a-valid-token-12345',
          },
          actor: analystA,
        };
      }
      if (rawSessionToken === 'token-user-b') {
        return {
          session: {
            id: 'sess-b',
            csrfToken: 'csrf-b-valid-token-12345',
          },
          actor: analystB,
        };
      }
      throw new Error('Invalid test session');
    });

    const authService: IAuthService = {
      createOidcTransaction: vi.fn(),
      consumeOidcTransaction: vi.fn(),
      establishAuthenticatedSession: vi.fn(),
      resolveSessionActor,
      revokeSession: vi.fn(),
      resolveMcpTokenActor: vi.fn(),
    } as unknown as IAuthService;

    const app = createApp({ ...services, authService } as DomainServices, {
      authConfig,
      oidcClient: {} as IOidcClient,
      rateLimit: {
        unauthenticatedApi: { windowMs: 60_000, limit: 20, store: netStore },
        authenticatedApi: { windowMs: 60_000, limit: 2, store: principalStore },
      },
    });

    const callVerify = (token: string, csrf: string, extraHeaders?: Record<string, string>) => {
      const req = request(app)
        .post(`/api/v1/findings/${FINDING_ID}/verify`)
        .set('Origin', ALLOWED_ORIGIN)
        .set('Cookie', `${COOKIE_NAME_DEV_SESSION}=${token}`)
        .set('X-CSRF-Token', csrf);
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          req.set(k, v);
        }
      }
      return req.send({ outcome: 'VERIFIED', expectedVersion: 1 });
    };

    expect((await callVerify('token-user-a', 'csrf-a-valid-token-12345')).status).toBe(200);
    expect((await callVerify('token-user-a', 'csrf-a-valid-token-12345')).status).toBe(200);

    // User A is now throttled EVEN if attacker tries spoofing X-User-Id or X-Forwarded-For
    const throttledA = await callVerify('token-user-a', 'csrf-a-valid-token-12345', {
      'X-User-Id': analystB.id,
      'X-Forwarded-For': '192.0.2.250',
    });
    expect(throttledA.status).toBe(429);
    expect(throttledA.body.error.code).toBe('RATE_LIMIT_EXCEEDED');

    // User B remains unthrottled under independent authenticated principal bucket
    const allowedB = await callVerify('token-user-b', 'csrf-b-valid-token-12345');
    expect(allowedB.status).toBe(200);
  });

  it('fails closed cleanly when the rate-limit store throws (passOnStoreError: false)', async () => {
    const failingStore: Store = {
      localKeys: true,
      increment: () => {
        throw new Error('Backing store failure');
      },
      decrement: () => undefined,
      resetKey: () => undefined,
    };

    const app = createApp(undefined, {
      rateLimit: {
        health: {
          windowMs: 60_000,
          limit: 5,
          store: failingStore,
        },
      },
    });

    const res = await request(app).get('/health/ready');
    expect(res.status).toBe(500);
    expect(res.body.error.code).toBe('INTERNAL_ERROR');
    expect(JSON.stringify(res.body)).not.toContain('Backing store failure');
  });
});
