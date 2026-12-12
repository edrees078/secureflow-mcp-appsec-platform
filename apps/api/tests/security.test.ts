import { describe, it, expect, vi } from 'vitest';
import request from 'supertest';
import type { DomainServices, IAuthService } from '@secureflow/domain';
import { createApp } from '../src/app.js';
import type { IOidcClient } from '../src/auth/oidc-client.js';
import type { AuthRuntimeConfig } from '../src/config/auth.js';

describe('HTTP Security Middleware & Headers', () => {
  const app = createApp();

  describe('Helmet Security Headers (CodeQL #10)', () => {
    it('sets strict least-permissive Content-Security-Policy and standard security headers on health and API JSON responses', async () => {
      const healthRes = await request(app).get('/health/ready');
      expect(healthRes.status).toBe(200);
      expect(healthRes.headers['x-content-type-options']).toBe('nosniff');
      expect(healthRes.headers['x-frame-options']).toBe('SAMEORIGIN');

      const csp = healthRes.headers['content-security-policy'];
      expect(typeof csp).toBe('string');
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("base-uri 'none'");
      expect(csp).toContain("form-action 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("script-src 'none'");
      expect(csp).toContain("style-src 'none'");
      expect(csp).not.toContain('upgrade-insecure-requests');
      expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|\*/);

      const jsonDenyRes = await request(app)
        .get('/api/v1/projects')
        .set('Origin', 'http://localhost:5173');
      expect(jsonDenyRes.status).toBe(401);
      expect(jsonDenyRes.headers['content-security-policy']).toBe(csp);
      expect(jsonDenyRes.headers['access-control-expose-headers']).toContain('RateLimit');
      expect(jsonDenyRes.headers['access-control-expose-headers']).toContain('RateLimit-Policy');
      expect(jsonDenyRes.headers['access-control-expose-headers']).toContain('Retry-After');
    });

    it('enforces strict CSP on HTML OIDC callback recovery responses while preserving recovery links', async () => {
      const authConfig: AuthRuntimeConfig = {
        mode: 'development',
        authEnabled: true,
        allowedOrigins: ['http://127.0.0.1:5173'],
        oidc: {
          issuerUrl: 'http://127.0.0.1:8080/realms/secureflow',
          clientId: 'secureflow-bff',
          clientSecret: 'test-client-secret-value-at-least-16-chars',
          clientAuthMethod: 'client_secret_basic',
          redirectUri: 'http://127.0.0.1:3000/api/v1/auth/callback',
          allowedRedirectUris: ['http://127.0.0.1:3000/api/v1/auth/callback'],
          postLogoutRedirectUri: 'http://127.0.0.1:5173/login',
          allowedPostLogoutRedirectUris: ['http://127.0.0.1:5173/login'],
          scopes: 'openid email profile',
          clockToleranceSeconds: 30,
          allowInsecureHttp: true,
          requestTimeoutSeconds: 5,
        },
        session: {
          idleTimeoutSeconds: 900,
          absoluteTimeoutSeconds: 28800,
          oidcTxnTtlSeconds: 300,
        },
        cookies: {
          mode: 'development',
          sessionCookieName: 'sf_dev_session',
          oidcTxnCookieName: 'sf_dev_oidc_txn',
          secure: false,
          httpOnly: true,
          sameSite: 'Lax',
          path: '/',
        },
      };

      const stubAuthService = {
        createOidcTransaction: vi.fn(),
        consumeOidcTransaction: vi.fn(),
        establishAuthenticatedSession: vi.fn(),
        resolveSessionActor: vi.fn(),
        revokeSession: vi.fn(),
        resolveMcpTokenActor: vi.fn(),
      } as unknown as IAuthService;

      const stubOidcClient = {
        buildAuthorizationUrl: vi.fn(),
        exchangeAuthorizationCode: vi.fn(),
        buildEndSessionUrl: vi.fn(),
      } as unknown as IOidcClient;

      const services = {
        authService: stubAuthService,
        projectService: {},
        findingService: {},
        taskService: {},
        auditService: {},
        close: vi.fn(),
      } as unknown as DomainServices;

      const authApp = createApp(services, {
        authConfig,
        oidcClient: stubOidcClient,
      });

      const res = await request(authApp)
        .get('/api/v1/auth/callback')
        .set('Accept', 'text/html');

      expect(res.status).toBe(401);
      expect(res.headers['content-type']).toContain('text/html');
      expect(res.headers['content-security-policy']).toContain("default-src 'none'");
      expect(res.headers['content-security-policy']).toContain("script-src 'none'");
      expect(res.headers['cache-control']).toBe('no-store');
      expect(res.text).toContain('Return to SecureFlow Sign-In');
      expect(res.text).toContain('Start a New Keycloak Sign-In');
      expect(res.text).not.toMatch(/<script|<style|style=|<form/i);
    });
  });

  describe('CORS Enforcement', () => {
    it('allows trusted origin and sets credentials header', async () => {
      const res = await request(app)
        .get('/health/ready')
        .set('Origin', 'http://localhost:5173');

      expect(res.status).toBe(200);
      expect(res.headers['access-control-allow-origin']).toBe('http://localhost:5173');
      expect(res.headers['access-control-allow-credentials']).toBe('true');
    });

    it('rejects untrusted origin with 403 Forbidden', async () => {
      const res = await request(app)
        .get('/health/ready')
        .set('Origin', 'http://unauthorized-malicious-site.com');

      expect(res.status).toBe(403);
      expect(res.body).toEqual({
        error: {
          code: 'FORBIDDEN_CORS',
          message: expect.stringContaining('CORS origin'),
        },
      });
      expect(res.headers['access-control-allow-origin']).toBeUndefined();
    });
  });

  describe('Request-ID Sanitization & Propagation', () => {
    it('propagates a valid external X-Request-Id header', async () => {
      const clientTraceId = 'client-trace-12345_abc';
      const res = await request(app)
        .get('/health/ready')
        .set('X-Request-Id', clientTraceId);

      expect(res.status).toBe(200);
      expect(res.headers['x-request-id']).toBe(clientTraceId);
    });

    it('generates a new UUID when X-Request-Id is absent', async () => {
      const res = await request(app).get('/health/ready');

      expect(res.status).toBe(200);
      const reqId = res.headers['x-request-id'];
      expect(reqId).toBeDefined();
      // Verify valid UUID format
      expect(reqId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
    });

    it('rejects unsafe X-Request-Id containing invalid characters or excessive length and replaces it with a valid UUID', async () => {
      // 1. Script injection attempt
      const xssAttempt = '<script>alert(1)</script>';
      const resXss = await request(app)
        .get('/health/ready')
        .set('X-Request-Id', xssAttempt);

      expect(resXss.status).toBe(200);
      expect(resXss.headers['x-request-id']).not.toBe(xssAttempt);
      expect(resXss.headers['x-request-id']).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

      // 2. Excessively long ID (> 64 chars)
      const longId = 'a'.repeat(100);
      const resLong = await request(app)
        .get('/health/ready')
        .set('X-Request-Id', longId);

      expect(resLong.status).toBe(200);
      expect(resLong.headers['x-request-id']).not.toBe(longId);
      expect(resLong.headers['x-request-id']).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
    });
  });
});
