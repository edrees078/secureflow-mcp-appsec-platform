import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildFrontendCsp,
  buildFrontendSecurityHeaders,
} from '../security/http-headers.mjs';
import { handleFrontendDistRequest } from '../server/serve-dist.mjs';

interface CapturedResponse {
  statusCode: number;
  headers: Map<string, string>;
  body: string;
}

async function invokeDistHandler(
  distDir: string,
  method: string,
  url: string,
): Promise<CapturedResponse> {
  const headersMap = new Map<string, string>();
  const chunks: Buffer[] = [];
  let statusCode = 0;

  const mockReq = {
    method,
    url,
    headers: {},
  } as IncomingMessage;

  const mockRes = {
    headersSent: false,
    setHeader(name: string, value: string | number | readonly string[]) {
      headersMap.set(name.toLowerCase(), Array.isArray(value) ? value.join(', ') : String(value));
    },
    getHeader(name: string) {
      return headersMap.get(name.toLowerCase());
    },
    writeHead(code: number) {
      statusCode = code;
      this.headersSent = true;
      return this;
    },
    end(chunk?: string | Buffer) {
      if (chunk !== undefined) {
        chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
      }
      return this;
    },
  } as unknown as ServerResponse;

  await handleFrontendDistRequest(mockReq, mockRes, { distDir });
  return {
    statusCode,
    headers: headersMap,
    body: Buffer.concat(chunks).toString('utf8'),
  };
}

function assertStandardSecurityHeaders(headers: Map<string, string>): void {
  const csp = headers.get('content-security-policy') ?? '';
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).toContain("style-src 'self'");
  expect(csp).toContain("connect-src 'self'");
  expect(csp).toContain("img-src 'self'");
  expect(csp).toContain("font-src 'self'");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("base-uri 'none'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).toContain("form-action 'self'");
  expect(csp).not.toContain('unsafe-inline');
  expect(csp).not.toContain('unsafe-eval');
  expect(csp).not.toContain('*');

  expect(headers.get('x-frame-options')).toBe('DENY');
  expect(headers.get('x-content-type-options')).toBe('nosniff');
  expect(headers.get('referrer-policy')).toBe('same-origin');
}

describe('Frontend HTTP Security Header Policy & Production Bundle Delivery', () => {
  let fixtureDistDir: string;

  beforeAll(() => {
    fixtureDistDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-web-sec-dist-'));
    fs.mkdirSync(path.join(fixtureDistDir, 'assets'), { recursive: true });
    fs.writeFileSync(
      path.join(fixtureDistDir, 'index.html'),
      '<!doctype html><html><head><title>SecureFlow</title></head><body><div id="root"></div><script type="module" crossorigin src="/assets/index-test123.js"></script><link rel="stylesheet" crossorigin href="/assets/index-test123.css"></body></html>',
      'utf8',
    );
    fs.writeFileSync(
      path.join(fixtureDistDir, 'assets', 'index-test123.js'),
      'console.log("secureflow-bundle");',
      'utf8',
    );
    fs.writeFileSync(
      path.join(fixtureDistDir, 'assets', 'index-test123.css'),
      ':root { color-scheme: light; }',
      'utf8',
    );
  });

  afterAll(() => {
    fs.rmSync(fixtureDistDir, { recursive: true, force: true });
  });

  it('constructs strict CSP without unsafe-inline, unsafe-eval, or wildcards and separates HTTP dev vs HTTPS prod', () => {
    const httpCsp = buildFrontendCsp({ https: false });
    expect(httpCsp).not.toContain('upgrade-insecure-requests');
    expect(httpCsp).not.toContain('unsafe-inline');
    expect(httpCsp).not.toContain('unsafe-eval');
    expect(httpCsp).not.toContain('*');

    const httpsHeaders = buildFrontendSecurityHeaders({ mode: 'production-bundle', https: true });
    expect(httpsHeaders['Content-Security-Policy']).toContain('upgrade-insecure-requests');
    expect(httpsHeaders['Strict-Transport-Security']).toBe('max-age=31536000; includeSubDomains');
    expect(httpsHeaders['Strict-Transport-Security']).not.toContain('preload');

    const httpHeaders = buildFrontendSecurityHeaders({ mode: 'production-bundle', https: false });
    expect(httpHeaders['Strict-Transport-Security']).toBeUndefined();

    const devHmrHeaders = buildFrontendSecurityHeaders({ mode: 'dev-hmr' });
    expect(devHmrHeaders['Content-Security-Policy']).toBeUndefined();
    expect(devHmrHeaders['X-Frame-Options']).toBe('DENY');
    expect(devHmrHeaders['X-Content-Type-Options']).toBe('nosniff');
    expect(devHmrHeaders['Referrer-Policy']).toBe('same-origin');
  });

  it('applies full security headers, HTML MIME types, and no-cache on root and SPA navigation routes', async () => {
    for (const route of ['/', '/login', '/workspace', '/projects/abc', '/findings/123']) {
      const res = await invokeDistHandler(fixtureDistDir, 'GET', route);
      expect(res.statusCode).toBe(200);
      expect(res.headers.get('content-type')).toBe('text/html; charset=utf-8');
      expect(res.headers.get('cache-control')).toBe('no-cache');
      expect(res.body).toContain('<div id="root"></div>');
      assertStandardSecurityHeaders(res.headers);
    }
  });

  it('serves JS and CSS assets with accurate MIME types, immutable caching, and security headers', async () => {
    const jsRes = await invokeDistHandler(fixtureDistDir, 'GET', '/assets/index-test123.js');
    expect(jsRes.statusCode).toBe(200);
    expect(jsRes.headers.get('content-type')).toBe('text/javascript; charset=utf-8');
    expect(jsRes.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    assertStandardSecurityHeaders(jsRes.headers);

    const cssRes = await invokeDistHandler(fixtureDistDir, 'GET', '/assets/index-test123.css');
    expect(cssRes.statusCode).toBe(200);
    expect(cssRes.headers.get('content-type')).toBe('text/css; charset=utf-8');
    expect(cssRes.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    assertStandardSecurityHeaders(cssRes.headers);
  });

  it('returns genuine 404 with security headers for missing assets, robots.txt, sitemap.xml, and /api without proxy', async () => {
    for (const missingPath of ['/assets/missing.js', '/robots.txt', '/sitemap.xml', '/favicon.ico', '/api/v1/projects']) {
      const res = await invokeDistHandler(fixtureDistDir, 'GET', missingPath);
      expect(res.statusCode).toBe(404);
      expect(res.headers.get('content-type')).toBe('text/plain; charset=utf-8');
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.body).toBe('Not Found');
      assertStandardSecurityHeaders(res.headers);
    }
  });

  it('rejects path traversal and non-GET/HEAD methods fail-closed with security headers', async () => {
    const travRes = await invokeDistHandler(fixtureDistDir, 'GET', '/../package.json');
    expect(travRes.statusCode).toBe(403);
    assertStandardSecurityHeaders(travRes.headers);

    const encodedTrav = await invokeDistHandler(fixtureDistDir, 'GET', '/%2e%2e/package.json');
    expect(encodedTrav.statusCode).toBe(403);
    assertStandardSecurityHeaders(encodedTrav.headers);

    const postRes = await invokeDistHandler(fixtureDistDir, 'POST', '/login');
    expect(postRes.statusCode).toBe(405);
    expect(postRes.headers.get('allow')).toBe('GET, HEAD');
    expect(postRes.headers.get('cache-control')).toBe('no-store');
    assertStandardSecurityHeaders(postRes.headers);
  });
});
