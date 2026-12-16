import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  buildFrontendCsp,
  buildFrontendSecurityHeaders,
} from '../security/http-headers.mjs';
import {
  createFrontendDistServer,
  handleFrontendDistRequest,
  parseTrustedUpstreamOrigin,
} from '../server/serve-dist.mjs';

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

  it('validates and freezes trusted upstream origin configuration before accepting proxy requests', () => {
    const valid = parseTrustedUpstreamOrigin('http://127.0.0.1:3000');
    expect(valid.scheme).toBe('http:');
    expect(valid.hostname).toBe('127.0.0.1');
    expect(valid.port).toBe(3000);
    expect(valid.origin).toBe('http://127.0.0.1:3000');
    expect(Object.isFrozen(valid)).toBe(true);
    expect(() => {
      (valid as { hostname: string }).hostname = 'evil.example';
    }).toThrow();

    for (const bad of [
      '',
      'ftp://127.0.0.1:3000',
      'http://user:pass@127.0.0.1:3000',
      'http://127.0.0.1:3000/base-path',
      'http://127.0.0.1:3000?a=1',
      'http://127.0.0.1:3000#frag',
    ]) {
      expect(() => parseTrustedUpstreamOrigin(bad)).toThrow();
    }
    expect(() =>
      createFrontendDistServer({ distDir: fixtureDistDir, apiProxyTarget: 'http://127.0.0.1:3000/bad' }),
    ).toThrow();
  });

  it('enforces request-target, canonical route boundaries, fixed destination, methods, header sanitization, framing, bounds, timeouts, cancellation, and static symlink containment', async () => {
    let upstreamHits = 0;
    const recordedUpstreamRequests: Array<{
      method: string | undefined;
      url: string | undefined;
      headers: http.IncomingHttpHeaders;
      body: string;
    }> = [];
    let slowAborted = false;

    const upstreamServer = http.createServer((req, res) => {
      upstreamHits += 1;
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(Buffer.from(c)));
      req.on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        recordedUpstreamRequests.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: bodyStr,
        });

        const pathOnly = (req.url ?? '/').split('?')[0];
        if (pathOnly === '/api/v1/redirect-check') {
          res.writeHead(302, { Location: 'http://127.0.0.1:8080/realms/secureflow' });
          res.end();
          return;
        }
        if (pathOnly === '/api/v1/multi-cookie') {
          res.setHeader('Set-Cookie', ['a=1; HttpOnly', 'b=2; SameSite=Lax']);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
          return;
        }
        if (pathOnly === '/api/v1/gzip-check') {
          const gz = zlib.gzipSync(Buffer.from('{"compressed":true}'));
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Content-Encoding': 'gzip',
            'Content-Length': String(gz.length),
          });
          res.end(gz);
          return;
        }
        if (pathOnly === '/api/v1/no-content') {
          res.writeHead(204);
          res.end();
          return;
        }
        if (pathOnly === '/api/v1/oversized-cl') {
          res.writeHead(200, { 'Content-Length': '512', 'Content-Type': 'text/plain' });
          res.end('x'.repeat(512));
          return;
        }
        if (pathOnly === '/api/v1/oversized-stream') {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.write('a'.repeat(100));
          res.write('b'.repeat(100));
          res.end();
          return;
        }
        if (pathOnly === '/api/v1/slow') {
          const t = setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200);
              res.end('late');
            }
          }, 500);
          res.on('close', () => {
            clearTimeout(t);
            if (!res.writableEnded) {
              slowAborted = true;
            }
          });
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'x-resp-hop', 'x-resp-hop': 'drop-me' });
        if (req.method === 'HEAD') {
          res.end();
          return;
        }
        res.end(JSON.stringify({ url: req.url, bodyLen: bodyStr.length }));
      });
    });

    await new Promise<void>((resolve) => upstreamServer.listen(0, '127.0.0.1', () => resolve()));
    const upstreamAddr = upstreamServer.address();
    if (!upstreamAddr || typeof upstreamAddr === 'string') {
      throw new Error('Expected IPv4 address for mock upstream');
    }
    const upstreamBase = `http://127.0.0.1:${upstreamAddr.port}`;

    // External secret dir + escaped link inside fixtureDistDir
    const externalSecretDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sf-outside-secret-'));
    fs.writeFileSync(path.join(externalSecretDir, 'secret.txt'), 'TOP_SECRET', 'utf8');
    const escapedMount = path.join(fixtureDistDir, 'linked-outside');
    try {
      fs.symlinkSync(externalSecretDir, escapedMount, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      // Fall back cleanly if symlink creation is disallowed
    }

    const proxyServer = createFrontendDistServer({
      distDir: fixtureDistDir,
      apiProxyTarget: upstreamBase,
      maxProxyBodyBytes: 64,
      maxProxyResponseBytes: 128,
      proxyTimeoutMs: 120,
      bodyReadTimeoutMs: 200,
    });
    await new Promise<void>((resolve) => proxyServer.listen(0, '127.0.0.1', () => resolve()));
    const proxyAddr = proxyServer.address();
    if (!proxyAddr || typeof proxyAddr === 'string') {
      throw new Error('Expected IPv4 address for proxy server');
    }
    const proxyPort = proxyAddr.port;

    const sendRawHttp = async (requestLineAndHeaders: string, body = ''): Promise<string> => {
      const net = await import('node:net');
      return new Promise((resolve, reject) => {
        const socket = net.createConnection({ host: '127.0.0.1', port: proxyPort });
        let data = '';
        const hasConn = /^connection:/im.test(requestLineAndHeaders);
        const headerBlock = hasConn
          ? requestLineAndHeaders
          : `${requestLineAndHeaders}\r\nConnection: close`;
        socket.on('data', (d) => {
          data += d.toString('utf8');
        });
        socket.on('end', () => resolve(data));
        socket.on('error', reject);
        socket.write(`${headerBlock}\r\n\r\n${body}`);
      });
    };

    try {
      const hitsBeforeRejected = upstreamHits;

      // Unsupported request-target forms -> 400 with zero upstream hits
      for (const badTarget of [
        'http://127.0.0.1:9999/api/v1/projects',
        '//127.0.0.1:9999/api/v1/projects',
        '*',
        '/api//v1/projects',
        '/api/v1/projects#frag',
        '/api/v1/projects?bad=%ZZ',
      ]) {
        const rawRes = await sendRawHttp(`GET ${badTarget} HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}`);
        expect(rawRes.startsWith('HTTP/1.1 400 ')).toBe(true);
      }

      // Path canonicalization & encoded slash escape -> 403 with zero upstream hits (sent raw so client URL() does not pre-normalize)
      for (const travPath of ['/public/../api/v1/projects', '/api/v1/%2e%2e/secret', '/api/v1/a%2fb']) {
        const rawTrav = await sendRawHttp(`GET ${travPath} HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}`);
        expect(rawTrav.startsWith('HTTP/1.1 403 ')).toBe(true);
      }

      // Strict route segment boundary (/api-docs, /healthz never reach proxy)
      const boundary1 = await fetch(`http://127.0.0.1:${proxyPort}/api-docs.json`);
      expect(boundary1.status).toBe(404);
      const boundary2 = await fetch(`http://127.0.0.1:${proxyPort}/healthz.txt`);
      expect(boundary2.status).toBe(404);

      // Symlink/junction outside distDir -> 403
      if (fs.existsSync(escapedMount)) {
        const linkRes = await fetch(`http://127.0.0.1:${proxyPort}/linked-outside/secret.txt`);
        expect(linkRes.status).toBe(403);
        expect(await linkRes.text()).not.toContain('TOP_SECRET');
      }

      // Disallowed HTTP method TRACE / PUT on proxy route -> 405
      const rawTrace = await sendRawHttp(`TRACE /api/v1/projects HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}`);
      expect(rawTrace.startsWith('HTTP/1.1 405 ')).toBe(true);
      const putRes = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/projects`, { method: 'PUT' });
      expect(putRes.status).toBe(405);

      // Conflicting Content-Length + Transfer-Encoding and GET with body -> 400
      const rawSmuggle = await sendRawHttp(
        `POST /api/v1/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked`,
        '0\r\n\r\n',
      );
      expect(rawSmuggle.startsWith('HTTP/1.1 400 ')).toBe(true);
      const rawGetBody = await sendRawHttp(
        `GET /api/v1/projects HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nContent-Length: 4`,
        'test',
      );
      expect(rawGetBody.startsWith('HTTP/1.1 400 ')).toBe(true);

      // Oversized declared and streamed request bodies -> 413 with zero upstream hits
      const bigDeclared = await sendRawHttp(
        `POST /api/v1/findings HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nContent-Length: 200`,
        'z'.repeat(200),
      );
      expect(bigDeclared.startsWith('HTTP/1.1 413 ')).toBe(true);

      const bigChunkedHex = Buffer.from('k'.repeat(90)).length.toString(16);
      const bigChunked = await sendRawHttp(
        `POST /api/v1/findings HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nTransfer-Encoding: chunked`,
        `${bigChunkedHex}\r\n${'k'.repeat(90)}\r\n0\r\n\r\n`,
      );
      expect(bigChunked.startsWith('HTTP/1.1 413 ')).toBe(true);

      expect(upstreamHits).toBe(hitsBeforeRejected);

      // Preserved encoded query params, cookie, CSRF, Authorization, stripped forwarding & Connection hop headers
      // Use raw HTTP so Fetch API client does not silently omit forbidden `Connection` header before wire send.
      const rawOkRes = await sendRawHttp(
        [
          `GET /api/v1/auth/callback?iss=http%3A%2F%2F127.0.0.1%3A8080%2Frealms%2Fsecureflow&page=1 HTTP/1.1`,
          `Host: 127.0.0.1:${proxyPort}`,
          'Cookie: sf_session=abc',
          'X-CSRF-Token: csrf123',
          'Authorization: Bearer tok',
          'Origin: http://127.0.0.1:4173',
          'Referer: http://127.0.0.1:4173/workspace',
          'X-Forwarded-For: 169.254.169.254',
          'X-Real-IP: 10.0.0.5',
          'Forwarded: for=1.2.3.4',
          'Connection: close, x-secret-hop',
          'x-secret-hop: should-strip',
        ].join('\r\n'),
      );
      expect(rawOkRes.split('\r\n')[0]).toBe('HTTP/1.1 200 OK');
      expect(rawOkRes.toLowerCase()).not.toContain('x-resp-hop:');
      const lastUp = recordedUpstreamRequests[recordedUpstreamRequests.length - 1];
      expect(lastUp?.url).toBe('/api/v1/auth/callback?iss=http%3A%2F%2F127.0.0.1%3A8080%2Frealms%2Fsecureflow&page=1');
      expect(lastUp?.headers['host']).toBe(`127.0.0.1:${upstreamAddr.port}`);
      expect(lastUp?.headers['cookie']).toBe('sf_session=abc');
      expect(lastUp?.headers['x-csrf-token']).toBe('csrf123');
      expect(lastUp?.headers['authorization']).toBe('Bearer tok');
      expect(lastUp?.headers['origin']).toBe('http://127.0.0.1:4173');
      expect(lastUp?.headers['referer']).toBe('http://127.0.0.1:4173/workspace');
      expect(lastUp?.headers['x-forwarded-for']).toBeUndefined();
      expect(lastUp?.headers['x-real-ip']).toBeUndefined();
      expect(lastUp?.headers['forwarded']).toBeUndefined();
      expect(lastUp?.headers['x-secret-hop']).toBeUndefined();

      // 302 redirect NOT followed server-side; Location preserved
      const redirRes = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/redirect-check`, { redirect: 'manual' });
      expect(redirRes.status).toBe(302);
      expect(redirRes.headers.get('location')).toBe('http://127.0.0.1:8080/realms/secureflow');

      // Multiple Set-Cookie headers preserved
      const mcRes = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/multi-cookie`);
      expect(mcRes.headers.getSetCookie()).toEqual(['a=1; HttpOnly', 'b=2; SameSite=Lax']);

      // Compressed gzip Content-Length matches wire bytes accurately
      const rawGz = await sendRawHttp(`GET /api/v1/gzip-check HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nAccept-Encoding: gzip`);
      const gzHeaderPart = rawGz.split('\r\n\r\n')[0] ?? '';
      expect(gzHeaderPart).toContain('content-encoding: gzip');
      const clMatch = gzHeaderPart.match(/content-length:\s*(\d+)/i);
      const expectedGzLen = zlib.gzipSync(Buffer.from('{"compressed":true}')).length;
      expect(Number(clMatch?.[1])).toBe(expectedGzLen);

      // Empty 204 and HEAD responses
      const res204 = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/no-content`);
      expect(res204.status).toBe(204);
      const resHead = await fetch(`http://127.0.0.1:${proxyPort}/health/ready`, { method: 'HEAD' });
      expect(resHead.status).toBe(200);
      expect(await resHead.text()).toBe('');

      // Upstream oversized responses -> sanitized 502 without leaking upstream host
      const overClRes = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/oversized-cl`);
      expect(overClRes.status).toBe(502);
      const overClText = await overClRes.text();
      expect(overClText).toBe('Bad Gateway');
      expect(overClText).not.toContain(String(upstreamAddr.port));

      let streamFailed = false;
      let streamBytes = 0;
      try {
        const r = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/oversized-stream`);
        const t = await r.text();
        streamBytes = t.length;
      } catch {
        streamFailed = true;
      }
      expect(streamFailed || streamBytes <= 128).toBe(true);

      // Upstream timeout -> sanitized 504
      const slowRes = await fetch(`http://127.0.0.1:${proxyPort}/api/v1/slow`);
      expect(slowRes.status).toBe(504);
      expect(await slowRes.text()).toBe('Gateway Timeout');

      // Client disconnect cancellation propagates to upstream
      slowAborted = false;
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 30);
      await expect(fetch(`http://127.0.0.1:${proxyPort}/api/v1/slow`, { signal: ac.signal })).rejects.toThrow();
      await new Promise((r) => setTimeout(r, 80));
      expect(slowAborted).toBe(true);
    } finally {
      proxyServer.closeAllConnections();
      upstreamServer.closeAllConnections();
      await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
      if (fs.existsSync(escapedMount)) {
        fs.rmSync(escapedMount, { recursive: true, force: true });
      }
      fs.rmSync(externalSecretDir, { recursive: true, force: true });
    }
  });
});
