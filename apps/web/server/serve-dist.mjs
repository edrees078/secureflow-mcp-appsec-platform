import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildFrontendSecurityHeaders } from '../security/http-headers.mjs';

export const FRONTEND_MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
};

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
]);

function applySecurityHeaders(res, securityHeaders) {
  for (const [name, value] of Object.entries(securityHeaders)) {
    res.setHeader(name, value);
  }
}

function sendPlainError(res, method, statusCode, message, securityHeaders, extraHeaders = {}) {
  applySecurityHeaders(res, securityHeaders);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(statusCode);
  if (method === 'HEAD') {
    res.end();
    return;
  }
  res.end(message);
}

async function readIncomingBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return chunks.length > 0 ? Buffer.concat(chunks) : undefined;
}

async function proxyApiRequest(req, res, apiProxyTarget) {
  const targetBase = new URL(apiProxyTarget);
  const incomingUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
  const upstreamUrl = new URL(`${incomingUrl.pathname}${incomingUrl.search}`, targetBase);

  const upstreamHeaders = new Headers();
  for (const [key, val] of Object.entries(req.headers)) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) upstreamHeaders.append(key, item);
    } else {
      upstreamHeaders.set(key, val);
    }
  }
  upstreamHeaders.set('host', targetBase.host);

  const method = (req.method ?? 'GET').toUpperCase();
  const body =
    method !== 'GET' && method !== 'HEAD' ? await readIncomingBody(req) : undefined;

  const upstreamRes = await fetch(upstreamUrl, {
    method,
    headers: upstreamHeaders,
    body,
    redirect: 'manual',
  });

  const setCookies =
    typeof upstreamRes.headers.getSetCookie === 'function'
      ? upstreamRes.headers.getSetCookie()
      : [];

  for (const [key, val] of upstreamRes.headers.entries()) {
    const lower = key.toLowerCase();
    if (lower === 'set-cookie' || HOP_BY_HOP_HEADERS.has(lower) || lower === 'content-encoding') {
      continue;
    }
    res.setHeader(key, val);
  }
  if (setCookies.length > 0) {
    res.setHeader('Set-Cookie', setCookies);
  }

  res.writeHead(upstreamRes.status);
  if (method === 'HEAD') {
    res.end();
    return;
  }
  const buf = Buffer.from(await upstreamRes.arrayBuffer());
  res.end(buf);
}

/**
 * Handles an HTTP request for the hardened SecureFlow frontend static bundle.
 */
export async function handleFrontendDistRequest(req, res, options) {
  const distDir = path.resolve(options.distDir);
  const securityHeaders =
    options.securityHeaders ??
    buildFrontendSecurityHeaders({
      mode: 'production-bundle',
      connectOrigins: options.connectOrigins,
      https: options.https === true,
    });

  const method = (req.method ?? 'GET').toUpperCase();
  const rawRequestPath = (req.url ?? '/').split(/[?#]/)[0] ?? '/';
  let preDecodedPath;
  try {
    preDecodedPath = decodeURIComponent(rawRequestPath);
  } catch {
    sendPlainError(res, method, 400, 'Bad Request', securityHeaders);
    return;
  }
  if (
    preDecodedPath.includes('\0') ||
    preDecodedPath.includes('\\') ||
    preDecodedPath.split('/').some((seg) => seg === '..')
  ) {
    sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
    return;
  }

  let reqUrl;
  try {
    reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
  } catch {
    sendPlainError(res, method, 400, 'Bad Request', securityHeaders);
    return;
  }

  const rawPathname = reqUrl.pathname;
  if (
    options.apiProxyTarget &&
    (rawPathname === '/api' ||
      rawPathname.startsWith('/api/') ||
      rawPathname === '/health' ||
      rawPathname.startsWith('/health/'))
  ) {
    try {
      await proxyApiRequest(req, res, options.apiProxyTarget);
    } catch {
      sendPlainError(res, method, 502, 'Upstream API Unavailable', securityHeaders);
    }
    return;
  }

  if (method !== 'GET' && method !== 'HEAD') {
    sendPlainError(res, method, 405, 'Method Not Allowed', securityHeaders, {
      Allow: 'GET, HEAD',
    });
    return;
  }

  let decodedPathname;
  try {
    decodedPathname = decodeURIComponent(rawPathname);
  } catch {
    sendPlainError(res, method, 400, 'Bad Request', securityHeaders);
    return;
  }

  if (decodedPathname.includes('\0') || decodedPathname.includes('\\')) {
    sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
    return;
  }

  // Reject path traversal segments explicitly before normalizing
  const segments = decodedPathname.split('/').filter(Boolean);
  if (segments.some((seg) => seg === '..' || seg === '.')) {
    sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
    return;
  }

  const relPath = segments.join('/');
  const resolvedCandidate = path.resolve(distDir, relPath || 'index.html');
  const distPrefix = distDir.endsWith(path.sep) ? distDir : `${distDir}${path.sep}`;
  if (resolvedCandidate !== distDir && !resolvedCandidate.startsWith(distPrefix)) {
    sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
    return;
  }

  let fileToServe = null;
  let isAssetFile = false;

  if (fs.existsSync(resolvedCandidate) && fs.statSync(resolvedCandidate).isFile()) {
    fileToServe = resolvedCandidate;
    isAssetFile = segments[0] === 'assets';
  } else {
    // Missing asset/API/health files or paths with explicit non-empty file extensions
    // (such as /robots.txt, /sitemap.xml, /favicon.ico, /missing.js) MUST return 404.
    const ext = path.posix.extname(decodedPathname);
    const isNonSpaPrefix =
      segments[0] === 'assets' || segments[0] === 'api' || segments[0] === 'health';
    if (isNonSpaPrefix || (ext !== '' && ext !== '.html')) {
      sendPlainError(res, method, 404, 'Not Found', securityHeaders);
      return;
    }

    const indexPath = path.join(distDir, 'index.html');
    if (!fs.existsSync(indexPath)) {
      sendPlainError(res, method, 404, 'Not Found', securityHeaders);
      return;
    }
    fileToServe = indexPath;
  }

  const ext = path.extname(fileToServe).toLowerCase();
  const contentType = FRONTEND_MIME_TYPES[ext] ?? 'application/octet-stream';
  const cacheControl =
    ext === '.html'
      ? 'no-cache'
      : isAssetFile
        ? 'public, max-age=31536000, immutable'
        : 'public, max-age=3600';

  applySecurityHeaders(res, securityHeaders);
  res.setHeader('Content-Type', contentType);
  res.setHeader('Cache-Control', cacheControl);
  res.writeHead(200);
  if (method === 'HEAD') {
    res.end();
    return;
  }
  const content = fs.readFileSync(fileToServe);
  res.end(content);
}

/**
 * Creates a hardened HTTP server serving compiled `@secureflow/web` static assets.
 */
export function createFrontendDistServer(options) {
  const securityHeaders = buildFrontendSecurityHeaders({
    mode: 'production-bundle',
    connectOrigins: options.connectOrigins,
    https: options.https === true,
  });
  const handlerOptions = {
    distDir: path.resolve(options.distDir),
    apiProxyTarget: options.apiProxyTarget,
    securityHeaders,
  };

  return http.createServer((req, res) => {
    void handleFrontendDistRequest(req, res, handlerOptions).catch(() => {
      const method = (req.method ?? 'GET').toUpperCase();
      if (!res.headersSent) {
        sendPlainError(res, method, 500, 'Internal Server Error', securityHeaders);
      } else {
        res.end();
      }
    });
  });
}

const isMainEntry =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  const host = process.env['WEB_HOST']?.trim() || '127.0.0.1';
  const port = Number.parseInt(process.env['WEB_PORT'] ?? '4173', 10);
  const distDir = path.resolve(
    process.env['WEB_DIST_DIR']?.trim() || path.resolve(import.meta.dirname, '../dist'),
  );
  const apiProxyTarget = process.env['API_PROXY_TARGET']?.trim() || undefined;
  const https = process.env['WEB_HTTPS'] === 'true';

  const server = createFrontendDistServer({
    distDir,
    apiProxyTarget,
    https,
  });

  server.listen(port, host, () => {
    console.log(`SecureFlow hardened frontend server listening on http://${host}:${port}`);
  });

  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      server.close(() => process.exit(0));
    });
  }
}
