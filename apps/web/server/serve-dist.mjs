import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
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

// Matches actual @secureflow/api routes (GET, HEAD, OPTIONS, POST, PATCH, DELETE).
export const ALLOWED_PROXY_METHODS = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PATCH',
  'DELETE',
]);

// Aligns with Express API's 1 MiB body parser ceiling (apps/api/src/app.ts).
// Per-request caps bound single-request memory; aggregate edge volumetric DoS protection
// remains a mandatory Phase 8 reverse-proxy / rate-limiting obligation.
export const DEFAULT_MAX_PROXY_BODY_BYTES = 1_048_576;
export const DEFAULT_MAX_PROXY_RESPONSE_BYTES = 5 * 1_048_576;
export const DEFAULT_PROXY_TIMEOUT_MS = 10_000;
export const DEFAULT_BODY_READ_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_STATIC_FILE_BYTES = 25 * 1_048_576;

const STATIC_HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length',
]);

// Strip client-supplied forwarding claims so untrusted clients cannot spoof source IPs/protocols.
const UNTRUSTED_FORWARDING_HEADERS = new Set([
  'forwarded',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-forwarded-server',
  'x-real-ip',
  'x-client-ip',
  'true-client-ip',
  'cf-connecting-ip',
  'x-cluster-client-ip',
  'via',
]);

const RESPONSE_HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/**
 * Validates and converts deployment-controlled `apiProxyTarget` into an immutable
 * primitive-only descriptor. Rejects non-HTTP(S), embedded credentials, paths,
 * queries, fragments, and invalid ports before any request is proxied.
 */
export function parseTrustedUpstreamOrigin(target) {
  if (typeof target !== 'string') {
    throw new Error('apiProxyTarget must be a non-empty URL string.');
  }
  const trimmed = target.trim();
  if (!trimmed || /[\x00-\x20\x7f]/.test(trimmed)) {
    throw new Error('apiProxyTarget contains empty or control characters.');
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('apiProxyTarget is not a valid URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported apiProxyTarget protocol '${parsed.protocol}'.`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('apiProxyTarget must not contain embedded credentials.');
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new Error('apiProxyTarget must not contain query or fragment components.');
  }
  if (parsed.pathname !== '/') {
    throw new Error('apiProxyTarget must be a bare origin without a base pathname.');
  }
  if (!parsed.hostname || /[\s\x00-\x1f\x7f]/.test(parsed.hostname)) {
    throw new Error('apiProxyTarget hostname is invalid.');
  }

  const defaultPort = parsed.protocol === 'https:' ? 443 : 80;
  const numericPort = parsed.port ? Number.parseInt(parsed.port, 10) : defaultPort;
  if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    throw new Error('apiProxyTarget port must be between 1 and 65535.');
  }

  // Deeply immutable null-prototype primitive record (avoids mutable URL instance state).
  const descriptor = Object.create(null);
  descriptor.scheme = parsed.protocol;
  descriptor.hostname = parsed.hostname;
  descriptor.port = numericPort;
  descriptor.hostHeader = parsed.host;
  descriptor.origin = parsed.origin;
  return Object.freeze(descriptor);
}

function applySecurityHeaders(res, securityHeaders) {
  for (const [name, value] of Object.entries(securityHeaders)) {
    res.setHeader(name, value);
  }
}

function sendPlainError(res, method, statusCode, message, securityHeaders, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded) {
    return;
  }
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

function parseConnectionHeaderTokens(connectionValue) {
  const tokens = new Set();
  const values = Array.isArray(connectionValue) ? connectionValue : [connectionValue];
  for (const raw of values) {
    if (typeof raw !== 'string') continue;
    for (const part of raw.split(',')) {
      const token = part.trim().toLowerCase();
      if (token) tokens.add(token);
    }
  }
  return tokens;
}

function parsePositiveIntOption(value, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 1) {
    throw new Error(`Invalid numeric server option: ${String(value)}`);
  }
  return Math.floor(value);
}

function validateOriginFormRequestTarget(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > 8192) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }
  if (/[\x00-\x20\x7f#]/.test(rawUrl)) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }
  if (!rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }

  const qIndex = rawUrl.indexOf('?');
  const rawPath = qIndex === -1 ? rawUrl : rawUrl.slice(0, qIndex);
  const hasQuery = qIndex !== -1;
  const rawQuery = hasQuery ? rawUrl.slice(qIndex + 1) : '';

  if (rawPath.includes('//')) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }
  if (hasQuery && /%(?![0-9A-Fa-f]{2})/.test(rawQuery)) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }

  const rawSegments = rawPath.split('/').slice(1);
  if (rawPath.length > 1 && rawPath.endsWith('/') && rawSegments[rawSegments.length - 1] === '') {
    rawSegments.pop();
  }

  const decodedSegments = [];
  for (const seg of rawSegments) {
    let decoded;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return { ok: false, statusCode: 400, message: 'Bad Request' };
    }
    if (
      decoded.includes('\0') ||
      decoded.includes('/') ||
      decoded.includes('\\') ||
      /[\x00-\x1f\x7f]/.test(decoded) ||
      decoded === '.' ||
      decoded === '..'
    ) {
      return { ok: false, statusCode: 403, message: 'Forbidden' };
    }
    decodedSegments.push(decoded);
  }

  return {
    ok: true,
    rawPath,
    hasQuery,
    rawQuery,
    decodedSegments,
    trailingSlash: rawPath.length > 1 && rawPath.endsWith('/') ? '/' : '',
  };
}

function validateAndParseContentLength(reqHeaders) {
  const clHeader = reqHeaders['content-length'];
  const teHeader = reqHeaders['transfer-encoding'];
  const hasTe =
    teHeader !== undefined &&
    (Array.isArray(teHeader) ? teHeader.some((v) => String(v).trim() !== '') : String(teHeader).trim() !== '');

  if (clHeader === undefined) {
    return { ok: true, declaredLength: null, hasTransferEncoding: hasTe };
  }

  const values = (Array.isArray(clHeader) ? clHeader : [clHeader]).flatMap((entry) =>
    String(entry)
      .split(',')
      .map((s) => s.trim()),
  );
  if (values.length === 0 || values.some((v) => !/^\d+$/.test(v))) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }

  const parsedSet = new Set(values.map((v) => Number.parseInt(v, 10)));
  if (parsedSet.size !== 1) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }
  const [declaredLength] = parsedSet;
  if (!Number.isSafeInteger(declaredLength) || declaredLength < 0) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }
  if (hasTe) {
    return { ok: false, statusCode: 400, message: 'Bad Request' };
  }
  return { ok: true, declaredLength, hasTransferEncoding: false };
}

class BoundedBodyError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

async function readBoundedIncomingBody(req, method, maxBytes, timeoutMs) {
  const framing = validateAndParseContentLength(req.headers ?? {});
  if (!framing.ok) {
    throw new BoundedBodyError(400, 'Bad Request');
  }

  const bodyDisallowed = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  if (bodyDisallowed) {
    if (framing.hasTransferEncoding || (framing.declaredLength !== null && framing.declaredLength > 0)) {
      throw new BoundedBodyError(400, 'Bad Request');
    }
  } else if (framing.declaredLength !== null && framing.declaredLength > maxBytes) {
    throw new BoundedBodyError(413, 'Payload Too Large');
  }

  if (typeof req[Symbol.asyncIterator] !== 'function') {
    return undefined;
  }

  const chunks = [];
  let totalBytes = 0;

  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      if (typeof req.pause === 'function') req.pause();
      reject(new BoundedBodyError(408, 'Request Timeout'));
    }, timeoutMs);

    const onData = (chunk) => {
      if (settled) return;
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk);
      if (buf.length === 0) return;

      if (bodyDisallowed) {
        settled = true;
        cleanup();
        if (typeof req.pause === 'function') req.pause();
        reject(new BoundedBodyError(400, 'Bad Request'));
        return;
      }

      totalBytes += buf.length;
      if (totalBytes > maxBytes || (framing.declaredLength !== null && totalBytes > framing.declaredLength)) {
        settled = true;
        cleanup();
        if (typeof req.pause === 'function') req.pause();
        reject(new BoundedBodyError(413, 'Payload Too Large'));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      if (framing.declaredLength !== null && totalBytes < framing.declaredLength) {
        reject(new BoundedBodyError(400, 'Bad Request'));
        return;
      }
      resolve(chunks.length > 0 ? Buffer.concat(chunks, totalBytes) : undefined);
    };

    const onAborted = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new BoundedBodyError(499, 'Client Closed Request'));
    };

    const onError = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new BoundedBodyError(400, 'Bad Request'));
    };

    function cleanup() {
      clearTimeout(timer);
      if (typeof req.off === 'function') {
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('aborted', onAborted);
        req.off('error', onError);
      }
    }

    if (typeof req.on === 'function') {
      req.on('data', onData);
      req.on('end', onEnd);
      req.on('aborted', onAborted);
      req.on('error', onError);
    } else {
      onEnd();
    }
  });
}

function buildValidatedProxyPath(parsedTarget) {
  const firstSegment = parsedTarget.decodedSegments[0];
  const fixedPrefix = firstSegment === 'api' ? '/api' : firstSegment === 'health' ? '/health' : '';
  if (!fixedPrefix) {
    throw new BoundedBodyError(404, 'Not Found');
  }

  const tailSegments = parsedTarget.decodedSegments.slice(1).map((seg) => encodeURIComponent(seg));
  const safePathname =
    tailSegments.length > 0
      ? `${fixedPrefix}/${tailSegments.join('/')}${parsedTarget.trailingSlash}`
      : `${fixedPrefix}${parsedTarget.trailingSlash}`;

  let safeQuery = '';
  if (parsedTarget.hasQuery && parsedTarget.rawQuery.length > 0) {
    const sp = new URLSearchParams(parsedTarget.rawQuery);
    const rebuilt = [];
    for (const [key, value] of sp.entries()) {
      rebuilt.push(`${encodeURIComponent(key)}=${encodeURIComponent(value)}`);
    }
    if (rebuilt.length > 0) {
      safeQuery = `?${rebuilt.join('&')}`;
    }
  }

  return `${safePathname}${safeQuery}`;
}

function isPathInsideRoot(rootReal, candidateReal) {
  const normalizedRoot = process.platform === 'win32' ? rootReal.toLowerCase() : rootReal;
  const normalizedCandidate =
    process.platform === 'win32' ? candidateReal.toLowerCase() : candidateReal;
  const rel = path.relative(normalizedRoot, normalizedCandidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function resolveContainedFilePath(canonicalDistRoot, decodedSegments, fallbackIndex = false) {
  const targetRel = fallbackIndex ? 'index.html' : decodedSegments.join('/');
  if (!targetRel) {
    const candidate = path.join(canonicalDistRoot, 'index.html');
    return resolveContainedExistingFile(canonicalDistRoot, candidate);
  }
  const candidate = path.resolve(canonicalDistRoot, targetRel);
  if (!isPathInsideRoot(canonicalDistRoot, candidate)) {
    return { status: 'escape' };
  }
  return resolveContainedExistingFile(canonicalDistRoot, candidate);
}

function resolveContainedExistingFile(canonicalDistRoot, candidatePath) {
  const rootPrefix = canonicalDistRoot.endsWith(path.sep)
    ? canonicalDistRoot
    : `${canonicalDistRoot}${path.sep}`;
  if (
    (candidatePath !== canonicalDistRoot && !candidatePath.startsWith(rootPrefix)) ||
    !isPathInsideRoot(canonicalDistRoot, candidatePath)
  ) {
    return { status: 'escape' };
  }

  let lstat;
  try {
    lstat = fs.lstatSync(candidatePath);
  } catch {
    // Also detect broken symlinks or symlinked parent directories escaping canonicalDistRoot.
    const parentReal = resolveClosestExistingParent(canonicalDistRoot, path.dirname(candidatePath));
    if (parentReal === null) {
      return { status: 'escape' };
    }
    return { status: 'missing' };
  }

  let realPath;
  try {
    realPath = fs.realpathSync(candidatePath);
  } catch {
    return lstat.isSymbolicLink() ? { status: 'escape' } : { status: 'missing' };
  }

  if (
    (realPath !== canonicalDistRoot && !realPath.startsWith(rootPrefix)) ||
    !isPathInsideRoot(canonicalDistRoot, realPath)
  ) {
    return { status: 'escape' };
  }

  let stat;
  try {
    stat = fs.statSync(realPath);
  } catch {
    return { status: 'missing' };
  }

  if (!stat.isFile()) {
    return { status: 'not_file' };
  }

  return { status: 'ok', realPath };
}

function resolveClosestExistingParent(canonicalDistRoot, dirPath) {
  let current = dirPath;
  while (true) {
    if (fs.existsSync(current)) {
      try {
        const real = fs.realpathSync(current);
        return isPathInsideRoot(canonicalDistRoot, real) ? real : null;
      } catch {
        return null;
      }
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

function readContainedFileBuffer(canonicalDistRoot, realPath) {
  const rootPrefix = canonicalDistRoot.endsWith(path.sep)
    ? canonicalDistRoot
    : `${canonicalDistRoot}${path.sep}`;
  if (
    realPath === canonicalDistRoot ||
    !realPath.startsWith(rootPrefix) ||
    !isPathInsideRoot(canonicalDistRoot, realPath)
  ) {
    throw new BoundedBodyError(403, 'Forbidden');
  }
  const fd = fs.openSync(realPath, 'r');
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > DEFAULT_MAX_STATIC_FILE_BYTES) {
      throw new BoundedBodyError(403, 'Forbidden');
    }
    const currentReal = fs.realpathSync(realPath);
    if (!isPathInsideRoot(canonicalDistRoot, currentReal)) {
      throw new BoundedBodyError(403, 'Forbidden');
    }
    const buf = Buffer.allocUnsafe(stat.size);
    let offset = 0;
    while (offset < stat.size) {
      const bytesRead = fs.readSync(fd, buf, offset, stat.size - offset, null);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    return offset === stat.size ? buf : buf.subarray(0, offset);
  } finally {
    fs.closeSync(fd);
  }
}

async function proxyApiRequest(req, res, upstream, parsedTarget, securityHeaders, limits) {
  const method = (req.method ?? 'GET').toUpperCase();
  if (!ALLOWED_PROXY_METHODS.has(method)) {
    sendPlainError(res, method, 405, 'Method Not Allowed', securityHeaders, {
      Allow: Array.from(ALLOWED_PROXY_METHODS).join(', '),
    });
    return;
  }

  const outboundPath = buildValidatedProxyPath(parsedTarget);
  const checkUrl = new URL(outboundPath, upstream.origin);
  if (
    checkUrl.origin !== upstream.origin ||
    !(
      checkUrl.pathname === '/api' ||
      checkUrl.pathname.startsWith('/api/') ||
      checkUrl.pathname === '/health' ||
      checkUrl.pathname.startsWith('/health/')
    )
  ) {
    sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
    return;
  }

  let body;
  try {
    body = await readBoundedIncomingBody(
      req,
      method,
      limits.maxProxyBodyBytes,
      limits.bodyReadTimeoutMs,
    );
  } catch (err) {
    if (err instanceof BoundedBodyError) {
      if (err.statusCode === 499) return;
      if (typeof res.once === 'function') {
        res.once('finish', () => {
          if (typeof req.destroy === 'function') req.destroy();
        });
      }
      sendPlainError(res, method, err.statusCode, err.message, securityHeaders, {
        Connection: 'close',
      });
      return;
    }
    sendPlainError(res, method, 400, 'Bad Request', securityHeaders, {
      Connection: 'close',
    });
    return;
  }

  const reqConnTokens = parseConnectionHeaderTokens(req.headers?.['connection']);
  const outboundHeaders = {};
  for (const [key, val] of Object.entries(req.headers ?? {})) {
    const lower = key.toLowerCase();
    if (
      val === undefined ||
      STATIC_HOP_BY_HOP_HEADERS.has(lower) ||
      UNTRUSTED_FORWARDING_HEADERS.has(lower) ||
      reqConnTokens.has(lower)
    ) {
      continue;
    }
    outboundHeaders[lower] = val;
  }
  outboundHeaders['host'] = upstream.hostHeader;
  if (body !== undefined) {
    outboundHeaders['content-length'] = String(body.length);
  } else if (method === 'POST' || method === 'PATCH' || method === 'DELETE') {
    outboundHeaders['content-length'] = '0';
  }

  const requestFn = upstream.scheme === 'https:' ? https.request : http.request;

  await new Promise((resolve) => {
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(upstreamTimer);
      if (typeof req.off === 'function') req.off('aborted', onClientAbort);
      if (typeof res.off === 'function') res.off('close', onClientAbort);
      resolve();
    };

    const upstreamReq = requestFn(
      {
        protocol: upstream.scheme,
        hostname: upstream.hostname,
        port: upstream.port,
        method,
        path: outboundPath,
        headers: outboundHeaders,
      },
      (upstreamRes) => {
        const resConnTokens = parseConnectionHeaderTokens(upstreamRes.headers['connection']);
        const upstreamClRaw = upstreamRes.headers['content-length'];
        if (upstreamClRaw !== undefined) {
          const parsedCl = Number.parseInt(String(upstreamClRaw), 10);
          if (Number.isFinite(parsedCl) && parsedCl > limits.maxProxyResponseBytes) {
            upstreamRes.destroy();
            sendPlainError(res, method, 502, 'Bad Gateway', securityHeaders);
            finish();
            return;
          }
        }

        const statusCode = upstreamRes.statusCode ?? 502;
        const headerlessBodyStatus =
          method === 'HEAD' || statusCode === 204 || statusCode === 304 || (statusCode >= 100 && statusCode < 200);

        for (const [key, val] of Object.entries(upstreamRes.headers)) {
          const lower = key.toLowerCase();
          if (
            val === undefined ||
            lower === 'set-cookie' ||
            RESPONSE_HOP_BY_HOP_HEADERS.has(lower) ||
            resConnTokens.has(lower)
          ) {
            continue;
          }
          res.setHeader(key, val);
        }
        if (upstreamRes.headers['set-cookie']) {
          res.setHeader('Set-Cookie', upstreamRes.headers['set-cookie']);
        }

        if (headerlessBodyStatus) {
          res.writeHead(statusCode);
          upstreamRes.resume();
          res.end();
          finish();
          return;
        }

        let headersWritten = false;
        let receivedResponseBytes = 0;

        const ensureHeaders = () => {
          if (!headersWritten && !res.headersSent) {
            res.writeHead(statusCode);
            headersWritten = true;
          }
        };

        upstreamRes.on('data', (chunk) => {
          if (finished) return;
          const buf = typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk);
          receivedResponseBytes += buf.length;
          if (receivedResponseBytes > limits.maxProxyResponseBytes) {
            upstreamRes.destroy();
            upstreamReq.destroy();
            if (!res.headersSent) {
              sendPlainError(res, method, 502, 'Bad Gateway', securityHeaders);
            } else if (typeof res.destroy === 'function') {
              res.destroy();
            } else {
              res.end();
            }
            finish();
            return;
          }

          ensureHeaders();
          if (typeof res.write === 'function') {
            const canContinue = res.write(buf);
            if (!canContinue && typeof upstreamRes.pause === 'function') {
              upstreamRes.pause();
              if (typeof res.once === 'function') {
                res.once('drain', () => {
                  if (!finished && typeof upstreamRes.resume === 'function') {
                    upstreamRes.resume();
                  }
                });
              }
            }
          }
        });

        upstreamRes.on('end', () => {
          if (finished) return;
          ensureHeaders();
          res.end();
          finish();
        });

        upstreamRes.on('aborted', () => {
          if (finished) return;
          if (!res.headersSent) {
            sendPlainError(res, method, 502, 'Bad Gateway', securityHeaders);
          } else if (typeof res.destroy === 'function') {
            res.destroy();
          } else {
            res.end();
          }
          finish();
        });

        upstreamRes.on('error', () => {
          if (finished) return;
          if (!res.headersSent) {
            sendPlainError(res, method, 502, 'Bad Gateway', securityHeaders);
          } else if (typeof res.destroy === 'function') {
            res.destroy();
          } else {
            res.end();
          }
          finish();
        });
      },
    );

    const upstreamTimer = setTimeout(() => {
      if (finished) return;
      upstreamReq.destroy(new Error('Upstream timeout'));
      if (!res.headersSent) {
        sendPlainError(res, method, 504, 'Gateway Timeout', securityHeaders);
      } else if (typeof res.destroy === 'function') {
        res.destroy();
      } else {
        res.end();
      }
      finish();
    }, limits.proxyTimeoutMs);

    const onClientAbort = () => {
      if (finished || res.writableEnded) return;
      upstreamReq.destroy();
      finish();
    };

    if (typeof req.on === 'function') {
      req.on('aborted', onClientAbort);
    }
    if (typeof res.on === 'function') {
      res.on('close', onClientAbort);
    }

    upstreamReq.on('error', () => {
      if (finished) return;
      if (!res.headersSent) {
        sendPlainError(res, method, 502, 'Upstream API Unavailable', securityHeaders);
      } else if (typeof res.destroy === 'function') {
        res.destroy();
      } else {
        res.end();
      }
      finish();
    });

    if (body !== undefined && body.length > 0) {
      upstreamReq.write(body);
    }
    upstreamReq.end();
  });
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

  const limits = {
    maxProxyBodyBytes: parsePositiveIntOption(
      options.maxProxyBodyBytes,
      DEFAULT_MAX_PROXY_BODY_BYTES,
    ),
    maxProxyResponseBytes: parsePositiveIntOption(
      options.maxProxyResponseBytes,
      DEFAULT_MAX_PROXY_RESPONSE_BYTES,
    ),
    proxyTimeoutMs: parsePositiveIntOption(options.proxyTimeoutMs, DEFAULT_PROXY_TIMEOUT_MS),
    bodyReadTimeoutMs: parsePositiveIntOption(
      options.bodyReadTimeoutMs,
      DEFAULT_BODY_READ_TIMEOUT_MS,
    ),
  };

  const upstream =
    options.apiProxyTarget !== undefined && options.apiProxyTarget !== ''
      ? parseTrustedUpstreamOrigin(options.apiProxyTarget)
      : null;

  const method = (req.method ?? 'GET').toUpperCase();
  const parsedTarget = validateOriginFormRequestTarget(req.url ?? '/');
  if (!parsedTarget.ok) {
    sendPlainError(res, method, parsedTarget.statusCode, parsedTarget.message, securityHeaders);
    return;
  }

  const firstSegment = parsedTarget.decodedSegments[0];
  if (upstream && (firstSegment === 'api' || firstSegment === 'health')) {
    await proxyApiRequest(req, res, upstream, parsedTarget, securityHeaders, limits);
    return;
  }

  if (method !== 'GET' && method !== 'HEAD') {
    sendPlainError(res, method, 405, 'Method Not Allowed', securityHeaders, {
      Allow: 'GET, HEAD',
    });
    return;
  }

  let canonicalDistRoot;
  try {
    canonicalDistRoot = fs.realpathSync(distDir);
  } catch {
    sendPlainError(res, method, 404, 'Not Found', securityHeaders);
    return;
  }

  let fileToServe = null;
  let isAssetFile = false;

  if (parsedTarget.decodedSegments.length === 0) {
    const indexCheck = resolveContainedFilePath(canonicalDistRoot, [], true);
    if (indexCheck.status === 'escape') {
      sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
      return;
    }
    if (indexCheck.status !== 'ok') {
      sendPlainError(res, method, 404, 'Not Found', securityHeaders);
      return;
    }
    fileToServe = indexCheck.realPath;
  } else {
    const fileCheck = resolveContainedFilePath(canonicalDistRoot, parsedTarget.decodedSegments);
    if (fileCheck.status === 'escape') {
      sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
      return;
    }
    if (fileCheck.status === 'ok') {
      fileToServe = fileCheck.realPath;
      isAssetFile = firstSegment === 'assets';
    } else {
      const ext = path.posix.extname(`/${parsedTarget.decodedSegments.join('/')}`);
      const isNonSpaPrefix =
        firstSegment === 'assets' || firstSegment === 'api' || firstSegment === 'health';
      if (isNonSpaPrefix || (ext !== '' && ext !== '.html')) {
        sendPlainError(res, method, 404, 'Not Found', securityHeaders);
        return;
      }

      const fallbackCheck = resolveContainedFilePath(canonicalDistRoot, [], true);
      if (fallbackCheck.status === 'escape') {
        sendPlainError(res, method, 403, 'Forbidden', securityHeaders);
        return;
      }
      if (fallbackCheck.status !== 'ok') {
        sendPlainError(res, method, 404, 'Not Found', securityHeaders);
        return;
      }
      fileToServe = fallbackCheck.realPath;
    }
  }

  let content;
  try {
    content = readContainedFileBuffer(canonicalDistRoot, fileToServe);
  } catch (err) {
    if (err instanceof BoundedBodyError) {
      sendPlainError(res, method, err.statusCode, err.message, securityHeaders);
      return;
    }
    sendPlainError(res, method, 404, 'Not Found', securityHeaders);
    return;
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
  res.setHeader('Content-Length', String(content.length));
  res.writeHead(200);
  if (method === 'HEAD') {
    res.end();
    return;
  }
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

  if (options.apiProxyTarget !== undefined && options.apiProxyTarget !== '') {
    parseTrustedUpstreamOrigin(options.apiProxyTarget);
  }

  const handlerOptions = {
    distDir: path.resolve(options.distDir),
    apiProxyTarget: options.apiProxyTarget,
    maxProxyBodyBytes: options.maxProxyBodyBytes,
    maxProxyResponseBytes: options.maxProxyResponseBytes,
    proxyTimeoutMs: options.proxyTimeoutMs,
    bodyReadTimeoutMs: options.bodyReadTimeoutMs,
    securityHeaders,
  };

  const server = http.createServer((req, res) => {
    void handleFrontendDistRequest(req, res, handlerOptions).catch(() => {
      const method = (req.method ?? 'GET').toUpperCase();
      if (!res.headersSent) {
        sendPlainError(res, method, 500, 'Internal Server Error', securityHeaders);
      } else if (typeof res.destroy === 'function') {
        res.destroy();
      } else {
        res.end();
      }
    });
  });

  server.headersTimeout = parsePositiveIntOption(options.headersTimeoutMs, 15_000);
  server.requestTimeout = parsePositiveIntOption(options.requestTimeoutMs, 30_000);
  server.keepAliveTimeout = parsePositiveIntOption(options.keepAliveTimeoutMs, 5_000);
  server.maxHeadersCount = 100;

  return server;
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
  const httpsEnabled = process.env['WEB_HTTPS'] === 'true';

  const server = createFrontendDistServer({
    distDir,
    apiProxyTarget,
    https: httpsEnabled,
  });

  server.listen(port, host, () => {
    console.log(`SecureFlow hardened frontend server listening on http://${host}:${port}`);
  });

  let shuttingDown = false;
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      if (shuttingDown) {
        return;
      }
      shuttingDown = true;
      const forceTimer = setTimeout(() => {
        console.error(`Forced frontend server shutdown timeout reached on ${sig}`);
        process.exit(1);
      }, 10_000);
      forceTimer.unref();

      server.close((err) => {
        clearTimeout(forceTimer);
        if (err) {
          console.error('Error closing frontend server:', err);
          process.exit(1);
        }
        process.exit(0);
      });
      server.closeIdleConnections?.();
    });
  }
}
