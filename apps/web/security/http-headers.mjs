/**
 * Reusable HTTP security-header policy for the SecureFlow React SPA frontend.
 *
 * CSP directives match actual compiled application requirements:
 * - Zero inline scripts or styles in `apps/web/dist/index.html` or React components.
 * - All API requests use relative `/api/v1/*` paths (`credentials: 'same-origin'`).
 * - OIDC login/logout use top-level browser redirects (`window.location.assign`),
 *   not `fetch` (`connect-src`) or cross-origin form submissions (`form-action`).
 * - `Referrer-Policy: same-origin` preserves same-origin `Referer` fallback for BFF
 *   anti-CSRF middleware while preventing cross-origin referrer leakage (including OIDC).
 */

export const FRONTEND_SECURITY_MODES = ['production-bundle', 'dev-hmr'];

function normalizeConnectOrigins(connectOrigins = []) {
  const normalized = [];
  for (const raw of connectOrigins) {
    if (typeof raw !== 'string') continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      continue;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      continue;
    }
    if (!normalized.includes(parsed.origin)) {
      normalized.push(parsed.origin);
    }
  }
  return normalized;
}

/**
 * Builds the strict Content-Security-Policy string for compiled SecureFlow frontend documents.
 */
export function buildFrontendCsp(options = {}) {
  const { connectOrigins = [], https = false } = options;
  const extraConnect = normalizeConnectOrigins(connectOrigins);
  const connectSources = ["'self'", ...extraConnect].join(' ');

  const directives = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    `connect-src ${connectSources}`,
    "img-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ];

  if (https === true) {
    directives.push('upgrade-insecure-requests');
  }

  return directives.join('; ');
}

/**
 * Builds the HTTP security header map for SecureFlow frontend delivery.
 *
 * - `production-bundle` (default): enforces full strict `Content-Security-Policy` plus
 *   `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: same-origin`.
 * - `dev-hmr`: omits only the strict bundle-only `script-src 'self'` CSP so Vite's local
 *   React Refresh HMR inline preamble functions during local development while preserving
 *   clickjacking, MIME-sniffing, and referrer protections.
 */
export function buildFrontendSecurityHeaders(options = {}) {
  const {
    mode = 'production-bundle',
    connectOrigins = [],
    https = false,
    hstsMaxAgeSeconds = 31_536_000,
    hstsIncludeSubDomains = true,
  } = options;

  if (!FRONTEND_SECURITY_MODES.includes(mode)) {
    throw new Error(`Unsupported frontend security header mode: '${String(mode)}'`);
  }

  const headers = {
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
  };

  if (mode === 'production-bundle') {
    headers['Content-Security-Policy'] = buildFrontendCsp({
      connectOrigins,
      https,
    });
  }

  if (https === true) {
    const hstsParts = [`max-age=${Math.max(0, Math.floor(hstsMaxAgeSeconds))}`];
    if (hstsIncludeSubDomains) {
      hstsParts.push('includeSubDomains');
    }
    headers['Strict-Transport-Security'] = hstsParts.join('; ');
  }

  return headers;
}
