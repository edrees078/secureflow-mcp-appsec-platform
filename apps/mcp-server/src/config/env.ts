import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { z } from 'zod';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cwdEnvPath = path.resolve(process.cwd(), '.env');
const rootEnvPath = path.resolve(__dirname, '../../../../.env');

if (fs.existsSync(cwdEnvPath)) {
  dotenv.config({ path: cwdEnvPath });
} else if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

export const DEV_DEFAULT_DATABASE_URL =
  'postgresql://secureflow:secureflow_dev_password_change_me@127.0.0.1:5433/secureflow_dev?schema=public';

export const DEFAULT_MCP_PORT = 3001;
export const DEFAULT_MCP_HOST = '127.0.0.1';
export const DEFAULT_MCP_RESOURCE_PATH = '/mcp';
export const DEFAULT_MCP_LOGICAL_AUDIENCE = 'secureflow-mcp';
export const DEFAULT_MCP_ALLOWED_CLIENT_ID = 'secureflow-mcp-client';
export const DEFAULT_MCP_REQUIRED_SCOPE = 'mcp:tools:read';
export const DEFAULT_MAX_REQUEST_BODY_SIZE = 262_144; // 256 KiB
export const DEFAULT_MCP_RATE_LIMIT_WINDOW_MS = 60_000;
export const DEFAULT_MCP_RATE_LIMIT_MAX = 120;
export const DEFAULT_MCP_PRM_RATE_LIMIT_MAX = 120;
export const MAX_MCP_TRUST_PROXY_HOPS = 10;

export interface McpRateLimitConfig {
  readonly windowMs: number;
  readonly maxRequests: number;
  readonly prmMaxRequests: number;
}

export interface McpOAuthResourceConfig {
  readonly issuerUrl: string;
  readonly jwksUri: string;
  readonly expectedAudiences: readonly string[];
  readonly allowedClientIds: readonly string[];
  readonly disallowedClientIds: readonly string[];
  readonly requiredScopes: readonly string[];
  readonly clockToleranceSeconds: number;
  readonly allowInsecureHttp: boolean;
  readonly requestTimeoutSeconds: number;
}

export interface McpRuntimeConfig {
  readonly mode: 'development' | 'test' | 'production';
  readonly host: string;
  readonly port: number;
  readonly databaseUrl: string;
  readonly resourceServerUrl: URL;
  readonly resourceName: string;
  readonly allowedHosts: readonly string[];
  readonly allowedOrigins: readonly string[];
  readonly maxRequestBodySize: number;
  readonly trustProxyHops?: number;
  readonly logLevel: 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace' | 'silent';
  readonly rateLimit: McpRateLimitConfig;
  readonly oauth: McpOAuthResourceConfig;
}

const strictRateLimitInt = (minValue: number, maxValue: number, defaultValue: number) =>
  z.preprocess(
    (val) => {
      if (val === undefined || val === null) return undefined;
      if (typeof val === 'string') {
        const trimmed = val.trim();
        return trimmed.length === 0 ? undefined : trimmed;
      }
      return val;
    },
    z
      .union([z.number().int(), z.string().regex(/^\d+$/, 'Must be a positive base-10 integer').transform((v) => Number(v))])
      .pipe(z.number().int().min(minValue).max(maxValue))
      .default(defaultValue),
  );

const RawMcpEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  MCP_HOST: z.string().trim().min(1).default(DEFAULT_MCP_HOST),
  MCP_PORT: z.coerce
    .number()
    .int('MCP_PORT must be an integer')
    .min(1, 'MCP_PORT must be >= 1')
    .max(65535, 'MCP_PORT must be <= 65535')
    .default(DEFAULT_MCP_PORT),
  DATABASE_URL: z.string().trim().optional(),
  MCP_RESOURCE_URL: z.string().trim().optional(),
  MCP_RESOURCE_NAME: z.string().trim().min(1).max(200).default('SecureFlow MCP Resource Server'),
  MCP_EXPECTED_AUDIENCES: z.string().trim().optional(),
  MCP_ALLOWED_CLIENT_IDS: z.string().trim().optional(),
  MCP_REQUIRED_SCOPES: z.string().trim().optional(),
  MCP_ALLOWED_HOSTS: z.string().trim().optional(),
  MCP_ALLOWED_ORIGINS: z.string().trim().optional(),
  MCP_MAX_BODY_BYTES: z.coerce
    .number()
    .int()
    .min(1024, 'MCP_MAX_BODY_BYTES must be >= 1024')
    .max(4_194_304, 'MCP_MAX_BODY_BYTES must be <= 4194304')
    .default(DEFAULT_MAX_REQUEST_BODY_SIZE),
  OIDC_ISSUER_URL: z.string().trim().optional(),
  MCP_JWKS_URI: z.string().trim().optional(),
  OIDC_CLOCK_TOLERANCE_SECONDS: z.coerce
    .number()
    .int()
    .min(0)
    .max(300)
    .default(30),
  OIDC_ALLOW_INSECURE_HTTP: z.enum(['true', 'false']).optional(),
  OIDC_REQUEST_TIMEOUT_SECONDS: z.coerce
    .number()
    .int()
    .min(1)
    .max(30)
    .default(5),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
    .optional(),
  MCP_RATE_LIMIT_WINDOW_MS: strictRateLimitInt(100, 86_400_000, DEFAULT_MCP_RATE_LIMIT_WINDOW_MS),
  MCP_RATE_LIMIT_MAX: strictRateLimitInt(1, 100_000, DEFAULT_MCP_RATE_LIMIT_MAX),
  MCP_PRM_RATE_LIMIT_MAX: strictRateLimitInt(1, 100_000, DEFAULT_MCP_PRM_RATE_LIMIT_MAX),
  TRUST_PROXY_HOPS: strictRateLimitInt(0, MAX_MCP_TRUST_PROXY_HOPS, 0),
});

function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '::1' || lower === '[::1]';
}

function normalizeUrlWithoutTrailingSlash(rawUrl: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label}: '${rawUrl}' is not a valid URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Invalid ${label}: protocol must be http: or https:`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Invalid ${label}: embedded credentials are forbidden`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`Invalid ${label}: query parameters and fragments are forbidden`);
  }
  const cleanHref = parsed.href.endsWith('/') && parsed.pathname !== '/'
    ? parsed.href.slice(0, -1)
    : parsed.href;
  return new URL(cleanHref);
}

function parseCommaOrSpaceSeparated(raw: string | undefined, defaults: readonly string[]): string[] {
  if (!raw || raw.trim().length === 0) {
    return [...defaults];
  }
  const items = raw
    .split(/[,\s]+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  return items.length > 0 ? Array.from(new Set(items)) : [...defaults];
}

/**
 * Validates and constructs the immutable runtime configuration for the SecureFlow MCP Resource Server.
 *
 * Security Invariants (Phase 6 — P6-01 to P6-03):
 * 1. Production mode strictly requires HTTPS for both `resourceServerUrl` and `oauth.issuerUrl`
 *    and forbids `allowInsecureHttp = true` or `localhost`/`127.0.0.1` issuer URLs.
 * 2. Canonical MCP resource URI must include an explicit resource path (e.g. `/mcp`) with no
 *    query string or fragment, per RFC 8707 and RFC 9728.
 * 3. Expected audiences never accept generic or BFF-only audiences (`secureflow-bff`, `account`).
 * 4. Requires at least one least-privilege scope (`mcp:tools:read` by default).
 */
export function loadMcpConfig(
  rawEnv: Record<string, string | undefined> = process.env,
): McpRuntimeConfig {
  const parsedResult = RawMcpEnvSchema.safeParse(rawEnv);
  if (!parsedResult.success) {
    const formatted = parsedResult.error.issues
      .map((issue) => `  - ${issue.path.join('.') || 'env'}: ${issue.message}`)
      .join('\n');
    throw new Error(`MCP Server configuration validation failed:\n${formatted}`);
  }

  const data = parsedResult.data;
  const mode = data.NODE_ENV;

  // 1. Validate Database URL
  const rawDbUrl = data.DATABASE_URL?.trim();
  if (mode === 'production' && !rawDbUrl) {
    throw new Error('DATABASE_URL is required in production environment');
  }
  const databaseUrl = rawDbUrl && rawDbUrl.length > 0 ? rawDbUrl : DEV_DEFAULT_DATABASE_URL;
  let parsedDbUrl: URL;
  try {
    parsedDbUrl = new URL(databaseUrl);
  } catch {
    throw new Error('DATABASE_URL must be a valid PostgreSQL connection URL');
  }
  if (parsedDbUrl.protocol !== 'postgresql:' && parsedDbUrl.protocol !== 'postgres:') {
    throw new Error('DATABASE_URL must start with postgresql:// or postgres://');
  }
  const dbName = parsedDbUrl.pathname.replace(/^\//, '');
  if (!dbName) {
    throw new Error('DATABASE_URL must specify a database name');
  }
  if (mode === 'production' && dbName === 'secureflow_test') {
    throw new Error('Production MCP server cannot target test database secureflow_test');
  }

  // 2. Validate allowInsecureHttp
  const allowInsecureHttp =
    data.OIDC_ALLOW_INSECURE_HTTP !== undefined
      ? data.OIDC_ALLOW_INSECURE_HTTP === 'true'
      : mode !== 'production';

  if (mode === 'production' && allowInsecureHttp) {
    throw new Error('OIDC_ALLOW_INSECURE_HTTP=true is strictly forbidden when NODE_ENV=production');
  }

  // 3. Validate Canonical MCP Resource Server URL (RFC 8707 / RFC 9728)
  const defaultResourceUrl = `http://${data.MCP_HOST === '0.0.0.0' ? '127.0.0.1' : data.MCP_HOST}:${data.MCP_PORT}${DEFAULT_MCP_RESOURCE_PATH}`;
  const rawResourceUrl =
    data.MCP_RESOURCE_URL && data.MCP_RESOURCE_URL.length > 0
      ? data.MCP_RESOURCE_URL
      : mode === 'production'
        ? ''
        : defaultResourceUrl;

  if (!rawResourceUrl) {
    throw new Error('MCP_RESOURCE_URL is required when NODE_ENV=production');
  }

  const resourceServerUrl = normalizeUrlWithoutTrailingSlash(rawResourceUrl, 'MCP_RESOURCE_URL');
  if (resourceServerUrl.pathname === '/' || resourceServerUrl.pathname.trim().length === 0) {
    throw new Error(
      `Invalid MCP_RESOURCE_URL '${resourceServerUrl.href}': path must be a canonical MCP endpoint such as '/mcp'`,
    );
  }
  if (mode === 'production') {
    if (resourceServerUrl.protocol !== 'https:') {
      throw new Error('MCP_RESOURCE_URL must use https:// in production');
    }
    if (isLoopbackHostname(resourceServerUrl.hostname)) {
      throw new Error('MCP_RESOURCE_URL cannot use localhost or loopback in production');
    }
  } else if (resourceServerUrl.protocol !== 'https:' && !allowInsecureHttp) {
    throw new Error(
      'MCP_RESOURCE_URL must use https:// unless OIDC_ALLOW_INSECURE_HTTP=true in non-production',
    );
  }

  // 4. Validate OIDC / OAuth 2.1 Issuer URL & JWKS URI
  const defaultIssuerUrl = 'http://127.0.0.1:8080/realms/secureflow';
  const rawIssuerUrl =
    data.OIDC_ISSUER_URL && data.OIDC_ISSUER_URL.length > 0
      ? data.OIDC_ISSUER_URL
      : mode === 'production'
        ? ''
        : defaultIssuerUrl;

  if (!rawIssuerUrl) {
    throw new Error('OIDC_ISSUER_URL is required when NODE_ENV=production');
  }

  const issuerUrlObj = normalizeUrlWithoutTrailingSlash(rawIssuerUrl, 'OIDC_ISSUER_URL');
  if (mode === 'production') {
    if (issuerUrlObj.protocol !== 'https:') {
      throw new Error('OIDC_ISSUER_URL must use https:// in production');
    }
    if (isLoopbackHostname(issuerUrlObj.hostname)) {
      throw new Error('OIDC_ISSUER_URL cannot use localhost or loopback in production');
    }
  } else if (issuerUrlObj.protocol !== 'https:' && !allowInsecureHttp) {
    throw new Error(
      'OIDC_ISSUER_URL must use https:// unless OIDC_ALLOW_INSECURE_HTTP=true in non-production',
    );
  }

  const issuerUrl = issuerUrlObj.href;
  const rawJwksUri =
    data.MCP_JWKS_URI && data.MCP_JWKS_URI.length > 0
      ? data.MCP_JWKS_URI
      : `${issuerUrl}/protocol/openid-connect/certs`;
  const jwksUriObj = normalizeUrlWithoutTrailingSlash(rawJwksUri, 'MCP_JWKS_URI');
  if (mode === 'production' && jwksUriObj.protocol !== 'https:') {
    throw new Error('MCP_JWKS_URI must use https:// in production');
  }

  // 5. Validate Expected Audiences (strict canonical RFC 8707 resource binding & isolation from BFF)
  const expectedAudiences = parseCommaOrSpaceSeparated(data.MCP_EXPECTED_AUDIENCES, [
    resourceServerUrl.href,
  ]);
  const forbiddenAudiences = new Set(['secureflow-bff', 'account', 'master-realm', 'security-admin-console']);
  for (const aud of expectedAudiences) {
    if (forbiddenAudiences.has(aud.toLowerCase())) {
      throw new Error(
        `Invalid MCP_EXPECTED_AUDIENCES: audience '${aud}' is reserved for non-MCP clients and cannot be trusted by the MCP resource server`,
      );
    }
  }

  // 5b. Validate Allowed OAuth Client IDs (explicit client allowlist)
  const allowedClientIds = parseCommaOrSpaceSeparated(data.MCP_ALLOWED_CLIENT_IDS, [
    DEFAULT_MCP_ALLOWED_CLIENT_ID,
  ]);
  for (const cid of allowedClientIds) {
    if (forbiddenAudiences.has(cid.toLowerCase())) {
      throw new Error(
        `Invalid MCP_ALLOWED_CLIENT_IDS: client '${cid}' is reserved for non-MCP flows and cannot be authorized for the MCP resource server`,
      );
    }
  }

  // 6. Validate Required Scopes
  const requiredScopes = parseCommaOrSpaceSeparated(data.MCP_REQUIRED_SCOPES, [
    DEFAULT_MCP_REQUIRED_SCOPE,
  ]);
  if (requiredScopes.length === 0) {
    throw new Error('At least one required OAuth scope must be configured for the MCP resource server');
  }

  // 7. Validate Host & Origin Allowlists (DNS Rebinding & Cross-Origin Protection)
  const defaultLocalHosts = ['127.0.0.1', 'localhost', '[::1]'];
  const allowedHosts = parseCommaOrSpaceSeparated(
    data.MCP_ALLOWED_HOSTS,
    mode === 'production' ? [resourceServerUrl.hostname] : defaultLocalHosts,
  );
  const allowedOrigins = parseCommaOrSpaceSeparated(
    data.MCP_ALLOWED_ORIGINS,
    mode === 'production' ? [resourceServerUrl.hostname] : defaultLocalHosts,
  );

  const logLevel =
    data.LOG_LEVEL ??
    (mode === 'test' ? 'silent' : mode === 'development' ? 'debug' : 'info');

  return {
    mode,
    host: data.MCP_HOST,
    port: data.MCP_PORT,
    databaseUrl,
    resourceServerUrl,
    resourceName: data.MCP_RESOURCE_NAME,
    allowedHosts,
    allowedOrigins,
    maxRequestBodySize: data.MCP_MAX_BODY_BYTES,
    trustProxyHops: data.TRUST_PROXY_HOPS,
    logLevel,
    rateLimit: {
      windowMs: data.MCP_RATE_LIMIT_WINDOW_MS,
      maxRequests: data.MCP_RATE_LIMIT_MAX,
      prmMaxRequests: data.MCP_PRM_RATE_LIMIT_MAX,
    },
    oauth: {
      issuerUrl,
      jwksUri: jwksUriObj.href,
      expectedAudiences,
      allowedClientIds,
      disallowedClientIds: ['secureflow-bff'],
      requiredScopes,
      clockToleranceSeconds: data.OIDC_CLOCK_TOLERANCE_SECONDS,
      allowInsecureHttp,
      requestTimeoutSeconds: data.OIDC_REQUEST_TIMEOUT_SECONDS,
    },
  };
}
