import pino, { type Logger } from 'pino';

export const MCP_SENSITIVE_REDACTION_PATHS = [
  'req.headers.authorization',
  'req.headers.cookie',
  'req.headers["set-cookie"]',
  'req.headers["x-csrf-token"]',
  'res.headers["set-cookie"]',
  'headers.authorization',
  'headers.cookie',
  'headers["set-cookie"]',
  'headers["x-csrf-token"]',
  'authorization',
  '*.authorization',
  '*.*.authorization',
  'cookie',
  '*.cookie',
  '*.*.cookie',
  'set-cookie',
  'token',
  '*.token',
  '*.*.token',
  'accessToken',
  '*.accessToken',
  '*.*.accessToken',
  'access_token',
  '*.access_token',
  '*.*.access_token',
  'idToken',
  '*.idToken',
  '*.*.idToken',
  'id_token',
  '*.id_token',
  '*.*.id_token',
  'refreshToken',
  '*.refreshToken',
  '*.*.refreshToken',
  'refresh_token',
  '*.refresh_token',
  '*.*.refresh_token',
  'clientSecret',
  '*.clientSecret',
  '*.*.clientSecret',
  'client_secret',
  '*.client_secret',
  '*.*.client_secret',
  'password',
  '*.password',
  '*.*.password',
  'secret',
  '*.secret',
  '*.*.secret',
  'databaseUrl',
  '*.databaseUrl',
  'connectionString',
  '*.connectionString',
];

const SENSITIVE_KEY_NAMES = new Set([
  'authorization',
  'proxyauthorization',
  'cookie',
  'setcookie',
  'xcsrftoken',
  'token',
  'accesstoken',
  'idtoken',
  'refreshtoken',
  'sessiontoken',
  'rawsessiontoken',
  'rawtxntoken',
  'csrftoken',
  'clientsecret',
  'password',
  'secret',
  'apikey',
  'codeverifier',
  'authorizationcode',
  'databaseurl',
  'connectionstring',
]);

const MAX_REDACTION_DEPTH = 6;

const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const PG_URI_PATTERN = /\bpostgres(?:ql)?:\/\/[^\s"'<>]+/gi;
const KV_SECRET_PATTERN =
  /\b(access_token|id_token|refresh_token|client_secret|code_verifier|password|authorization|sf_session|__Host-sf_session)\s*([=:])\s*([^\s,&"']+)/gi;

/**
 * Redacts embedded Bearer tokens, compact JWTs, database URLs, and key=value secrets
 * from free-form strings without mutating inputs.
 */
export function redactSensitiveStringPatterns(input: string): string {
  return input
    .replace(BEARER_PATTERN, 'Bearer [REDACTED]')
    .replace(JWT_PATTERN, '[REDACTED]')
    .replace(PG_URI_PATTERN, 'postgresql://[REDACTED]')
    .replace(KV_SECRET_PATTERN, '$1$2[REDACTED]');
}

/**
 * Recursively sanitizes structured log values, redacting sensitive keys, embedded tokens,
 * and truncating structures deeper than MAX_REDACTION_DEPTH without mutating caller inputs.
 */
export function sanitizeMcpLogValue(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return redactSensitiveStringPatterns(value);
  }
  if (typeof value !== 'object') {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value instanceof Error) {
    const safeMsg = redactSensitiveStringPatterns(value.message);
    const safeStack = value.stack ? redactSensitiveStringPatterns(value.stack) : undefined;
    const errCopy = new Error(safeMsg);
    errCopy.name = value.name;
    if (safeStack !== undefined) {
      errCopy.stack = safeStack;
    }
    return errCopy;
  }
  if (depth >= MAX_REDACTION_DEPTH) {
    return '[TRUNCATED_MAX_DEPTH]';
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMcpLogValue(item, depth + 1));
  }

  const result: Record<string, unknown> = {};
  for (const [key, entryVal] of Object.entries(value as Record<string, unknown>)) {
    const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (SENSITIVE_KEY_NAMES.has(normalized)) {
      result[key] = '[REDACTED]';
    } else {
      result[key] = sanitizeMcpLogValue(entryVal, depth + 1);
    }
  }
  return result;
}

export function createMcpLogger(
  options?: {
    readonly level?: string;
    readonly destination?: pino.DestinationStream;
  },
): Logger {
  const baseOptions: pino.LoggerOptions = {
    level: options?.level ?? (process.env['NODE_ENV'] === 'test' ? 'silent' : 'info'),
    redact: {
      paths: MCP_SENSITIVE_REDACTION_PATHS,
      censor: '[REDACTED]',
    },
    hooks: {
      logMethod(inputArgs, method) {
        const sanitizedArgs = inputArgs.map((arg) => sanitizeMcpLogValue(arg, 0));
        return method.apply(this, sanitizedArgs as Parameters<typeof method>);
      },
    },
  };

  return options?.destination
    ? pino(baseOptions, options.destination)
    : pino(baseOptions);
}

export const mcpLogger = createMcpLogger();
