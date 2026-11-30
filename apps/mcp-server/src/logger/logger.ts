import pino, { type Logger } from 'pino';
import {
  FindingCategorySchema,
  FindingSeveritySchema,
  FindingStatusSchema,
  MCP_TOOL_NAMES,
  UuidSchema,
} from '@secureflow/schemas';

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
  'description',
  'notes',
  'remediationnotes',
  'taskdescription',
  'justification',
  'prompt',
  'instructions',
  'systemprompt',
]);

const APPROVED_READ_ONLY_TOOL_NAMES: ReadonlySet<string> = new Set([
  MCP_TOOL_NAMES.LIST_MY_FINDINGS,
  MCP_TOOL_NAMES.GET_FINDING_DETAILS,
  MCP_TOOL_NAMES.GET_REMEDIATION_SUMMARY,
]);

const SAFE_NUMERIC_REQUEST_ID_PATTERN = /^[0-9]{1,12}$/;
const MAX_SAFE_NUMERIC_REQUEST_ID = 1_000_000_000;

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

/**
 * Validates and normalizes an MCP tool name for structured logging using an explicit allowlist.
 * Unrecognized or attacker-controlled tool names are replaced with `[UNREGISTERED_TOOL]`.
 */
export function sanitizeLogToolName(rawToolName: unknown): string {
  if (typeof rawToolName === 'string' && APPROVED_READ_ONLY_TOOL_NAMES.has(rawToolName)) {
    return rawToolName;
  }
  return '[UNREGISTERED_TOOL]';
}

/**
 * Validates and normalizes a JSON-RPC request identifier for structured logging.
 * Only bounded non-negative integers (`0..1_000_000_000`), numeric strings (`1..12` digits),
 * or valid UUID strings are logged directly; any other attacker-controlled string or value
 * is replaced with `[REDACTED_REQUEST_ID]`.
 */
export function sanitizeLogRequestId(rawRequestId: unknown): string {
  if (
    typeof rawRequestId === 'number' &&
    Number.isSafeInteger(rawRequestId) &&
    rawRequestId >= 0 &&
    rawRequestId <= MAX_SAFE_NUMERIC_REQUEST_ID
  ) {
    return String(rawRequestId);
  }
  if (typeof rawRequestId === 'string') {
    if (SAFE_NUMERIC_REQUEST_ID_PATTERN.test(rawRequestId)) {
      return rawRequestId;
    }
    const uuidParsed = UuidSchema.safeParse(rawRequestId);
    if (uuidParsed.success) {
      return uuidParsed.data.toLowerCase();
    }
  }
  return '[REDACTED_REQUEST_ID]';
}

/**
 * Produces a strictly allowlisted, non-sensitive summary of MCP tool invocation arguments (P6-08).
 *
 * Security Invariants:
 * - Never mutates caller input.
 * - Positive allowlist validation only: only logs validated UUIDs (`findingId`, `projectId`),
 *   approved enum values (`status`, `severity`, `category`), and bounded integer pagination
 *   values (`page` 1..1000, `limit` 1..100) directly.
 * - Replaces malformed UUIDs, invalid enums, out-of-range numbers, nested objects/arrays,
 *   and search queries with fixed redaction markers (`[REDACTED_INVALID_UUID]`,
 *   `[REDACTED_INVALID_ENUM]`, `[REDACTED_INVALID_NUMBER]`, `[REDACTED_SEARCH_QUERY]`,
 *   `[REDACTED_INVALID_SEARCH]`).
 * - Never echoes arbitrary or unrecognized argument key names into logs; collapses any
 *   unrecognized keys into `_unrecognizedArgs: '[REDACTED_UNRECOGNIZED_ARGS]'` and
 *   `_unrecognizedArgCount`.
 */
export function summarizeAndRedactToolArguments(rawArgs: unknown): Record<string, unknown> {
  if (rawArgs === null || rawArgs === undefined) {
    return {};
  }
  if (typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    return {
      _invalidArguments: '[REDACTED_INVALID_ARGS]',
    };
  }

  const summary: Record<string, unknown> = {};
  let unrecognizedArgCount = 0;

  for (const [key, rawVal] of Object.entries(rawArgs as Record<string, unknown>)) {
    if (rawVal === undefined) {
      continue;
    }

    switch (key) {
      case 'findingId':
      case 'projectId': {
        const parsed = typeof rawVal === 'string' ? UuidSchema.safeParse(rawVal) : { success: false as const };
        summary[key] = parsed.success ? parsed.data.toLowerCase() : '[REDACTED_INVALID_UUID]';
        break;
      }

      case 'status': {
        const parsed = FindingStatusSchema.safeParse(rawVal);
        summary[key] = parsed.success ? parsed.data : '[REDACTED_INVALID_ENUM]';
        break;
      }

      case 'severity': {
        const parsed = FindingSeveritySchema.safeParse(rawVal);
        summary[key] = parsed.success ? parsed.data : '[REDACTED_INVALID_ENUM]';
        break;
      }

      case 'category': {
        const parsed = FindingCategorySchema.safeParse(rawVal);
        summary[key] = parsed.success ? parsed.data : '[REDACTED_INVALID_ENUM]';
        break;
      }

      case 'page': {
        const isValidPage =
          typeof rawVal === 'number' &&
          Number.isInteger(rawVal) &&
          rawVal >= 1 &&
          rawVal <= 1000;
        summary[key] = isValidPage ? rawVal : '[REDACTED_INVALID_NUMBER]';
        break;
      }

      case 'limit': {
        const isValidLimit =
          typeof rawVal === 'number' &&
          Number.isInteger(rawVal) &&
          rawVal >= 1 &&
          rawVal <= 100;
        summary[key] = isValidLimit ? rawVal : '[REDACTED_INVALID_NUMBER]';
        break;
      }

      case 'search': {
        const isValidSearch =
          typeof rawVal === 'string' &&
          rawVal.trim().length >= 1 &&
          rawVal.trim().length <= 200;
        summary[key] = isValidSearch ? '[REDACTED_SEARCH_QUERY]' : '[REDACTED_INVALID_SEARCH]';
        break;
      }

      default: {
        unrecognizedArgCount += 1;
        break;
      }
    }
  }

  if (unrecognizedArgCount > 0) {
    summary['_unrecognizedArgs'] = '[REDACTED_UNRECOGNIZED_ARGS]';
    summary['_unrecognizedArgCount'] = unrecognizedArgCount;
  }

  return summary;
}

export const mcpLogger = createMcpLogger();
