import { ApiClientError } from './client.js';

export interface SchemaParseIssue {
  readonly path: readonly PropertyKey[];
  readonly message: string;
}

export interface SchemaLike<T> {
  safeParse(input: unknown):
    | { readonly success: true; readonly data: T }
    | {
        readonly success: false;
        readonly error: {
          readonly issues: readonly SchemaParseIssue[];
        };
      };
}

/**
 * Validates form or query data against a shared `@secureflow/schemas` Zod validator
 * and raises a structured `ApiClientError` (status 400) before dispatching network requests.
 */
export function validateDto<T>(schema: SchemaLike<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (result.success) {
    return result.data;
  }

  const firstIssue = result.error.issues[0];
  const issueDetails = result.error.issues.map((issue) => ({
    field: issue.path.map(String).join('.'),
    message: issue.message,
  }));
  const firstPath = firstIssue ? firstIssue.path.map(String).join('.') : '';
  const message = firstIssue
    ? firstPath.length > 0
      ? `${firstPath}: ${firstIssue.message}`
      : firstIssue.message
    : 'Invalid request input';

  throw new ApiClientError({
    status: 400,
    code: 'VALIDATION_ERROR',
    kind: 'http',
    message,
    details: issueDetails,
  });
}

/**
 * Serializes non-empty query parameters deterministically so strict `.strict()`
 * API query schemas do not receive blank strings or undefined keys.
 */
export function buildQueryString(
  params: Record<string, string | number | boolean | undefined>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined) {
      continue;
    }
    if (typeof value === 'string') {
      const trimmed = value.trim();
      if (trimmed.length === 0) {
        continue;
      }
      search.set(key, trimmed);
      continue;
    }
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded.length > 0 ? `?${encoded}` : '';
}

/**
 * Strips empty strings from optional request fields cleanly.
 */
export function optionalTrimmed(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Extracts a human-readable error message from unknown caught exceptions.
 */
export function formatErrorMessage(err: unknown, fallback = 'Operation failed'): string {
  if (err instanceof ApiClientError) {
    return err.message;
  }
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}
