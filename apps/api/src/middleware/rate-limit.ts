import type { Request, Response, NextFunction, RequestHandler } from 'express';
import {
  rateLimit,
  ipKeyGenerator,
  type ClientRateLimitInfo,
  type IncrementResponse,
  type Options,
  type RateLimitRequestHandler,
  type Store,
} from 'express-rate-limit';

export const DEFAULT_RATE_LIMIT_MAX_ENTRIES = 10_000;
export const DEFAULT_HEALTH_WINDOW_MS = 60_000;
export const DEFAULT_HEALTH_MAX = 300;
export const DEFAULT_AUTH_WINDOW_MS = 15 * 60_000;
export const DEFAULT_AUTH_MAX = 60;
export const DEFAULT_API_WINDOW_MS = 60_000;
export const DEFAULT_API_MAX = 120;

interface StoredRateLimitEntry {
  totalHits: number;
  resetTimeMs: number;
}

export interface BoundedMemoryRateLimitStoreOptions {
  readonly maxEntries?: number;
  readonly prefix?: string;
}

/**
 * Single-instance bounded in-memory store for `express-rate-limit`.
 *
 * Security & operational properties:
 * - Caps active keys (`maxEntries`, default `10_000`) by pruning expired entries first.
 * - Fails closed on active table saturation: once `maxEntries` unexpired keys are actively
 *   tracked, existing tracked entries continue incrementing normally without eviction, while
 *   brand-new untracked keys are shed (`totalHits > configuredLimit`) without allocating new map
 *   entries until existing entries expire. This prevents key-rotation attackers from evicting
 *   and resetting throttled counters (`429` bypass).
 * - Uses `.unref()` on its sweep timer so graceful shutdown and test runners are never blocked.
 * - Enforces limits per-process only (counters reset on restart); multi-replica deployments
 *   should inject a shared external store (e.g. Redis) and Phase 8 reverse proxies must explicitly
 *   configure Express `trust proxy` before trusting forwarding headers.
 */
export class BoundedMemoryRateLimitStore implements Store {
  public readonly localKeys = true;
  public readonly prefix?: string;

  private readonly maxEntries: number;
  private readonly entries = new Map<string, StoredRateLimitEntry>();
  private windowMs = DEFAULT_API_WINDOW_MS;
  private configuredLimit = DEFAULT_API_MAX;
  private sweepTimer: ReturnType<typeof setInterval> | undefined;

  constructor(options?: BoundedMemoryRateLimitStoreOptions) {
    this.maxEntries =
      options?.maxEntries && options.maxEntries > 0
        ? Math.floor(options.maxEntries)
        : DEFAULT_RATE_LIMIT_MAX_ENTRIES;
    if (options?.prefix) {
      this.prefix = options.prefix;
    }
  }

  public get size(): number {
    return this.entries.size;
  }

  public init(options: Options): void {
    this.windowMs = options.windowMs;
    if (typeof options.limit === 'number' && Number.isFinite(options.limit) && options.limit > 0) {
      this.configuredLimit = Math.floor(options.limit);
    }
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
    }
    const intervalMs = Math.max(1_000, Math.min(this.windowMs, 60_000));
    this.sweepTimer = setInterval(() => {
      this.pruneExpired(Date.now());
    }, intervalMs);
    this.sweepTimer.unref();
  }

  public get(key: string): ClientRateLimitInfo | undefined {
    const now = Date.now();
    const current = this.entries.get(key);
    if (!current) {
      return undefined;
    }
    if (current.resetTimeMs <= now) {
      this.entries.delete(key);
      return undefined;
    }
    return {
      totalHits: current.totalHits,
      resetTime: new Date(current.resetTimeMs),
    };
  }

  public increment(key: string): IncrementResponse {
    const now = Date.now();
    const existing = this.entries.get(key);

    if (existing && existing.resetTimeMs > now) {
      existing.totalHits += 1;
      return {
        totalHits: existing.totalHits,
        resetTime: new Date(existing.resetTimeMs),
      };
    }

    if (existing) {
      this.entries.delete(key);
    }

    if (this.entries.size >= this.maxEntries) {
      this.pruneExpired(now);
    }

    // Fail closed when all `maxEntries` slots hold active unexpired counters: do not evict
    // existing counters (which would reset attacker `429` states) and do not grow past cap.
    if (this.entries.size >= this.maxEntries) {
      const earliestResetTimeMs = this.findEarliestResetTimeMs(now);
      return {
        totalHits: Math.max(this.configuredLimit + 1, 1_000_000),
        resetTime: new Date(earliestResetTimeMs),
      };
    }

    const resetTimeMs = now + this.windowMs;
    this.entries.set(key, { totalHits: 1, resetTimeMs });
    return {
      totalHits: 1,
      resetTime: new Date(resetTimeMs),
    };
  }

  public decrement(key: string): void {
    const now = Date.now();
    const existing = this.entries.get(key);
    if (!existing) {
      return;
    }
    if (existing.resetTimeMs <= now || existing.totalHits <= 1) {
      this.entries.delete(key);
      return;
    }
    existing.totalHits -= 1;
  }

  public resetKey(key: string): void {
    this.entries.delete(key);
  }

  public resetAll(): void {
    this.entries.clear();
  }

  public shutdown(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = undefined;
    }
    this.entries.clear();
  }

  private pruneExpired(now: number): void {
    for (const [key, entry] of this.entries) {
      if (entry.resetTimeMs <= now) {
        this.entries.delete(key);
      }
    }
  }

  private findEarliestResetTimeMs(now: number): number {
    let earliest = now + this.windowMs;
    for (const entry of this.entries.values()) {
      if (entry.resetTimeMs > now && entry.resetTimeMs < earliest) {
        earliest = entry.resetTimeMs;
      }
    }
    return Math.max(now + 1, earliest);
  }
}

export interface ApiRateLimitPolicyConfig {
  readonly windowMs?: number;
  readonly limit?: number;
  readonly maxEntries?: number;
  readonly store?: Store;
}

export interface ApiRateLimitOptions {
  readonly health?: ApiRateLimitPolicyConfig;
  readonly auth?: ApiRateLimitPolicyConfig;
  readonly unauthenticatedApi?: ApiRateLimitPolicyConfig;
  readonly authenticatedApi?: ApiRateLimitPolicyConfig;
  readonly skipPreflight?: boolean;
}

export interface ApiRateLimiters {
  readonly healthRateLimiter: RateLimitRequestHandler;
  readonly authRateLimiter: RateLimitRequestHandler;
  readonly unauthenticatedApiRateLimiter: RateLimitRequestHandler;
  readonly authenticatedApiRateLimiter: RateLimitRequestHandler;
  readonly shutdown: () => Promise<void>;
}

/**
 * Extracts and normalizes the client network IP without trusting spoofable forwarding headers.
 */
export function resolveNormalizedNetworkIpKey(req: Request): string {
  const rawIp = req.ip ?? req.socket?.remoteAddress ?? '127.0.0.1';
  const normalizedIp = rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
  return ipKeyGenerator(normalizedIp, 56);
}

/**
 * Derives an authenticated principal key (`req.actor.id`) after server session verification,
 * never trusting client-supplied identity headers such as `X-User-Id` or `X-Forwarded-For`.
 */
export function resolveAuthenticatedPrincipalKey(req: Request): string {
  const actorId = req.actor?.id;
  if (typeof actorId === 'string' && actorId.trim().length > 0) {
    return `user:${actorId.trim()}`;
  }
  return `ip:${resolveNormalizedNetworkIpKey(req)}`;
}

function sendRateLimitExceededResponse(
  _req: Request,
  res: Response,
  _next: NextFunction,
  optionsUsed: Options,
): void {
  const resetTime = (res.req as { rateLimit?: { resetTime?: Date } } | undefined)?.rateLimit?.resetTime;
  const retryAfterSeconds = resetTime
    ? Math.max(1, Math.ceil((resetTime.getTime() - Date.now()) / 1000))
    : Math.max(1, Math.ceil(optionsUsed.windowMs / 1000));

  res.setHeader('Retry-After', String(retryAfterSeconds));
  res.status(optionsUsed.statusCode).json({
    error: {
      code: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many requests. Please retry after the rate-limit window resets.',
    },
  });
}

function parsePositiveIntEnv(rawValue: string | undefined, fallback: number): number {
  if (!rawValue) {
    return fallback;
  }
  const trimmed = rawValue.trim();
  if (!/^\d+$/.test(trimmed)) {
    return fallback;
  }
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

const SHARED_BASE_RATE_LIMIT_OPTIONS = {
  standardHeaders: 'draft-8' as const,
  legacyHeaders: false,
  passOnStoreError: false,
  handler: sendRateLimitExceededResponse,
  validate: {
    xForwardedForHeader: false,
    forwardedHeader: false,
  },
};

function createManagedStore(
  prefix: string,
  policy?: ApiRateLimitPolicyConfig,
  managedStores?: BoundedMemoryRateLimitStore[],
): Store {
  if (policy?.store) {
    return policy.store;
  }
  const store = new BoundedMemoryRateLimitStore({
    maxEntries: policy?.maxEntries ?? DEFAULT_RATE_LIMIT_MAX_ENTRIES,
    prefix,
  });
  managedStores?.push(store);
  return store;
}

/**
 * Constructs a standalone network-keyed rate limiter for public BFF authentication endpoints
 * (`/login`, `/callback`) so route modules encapsulate `express-rate-limit` enforcement directly.
 */
export function createAuthRateLimiter(
  policy?: ApiRateLimitPolicyConfig,
  options?: {
    readonly skipPreflight?: boolean;
    readonly managedStores?: BoundedMemoryRateLimitStore[];
  },
): RateLimitRequestHandler {
  const skipPreflight = options?.skipPreflight ?? true;
  const authWindowMs =
    policy?.windowMs ??
    parsePositiveIntEnv(process.env['RATE_LIMIT_AUTH_WINDOW_MS'], DEFAULT_AUTH_WINDOW_MS);
  const authLimit =
    policy?.limit ??
    parsePositiveIntEnv(process.env['RATE_LIMIT_AUTH_MAX'], DEFAULT_AUTH_MAX);

  return rateLimit({
    ...SHARED_BASE_RATE_LIMIT_OPTIONS,
    skip: (req: Request): boolean => skipPreflight && req.method === 'OPTIONS',
    identifier: 'api-auth',
    windowMs: authWindowMs,
    limit: authLimit,
    keyGenerator: (req: Request) => `auth:${resolveNormalizedNetworkIpKey(req)}`,
    store: createManagedStore('auth:', policy, options?.managedStores),
  });
}

export function createApiRateLimiters(options?: ApiRateLimitOptions): ApiRateLimiters {
  const managedStores: BoundedMemoryRateLimitStore[] = [];
  const skipPreflight = options?.skipPreflight ?? true;
  const makeStore = (prefix: string, policy?: ApiRateLimitPolicyConfig): Store =>
    createManagedStore(prefix, policy, managedStores);

  const skipOptionsRequests = (req: Request): boolean => skipPreflight && req.method === 'OPTIONS';

  const healthWindowMs =
    options?.health?.windowMs ??
    parsePositiveIntEnv(process.env['RATE_LIMIT_HEALTH_WINDOW_MS'], DEFAULT_HEALTH_WINDOW_MS);
  const healthLimit =
    options?.health?.limit ??
    parsePositiveIntEnv(process.env['RATE_LIMIT_HEALTH_MAX'], DEFAULT_HEALTH_MAX);

  const apiWindowMs =
    parsePositiveIntEnv(process.env['RATE_LIMIT_API_WINDOW_MS'], DEFAULT_API_WINDOW_MS);
  const apiLimit =
    parsePositiveIntEnv(process.env['RATE_LIMIT_API_MAX'], DEFAULT_API_MAX);

  const baseRateLimitOptions = {
    ...SHARED_BASE_RATE_LIMIT_OPTIONS,
    skip: skipOptionsRequests,
  };

  const healthRateLimiter = rateLimit({
    ...baseRateLimitOptions,
    identifier: 'api-health',
    windowMs: healthWindowMs,
    limit: healthLimit,
    keyGenerator: (req: Request) => `health:${resolveNormalizedNetworkIpKey(req)}`,
    store: makeStore('health:', options?.health),
  });

  const authRateLimiter = createAuthRateLimiter(options?.auth, {
    skipPreflight,
    managedStores,
  });

  const unauthenticatedApiRateLimiter = rateLimit({
    ...baseRateLimitOptions,
    identifier: 'api-network',
    windowMs: options?.unauthenticatedApi?.windowMs ?? apiWindowMs,
    limit: options?.unauthenticatedApi?.limit ?? apiLimit,
    keyGenerator: (req: Request) => `api-ip:${resolveNormalizedNetworkIpKey(req)}`,
    store: makeStore('api-ip:', options?.unauthenticatedApi),
  });

  const authenticatedApiRateLimiter = rateLimit({
    ...baseRateLimitOptions,
    identifier: 'api-principal',
    windowMs: options?.authenticatedApi?.windowMs ?? apiWindowMs,
    limit: options?.authenticatedApi?.limit ?? apiLimit,
    keyGenerator: (req: Request) => resolveAuthenticatedPrincipalKey(req),
    store: makeStore('api-user:', options?.authenticatedApi),
  });

  return {
    healthRateLimiter,
    authRateLimiter,
    unauthenticatedApiRateLimiter,
    authenticatedApiRateLimiter,
    shutdown: async (): Promise<void> => {
      for (const store of managedStores) {
        store.shutdown();
      }
    },
  };
}

export type RateLimitMiddleware = RequestHandler;
