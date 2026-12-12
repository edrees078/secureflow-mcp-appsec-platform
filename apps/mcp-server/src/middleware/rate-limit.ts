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
import type { McpAuthenticatedExtra } from '../auth/token-verifier.js';

export const DEFAULT_MCP_RATE_LIMIT_MAX_ENTRIES = 10_000;
export const DEFAULT_MCP_RATE_LIMIT_WINDOW_MS = 60_000;
export const DEFAULT_MCP_RATE_LIMIT_MAX = 120;
export const DEFAULT_MCP_PRM_RATE_LIMIT_MAX = 120;

interface StoredMcpRateLimitEntry {
  totalHits: number;
  resetTimeMs: number;
}

export interface BoundedMcpMemoryRateLimitStoreOptions {
  readonly maxEntries?: number;
  readonly prefix?: string;
}

/**
 * Bounded in-memory rate-limit store for the single-instance MCP HTTP resource server.
 *
 * Security & operational properties:
 * - Caps active keys (`maxEntries`, default `10_000`) by expiring stale entries first.
 * - Fails closed on active table saturation: existing tracked keys continue incrementing without
 *   eviction, while brand-new untracked keys receive `totalHits > configuredLimit` (`429`) without
 *   expanding map capacity until tracked windows expire.
 * - Enforces limits per-process only (counters reset on restart); Phase 8 multi-replica deployments
 *   require an external shared store and explicit `trust proxy` configuration behind reverse proxies.
 */
export class BoundedMcpMemoryRateLimitStore implements Store {
  public readonly localKeys = true;
  public readonly prefix?: string;

  private readonly maxEntries: number;
  private readonly entries = new Map<string, StoredMcpRateLimitEntry>();
  private windowMs = DEFAULT_MCP_RATE_LIMIT_WINDOW_MS;
  private configuredLimit = DEFAULT_MCP_RATE_LIMIT_MAX;
  private sweepTimer: ReturnType<typeof setInterval> | undefined;

  constructor(options?: BoundedMcpMemoryRateLimitStoreOptions) {
    this.maxEntries =
      options?.maxEntries && options.maxEntries > 0
        ? Math.floor(options.maxEntries)
        : DEFAULT_MCP_RATE_LIMIT_MAX_ENTRIES;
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

    // Fail closed when all `maxEntries` slots hold active unexpired counters so key rotation
    // cannot evict active buckets or reset throttled callers back to `totalHits = 1`.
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

export interface McpRateLimitPolicyConfig {
  readonly windowMs?: number;
  readonly limit?: number;
  readonly maxEntries?: number;
  readonly store?: Store;
}

export interface McpRateLimitOptions {
  readonly prm?: McpRateLimitPolicyConfig;
  readonly network?: McpRateLimitPolicyConfig;
  readonly principal?: McpRateLimitPolicyConfig;
  readonly skipPreflight?: boolean;
}

export interface McpRateLimiters {
  readonly prmRateLimiter: RateLimitRequestHandler;
  readonly mcpNetworkRateLimiter: RateLimitRequestHandler;
  readonly mcpPrincipalRateLimiter: RateLimitRequestHandler;
  readonly shutdown: () => Promise<void>;
}

/**
 * Normalizes the client network IP without trusting spoofable `X-Forwarded-For` headers
 * (Express `trust proxy` remains disabled).
 */
export function resolveMcpNormalizedNetworkIpKey(req: Request): string {
  const rawIp = req.ip ?? req.socket?.remoteAddress ?? '127.0.0.1';
  const normalizedIp = rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
  return ipKeyGenerator(normalizedIp, 56);
}

/**
 * Extracts the verified PostgreSQL-authoritative user ID from the Bearer middleware `auth`
 * attachment (never from tool arguments or arbitrary client headers).
 */
export function resolveMcpAuthenticatedPrincipalKey(req: Request): string {
  const authReq = req as Request & {
    auth?: { extra?: Partial<McpAuthenticatedExtra> };
  };
  const userId = authReq.auth?.extra?.actor?.id;
  if (typeof userId === 'string' && userId.trim().length > 0) {
    return `mcp-user:${userId.trim()}`;
  }
  return `mcp-ip:${resolveMcpNormalizedNetworkIpKey(req)}`;
}

function sendMcpRateLimitExceededResponse(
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
      message: 'Too many requests to MCP resource server. Please retry after the window resets.',
    },
  });
}

export function createMcpRateLimiters(
  defaults: {
    readonly windowMs: number;
    readonly maxRequests: number;
    readonly prmMaxRequests: number;
  },
  options?: McpRateLimitOptions,
): McpRateLimiters {
  const managedStores: BoundedMcpMemoryRateLimitStore[] = [];
  const skipPreflight = options?.skipPreflight ?? true;

  const makeStore = (prefix: string, policy?: McpRateLimitPolicyConfig): Store => {
    if (policy?.store) {
      return policy.store;
    }
    const store = new BoundedMcpMemoryRateLimitStore({
      maxEntries: policy?.maxEntries ?? DEFAULT_MCP_RATE_LIMIT_MAX_ENTRIES,
      prefix,
    });
    managedStores.push(store);
    return store;
  };

  const baseOptions = {
    standardHeaders: 'draft-8' as const,
    legacyHeaders: false,
    passOnStoreError: false,
    skip: (req: Request): boolean => skipPreflight && req.method === 'OPTIONS',
    handler: sendMcpRateLimitExceededResponse,
    validate: {
      xForwardedForHeader: false,
      forwardedHeader: false,
    },
  };

  const prmRateLimiter = rateLimit({
    ...baseOptions,
    identifier: 'mcp-prm',
    windowMs: options?.prm?.windowMs ?? defaults.windowMs,
    limit: options?.prm?.limit ?? defaults.prmMaxRequests,
    keyGenerator: (req: Request) => `mcp-prm:${resolveMcpNormalizedNetworkIpKey(req)}`,
    store: makeStore('mcp-prm:', options?.prm),
  });

  const mcpNetworkRateLimiter = rateLimit({
    ...baseOptions,
    identifier: 'mcp-network',
    windowMs: options?.network?.windowMs ?? defaults.windowMs,
    limit: options?.network?.limit ?? defaults.maxRequests,
    keyGenerator: (req: Request) => `mcp-net:${resolveMcpNormalizedNetworkIpKey(req)}`,
    store: makeStore('mcp-net:', options?.network),
  });

  const mcpPrincipalRateLimiter = rateLimit({
    ...baseOptions,
    identifier: 'mcp-principal',
    windowMs: options?.principal?.windowMs ?? defaults.windowMs,
    limit: options?.principal?.limit ?? defaults.maxRequests,
    keyGenerator: (req: Request) => resolveMcpAuthenticatedPrincipalKey(req),
    store: makeStore('mcp-principal:', options?.principal),
  });

  return {
    prmRateLimiter,
    mcpNetworkRateLimiter,
    mcpPrincipalRateLimiter,
    shutdown: async (): Promise<void> => {
      for (const store of managedStores) {
        store.shutdown();
      }
    },
  };
}

export type McpRateLimitMiddleware = RequestHandler;
