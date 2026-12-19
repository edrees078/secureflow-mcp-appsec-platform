import express, { type Express, type Request, type Response, type NextFunction } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import {
  McpServer,
  OAuthError,
  OAuthErrorCode,
  buildOAuthProtectedResourceMetadata,
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  type McpHttpHandler,
  type McpRequestContext,
  type OAuthProtectedResourceMetadata,
  type OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/express';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { ActorContext, UserProfileEntity } from '@secureflow/domain';
import type { Logger } from 'pino';
import {
  loadMcpConfig,
  MAX_MCP_TRUST_PROXY_HOPS,
  type McpRuntimeConfig,
} from './config/env.js';
import {
  createMcpRateLimiters,
  type McpRateLimitOptions,
} from './middleware/rate-limit.js';
import {
  McpJwtTokenVerifier,
  createMcpBearerAuthMiddleware,
  type McpAuthenticatedExtra,
  type VerifiedMcpTokenClaims,
} from './auth/token-verifier.js';
import { mcpLogger } from './logger/logger.js';
import {
  registerReadOnlyMcpTools,
  type McpToolInvocationLogEntry,
  type McpToolServices,
} from './tools/read-only-tools.js';

export const MCP_SERVER_NAME = 'secureflow-mcp-server';
export const MCP_SERVER_VERSION = '0.1.0';
export const MCP_MODERN_PROTOCOL_VERSION = '2026-07-28';
export const DEFAULT_MAX_TOOL_INPUT_ELEMENTS = 64;

export interface McpAuthenticatedSessionContext {
  readonly actor: ActorContext;
  readonly user: UserProfileEntity;
  readonly claims: VerifiedMcpTokenClaims;
  readonly era: 'legacy' | 'modern';
}

export interface CreateMcpAppOptions {
  readonly config?: McpRuntimeConfig;
  readonly verifier?: OAuthTokenVerifier;
  readonly logger?: Logger;
  readonly rateLimit?: McpRateLimitOptions;
  readonly trustProxyHops?: number;
  readonly onAuthenticatedRequest?: (context: McpAuthenticatedSessionContext) => void;
  readonly onToolInvocation?: (entry: McpToolInvocationLogEntry) => void;
}

export function resolveValidatedMcpTrustProxySetting(
  trustProxyHops: number | undefined,
): false | number {
  if (trustProxyHops === undefined) {
    return false;
  }
  if (
    typeof trustProxyHops !== 'number' ||
    !Number.isInteger(trustProxyHops) ||
    trustProxyHops < 0 ||
    trustProxyHops > MAX_MCP_TRUST_PROXY_HOPS
  ) {
    throw new Error(
      `trustProxyHops must be an integer between 0 and ${MAX_MCP_TRUST_PROXY_HOPS}`,
    );
  }
  return trustProxyHops === 0 ? false : trustProxyHops;
}

export interface McpAppInstance {
  readonly app: Express;
  readonly mcpHandler: McpHttpHandler;
  readonly config: McpRuntimeConfig;
  readonly protectedResourceMetadata: OAuthProtectedResourceMetadata;
  readonly protectedResourceMetadataUrl: string;
  readonly close: () => Promise<void>;
}

function createProtectedResourceMetadataRouter(
  metadata: OAuthProtectedResourceMetadata,
): express.Router {
  const router = express.Router();
  router.use(cors());
  router.use((req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('Cache-Control', 'no-store');
    if (req.method === 'GET' || req.method === 'OPTIONS') {
      next();
      return;
    }
    const err = new OAuthError(
      OAuthErrorCode.MethodNotAllowed,
      `The method ${req.method} is not allowed for this endpoint`,
    );
    res.status(405).setHeader('Allow', 'GET, OPTIONS').json(err.toResponseObject());
  });
  router.get('/', (_req: Request, res: Response): void => {
    res.status(200).json(metadata);
  });
  return router;
}

/**
 * Constructs the SecureFlow MCP Resource Server Express application and Streamable HTTP handler.
 *
 * Architectural Guarantees (Phase 6 — P6-01 to P6-03):
 * 1. Resource Server Only: Exposes RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource/mcp`
 *    and `/.well-known/oauth-protected-resource`) pointing to the external Keycloak OIDC/OAuth 2.1 issuer.
 *    Never acts as a second OAuth Authorization Server.
 * 2. Official MCP SDK v2 Streamable HTTP Transport: Uses `createMcpHandler` (`@modelcontextprotocol/server@2.4.0`)
 *    and `toNodeHandler` (`@modelcontextprotocol/node@2.1.2`), supporting both the `2026-07-28` modern per-request
 *    envelope protocol (`server/discover`) and `2025-11-25` Streamable HTTP initialization (`initialize`).
 * 3. Fail-Closed OAuth 2.1 + Domain Actor Resolution: Every `/mcp` request requires a valid Bearer access token
 *    with the MCP resource audience and `mcp:tools:read` scope, resolved to a PostgreSQL-authoritative
 *    `ActorContext` via `@secureflow/domain` (`AuthService.resolveMcpTokenActor`).
 * 4. Read-Only Authorized MCP Tools (P6-04 to P6-08): Registers `list_my_findings`,
 *    `get_finding_details`, and `get_remediation_summary` on a fresh per-request `McpServer`
 *    instance bound strictly to that request's validated `ActorContext`, with strict Zod
 *    input/output validation and structured tool invocation logging.
 */
export function createMcpApp(
  services: McpToolServices,
  options?: CreateMcpAppOptions,
): McpAppInstance {
  const config = options?.config ?? loadMcpConfig(process.env);
  const logger = options?.logger ?? mcpLogger;
  const verifier = options?.verifier ?? new McpJwtTokenVerifier({ config, logger });
  const rateLimiters = createMcpRateLimiters(config.rateLimit, options?.rateLimit);

  const basePrm = buildOAuthProtectedResourceMetadata({
    oauthMetadata: {
      issuer: config.oauth.issuerUrl,
      authorization_endpoint: `${config.oauth.issuerUrl}/protocol/openid-connect/auth`,
      token_endpoint: `${config.oauth.issuerUrl}/protocol/openid-connect/token`,
      jwks_uri: config.oauth.jwksUri,
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
    },
    resourceServerUrl: config.resourceServerUrl,
    scopesSupported: [...config.oauth.requiredScopes],
    resourceName: config.resourceName,
    dangerouslyAllowInsecureIssuerUrl: config.oauth.allowInsecureHttp,
  });

  const protectedResourceMetadata: OAuthProtectedResourceMetadata = {
    ...basePrm,
    bearer_methods_supported: ['header'],
  };
  const protectedResourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(config.resourceServerUrl);

  const mcpHandler = createMcpHandler(
    (ctx: McpRequestContext) => {
      const extra = ctx.authInfo?.extra as Partial<McpAuthenticatedExtra> | undefined;
      if (!extra?.actor || !extra?.user || !extra?.claims) {
        throw new Error('Unauthorized MCP context: verified ActorContext is required');
      }

      options?.onAuthenticatedRequest?.({
        actor: extra.actor,
        user: extra.user,
        claims: extra.claims,
        era: ctx.era,
      });

      const server = new McpServer(
        {
          name: MCP_SERVER_NAME,
          version: MCP_SERVER_VERSION,
        },
        {
          capabilities: {
            tools: {},
          },
          maxToolInputElements: DEFAULT_MAX_TOOL_INPUT_ELEMENTS,
        },
      );

      registerReadOnlyMcpTools(server, {
        actor: extra.actor,
        user: extra.user,
        claims: extra.claims,
        era: ctx.era,
        services,
        logger,
        ...(options?.onToolInvocation ? { onToolInvocation: options.onToolInvocation } : {}),
      });

      return server;
    },
    {
      legacy: 'stateless',
      maxRequestBodySize: config.maxRequestBodySize,
      onerror: (err: Error) => {
        logger.warn({ err }, 'MCP protocol handler reported an error');
      },
    },
  );

  const nodeMcpHandler = toNodeHandler(mcpHandler, {
    maxRequestBodySize: config.maxRequestBodySize,
    onerror: (err: Error) => {
      logger.error({ err }, 'MCP Node HTTP adapter encountered an unexpected error');
    },
  });

  const app = express();
  app.disable('x-powered-by');
  app.set(
    'trust proxy',
    resolveValidatedMcpTrustProxySetting(options?.trustProxyHops ?? config.trustProxyHops),
  );

  // 1. Standard security headers
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          'default-src': ["'none'"],
          'frame-ancestors': ["'none'"],
        },
      },
      crossOriginResourcePolicy: { policy: 'same-origin' },
      hsts:
        config.mode === 'production'
          ? {
              maxAge: 31536000,
              includeSubDomains: true,
              preload: false,
            }
          : false,
    }),
  );

  // 2. Host & Origin validation (DNS rebinding & cross-origin protection)
  app.use(hostHeaderValidation([...config.allowedHosts]));
  app.use(originValidation([...config.allowedOrigins]));

  // 3. RFC 9728 OAuth 2.0 Protected Resource Metadata discovery endpoints (network rate-limited)
  const rsPath = config.resourceServerUrl.pathname;
  const prmRouter = createProtectedResourceMetadataRouter(protectedResourceMetadata);
  if (rsPath && rsPath !== '/') {
    app.use(`/.well-known/oauth-protected-resource${rsPath}`, rateLimiters.prmRateLimiter, prmRouter);
  }
  app.use('/.well-known/oauth-protected-resource', rateLimiters.prmRateLimiter, prmRouter);

  // 4. Canonical MCP Streamable HTTP endpoint (network + Bearer OAuth 2.1 + principal rate limiting)
  const bearerAuthMiddleware = createMcpBearerAuthMiddleware({
    config,
    verifier,
    authService: services.authService,
    logger,
  });

  const mcpEndpointPath = rsPath && rsPath !== '' ? rsPath : '/mcp';
  app.all(
    mcpEndpointPath,
    rateLimiters.mcpNetworkRateLimiter,
    bearerAuthMiddleware,
    rateLimiters.mcpPrincipalRateLimiter,
    async (req: Request, res: Response): Promise<void> => {
      await nodeMcpHandler(req, res);
    },
  );

  // 5. Fail-closed 404 handler for any non-MCP path
  app.use((_req: Request, res: Response): void => {
    res.status(404).json({
      error: {
        code: 'NOT_FOUND',
        message: 'Requested MCP resource endpoint does not exist',
      },
    });
  });

  // 6. Global error handler (no stack trace leaks)
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction): void => {
    void next;
    logger.error({ err }, 'Unhandled error in MCP Express application');
    if (!res.headersSent) {
      res.status(500).json({
        error: {
          code: 'INTERNAL_ERROR',
          message: 'An unexpected error occurred on the MCP server',
        },
      });
    }
  });

  return {
    app,
    mcpHandler,
    config,
    protectedResourceMetadata,
    protectedResourceMetadataUrl,
    close: async (): Promise<void> => {
      await rateLimiters.shutdown();
      await mcpHandler.close();
    },
  };
}
