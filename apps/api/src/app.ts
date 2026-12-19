import express from 'express';
import type { Express } from 'express';
import { DomainValidationError } from '@secureflow/shared';
import type { DomainServices } from '@secureflow/domain';
import { requestIdMiddleware } from './middleware/request-id.js';
import { createSecurityMiddleware } from './middleware/security.js';
import { createApiRateLimiters, type ApiRateLimitOptions } from './middleware/rate-limit.js';
import { httpLoggerMiddleware } from './middleware/http-logger.js';
import { notFoundMiddleware } from './middleware/not-found.js';
import { errorHandlerMiddleware } from './middleware/error-handler.js';
import { requireAuth, createSessionAuthMiddleware } from './middleware/auth.js';
import { createCsrfMiddleware } from './middleware/csrf.js';
import { OpenIdConnectClient, type IOidcClient } from './auth/oidc-client.js';
import { OidcAuthFlowCoordinator } from './auth/oidc-flow.js';
import type { AuthRuntimeConfig } from './config/auth.js';
import { healthRouter, createApiRouter, createAuthRouter } from './routes/index.js';

export const MAX_TRUST_PROXY_HOPS = 10;

export interface CreateAppOptions {
  readonly authConfig?: AuthRuntimeConfig | undefined;
  readonly oidcClient?: IOidcClient | undefined;
  readonly rateLimit?: ApiRateLimitOptions | undefined;
  readonly trustProxyHops?: number | undefined;
}

export function resolveValidatedTrustProxySetting(
  trustProxyHops: number | undefined,
): false | number {
  if (trustProxyHops === undefined) {
    return false;
  }
  if (
    typeof trustProxyHops !== 'number' ||
    !Number.isInteger(trustProxyHops) ||
    trustProxyHops < 0 ||
    trustProxyHops > MAX_TRUST_PROXY_HOPS
  ) {
    throw new DomainValidationError(
      `trustProxyHops must be an integer between 0 and ${MAX_TRUST_PROXY_HOPS}`,
    );
  }
  return trustProxyHops === 0 ? false : trustProxyHops;
}

/**
 * Creates the production Express application instance.
 *
 * In accordance with Phase 3/4 security specifications:
 * - Public health endpoints (/health/ready) remain unauthenticated and never invoke domain services.
 * - When authentication is enabled (AUTH_ENABLED=true):
 *   - Mounts public BFF auth routes (/api/v1/auth/login, /api/v1/auth/callback) before protected gates.
 *   - Protects /api/v1/auth/me with session authentication.
 *   - Protects /api/v1/auth/logout with session authentication AND anti-CSRF token validation.
 *   - Protects all operational routes (/api/v1) with server-managed session authentication and CSRF guards.
 *   - Session authentication runs BEFORE protected body parsing so unauthenticated requests fail closed
 *     immediately without buffering or allocating memory for JSON parsing.
 * - When authentication is disabled (AUTH_ENABLED=false):
 *   - Sits behind fail-closed requireAuth boundary (unconditional HTTP 401 UNAUTHORIZED).
 * - Injects DomainServices into operational REST routers via dependency injection.
 */
export function createApp(
  services?: DomainServices,
  options?: CreateAppOptions | AuthRuntimeConfig,
): Express {
  const app = express();

  const authConfig =
    options && 'authConfig' in options
      ? options.authConfig
      : (options as AuthRuntimeConfig | undefined);
  const explicitOidcClient =
    options && 'oidcClient' in options ? options.oidcClient : undefined;
  const rateLimitOptions =
    options && 'rateLimit' in options ? options.rateLimit : undefined;
  const trustProxyHops =
    options && 'trustProxyHops' in options ? options.trustProxyHops : undefined;

  app.set('trust proxy', resolveValidatedTrustProxySetting(trustProxyHops));

  const rateLimiters = createApiRateLimiters(rateLimitOptions);

  // 1. Request ID correlation
  app.use(requestIdMiddleware);

  // 2. HTTP Security headers & CORS
  const [helmetMiddleware, corsMiddleware] = createSecurityMiddleware(authConfig?.allowedOrigins);
  if (helmetMiddleware) app.use(helmetMiddleware);
  if (corsMiddleware) app.use(corsMiddleware);

  // 3. HTTP Request Logging
  app.use(httpLoggerMiddleware);

  // Body parsers with bounded limit
  const jsonParser = express.json({ limit: '1mb' });
  const urlencodedParser = express.urlencoded({ extended: true, limit: '1mb' });

  // 4. Public Health routes (unauthenticated, network rate-limited)
  app.use('/health', rateLimiters.healthRateLimiter, jsonParser, urlencodedParser, healthRouter);

  // 5. Authentication & Operational API v1 routes
  const authService = services?.authService;
  const authEnabled = authConfig?.authEnabled === true && Boolean(authService);

  if (authEnabled && services && authService && authConfig) {
    const oidcClient = explicitOidcClient ?? new OpenIdConnectClient(authConfig.oidc);
    const flowCoordinator = new OidcAuthFlowCoordinator(
      authService,
      oidcClient,
      authConfig,
    );
    const sessionAuth = createSessionAuthMiddleware({
      authService,
      cookies: authConfig.cookies,
    });
    const csrf = createCsrfMiddleware({
      allowedOrigins: authConfig.allowedOrigins,
    });

    // Mount BFF auth routes under /api/v1/auth with route-tier rate limiting
    const authRouter = createAuthRouter({
      authService,
      flowCoordinator,
      authConfig,
      sessionAuthMiddleware: sessionAuth,
      csrfMiddleware: csrf,
      bodyParsers: [jsonParser, urlencodedParser],
      unauthenticatedRateLimiter: rateLimiters.unauthenticatedApiRateLimiter,
      authenticatedRateLimiter: rateLimiters.authenticatedApiRateLimiter,
      authRateLimit: rateLimitOptions?.auth,
    });
    app.use('/api/v1/auth', authRouter);

    // Mount protected operational REST endpoints behind network + session + principal rate-limit + CSRF guards
    const apiRouter = createApiRouter(services);
    app.use(
      '/api/v1',
      rateLimiters.unauthenticatedApiRateLimiter,
      sessionAuth,
      rateLimiters.authenticatedApiRateLimiter,
      csrf,
      jsonParser,
      urlencodedParser,
      apiRouter,
    );
  } else if (services) {
    // Fail-closed requireAuth boundary (AUTH_ENABLED=false)
    const apiRouter = createApiRouter(services);
    app.use('/api/v1', rateLimiters.unauthenticatedApiRateLimiter, requireAuth, jsonParser, urlencodedParser, apiRouter);
  } else {
    app.use('/api/v1', rateLimiters.unauthenticatedApiRateLimiter, requireAuth);
  }

  // 6. 404 handler
  app.use(notFoundMiddleware);

  // 7. Centralized error handling
  app.use(errorHandlerMiddleware);

  return app;
}
