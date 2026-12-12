import { Router } from 'express';
import type { Router as ExpressRouter, Request, Response, NextFunction, RequestHandler } from 'express';
import { z } from 'zod';
import { DomainValidationError, SecureFlowError, UnauthorizedError } from '@secureflow/shared';
import type { IAuthService } from '@secureflow/domain';
import type { AuthRuntimeConfig } from '../../config/auth.js';
import type { OidcAuthFlowCoordinator } from '../../auth/oidc-flow.js';
import { logger } from '../../logger/logger.js';
import {
  createAuthRateLimiter,
  type ApiRateLimitPolicyConfig,
} from '../../middleware/rate-limit.js';
import {
  serializeOidcTxnCookie,
  serializeSessionCookie,
  clearOidcTxnCookie,
  clearSessionCookie,
  readOidcTxnCookie,
  readSessionCookie,
} from '../../auth/cookies.js';

const LOCAL_LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function resolveBrowserPostLoginRedirect(
  req: Request,
  authConfig: AuthRuntimeConfig,
  returnTo: string,
): string {
  if (authConfig.mode === 'production') {
    return returnTo;
  }

  const requestHost = req.get('host')?.trim();
  if (!requestHost) {
    return returnTo;
  }

  let requestUrl: URL;
  try {
    requestUrl = new URL(`http://${requestHost}`);
  } catch {
    return returnTo;
  }

  const requestHostname = requestUrl.hostname.toLowerCase();
  if (!LOCAL_LOOPBACK_HOSTNAMES.has(requestHostname)) {
    return returnTo;
  }

  for (const allowedOrigin of authConfig.allowedOrigins) {
    try {
      const originUrl = new URL(allowedOrigin);
      if (
        originUrl.hostname.toLowerCase() === requestHostname &&
        originUrl.host !== requestUrl.host
      ) {
        return new URL(returnTo, originUrl.origin).toString();
      }
    } catch {
      continue;
    }
  }

  return returnTo;
}

const LogoutBodySchema = z
  .object({
    postLogoutRedirectUri: z.string().trim().min(1).max(2048).optional(),
  })
  .strict();

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function getCallbackFailureSummary(statusCode: number): string {
  if (statusCode >= 500) {
    return 'An unexpected authentication error occurred. Please start a fresh sign-in.';
  }
  if (statusCode === 400) {
    return 'The authentication callback request was incomplete or invalid. Please start a fresh sign-in.';
  }
  return 'This sign-in attempt expired, was already completed, or could not be verified. Please start a fresh sign-in.';
}

function renderCallbackRecoveryHtml(options: {
  readonly loginUrl: string;
  readonly retryLoginUrl: string;
  readonly statusCode: number;
}): string {
  const safeLoginUrl = escapeHtml(options.loginUrl);
  const safeRetryLoginUrl = escapeHtml(options.retryLoginUrl);
  const safeSummary = escapeHtml(getCallbackFailureSummary(options.statusCode));

  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>SecureFlow Sign-In Recovery</title>
  </head>
  <body>
    <main data-testid="oidc-callback-recovery">
      <h1>Sign-in could not be completed</h1>
      <p>${safeSummary}</p>
      <p>HTTP status: ${options.statusCode}. No new session was established from this request.</p>
      <p>
        <a href="${safeLoginUrl}">Return to SecureFlow Sign-In</a>
        &nbsp;|&nbsp;
        <a href="${safeRetryLoginUrl}">Start a New Keycloak Sign-In</a>
      </p>
    </main>
  </body>
</html>`;
}

export interface AuthRouterOptions {
  readonly authService: IAuthService;
  readonly flowCoordinator: OidcAuthFlowCoordinator;
  readonly authConfig: AuthRuntimeConfig;
  readonly sessionAuthMiddleware: RequestHandler;
  readonly csrfMiddleware: RequestHandler;
  readonly unauthenticatedRateLimiter: RequestHandler;
  readonly authenticatedRateLimiter: RequestHandler;
  readonly authRateLimit?: ApiRateLimitPolicyConfig | undefined;
  readonly bodyParsers?: readonly RequestHandler[];
}

/**
 * Creates the Express router for Integrated BFF Authentication endpoints (/api/v1/auth).
 *
 * In accordance with Phase 4 security specifications:
 * 1. Public endpoints:
 *    - GET /api/v1/auth/login — Initiates OIDC flow, sets OIDC txn cookie, redirects to IdP.
 *    - GET /api/v1/auth/callback — Consumes txn cookie, exchanges code, sets session cookie.
 * 2. Protected endpoints:
 *    - GET /api/v1/auth/me — Requires active session cookie, returns user & session CSRF token.
 *    - POST /api/v1/auth/logout — Requires active session cookie AND anti-CSRF token, revokes session in DB.
 * 3. Fail-Closed Boundaries:
 *    - Callback failures burn transaction and never establish authenticated session.
 *    - Replay or expiration of OIDC transaction fails with HTTP 401.
 *    - Zero secrets leaked in responses or headers.
 */
export function createAuthRouter(options: AuthRouterOptions): ExpressRouter {
  const router = Router();
  const {
    authService,
    flowCoordinator,
    authConfig,
    sessionAuthMiddleware,
    csrfMiddleware,
    unauthenticatedRateLimiter,
    authenticatedRateLimiter,
    authRateLimit,
    bodyParsers = [],
  } = options;

  const authRateLimiter = createAuthRateLimiter(authRateLimit);

  router.use((_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 1. GET /login — Public endpoint initiating OIDC Authorization Code Flow with PKCE
  router.get('/login', authRateLimiter, async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const rawReturnTo = typeof req.query['returnTo'] === 'string' ? req.query['returnTo'].trim() : undefined;
      const returnTo =
        rawReturnTo && rawReturnTo.startsWith('/') && !rawReturnTo.startsWith('//') && !rawReturnTo.includes('\\')
          ? rawReturnTo
          : '/';

      const started = await flowCoordinator.startAuthorizationFlow({ returnTo }, new Date());
      const maxAgeSeconds = Math.max(1, Math.floor((started.expiresAt.getTime() - Date.now()) / 1000));
      const txnCookie = serializeOidcTxnCookie(authConfig.cookies, started.rawTxnToken, maxAgeSeconds);
      res.setHeader('Set-Cookie', txnCookie);
      res.redirect(302, started.authorizationUrl.toString());
    } catch (err) {
      next(err);
    }
  });

  // 2. GET /callback — Public callback endpoint completing OIDC exchange & establishing session
  router.get('/callback', authRateLimiter, async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const txnExtract = readOidcTxnCookie(req.headers['cookie'], authConfig.cookies);
      if (!txnExtract.present || txnExtract.status !== 'ok' || !txnExtract.value) {
        res.setHeader('Set-Cookie', clearOidcTxnCookie(authConfig.cookies));
        throw new UnauthorizedError('OIDC transaction cookie missing or invalid');
      }

      let completed;
      try {
        const host = req.get('host') ?? '127.0.0.1:3000';
        const protocol = authConfig.cookies.secure ? 'https' : (req.protocol ?? 'http');
        let callbackUrl: URL;
        try {
          callbackUrl = new URL(req.originalUrl, `${protocol}://${host}`);
        } catch {
          throw new DomainValidationError('Malformed callback host or request URL');
        }

        completed = await flowCoordinator.completeAuthorizationCallback(
          {
            callbackUrl,
            rawTxnToken: txnExtract.value,
            ipAddress: req.ip ?? null,
            userAgent: req.get('user-agent') ?? null,
          },
          new Date(),
        );
      } catch (exchangeErr) {
        res.setHeader('Set-Cookie', clearOidcTxnCookie(authConfig.cookies));
        throw exchangeErr;
      }

      const maxAgeSeconds = Math.max(1, Math.floor((completed.expiresAt.getTime() - Date.now()) / 1000));
      const sessionCookie = serializeSessionCookie(authConfig.cookies, completed.rawSessionToken, maxAgeSeconds);
      const clearTxn = clearOidcTxnCookie(authConfig.cookies);
      res.setHeader('Set-Cookie', [sessionCookie, clearTxn]);

      if (req.accepts('json') && !req.accepts('html')) {
        res.status(200).json({
          data: {
            user: completed.user,
            sessionId: completed.sessionId,
            csrfToken: completed.csrfToken,
            returnTo: completed.returnTo,
          },
        });
      } else {
        const redirectTarget = resolveBrowserPostLoginRedirect(req, authConfig, completed.returnTo);
        res.redirect(302, redirectTarget);
      }
    } catch (err) {
      if (!res.headersSent && !res.getHeader('Set-Cookie')) {
        res.setHeader('Set-Cookie', clearOidcTxnCookie(authConfig.cookies));
      }

      if (req.accepts(['json', 'html']) === 'html') {
        const statusCode = err instanceof SecureFlowError ? err.statusCode : 500;
        if (statusCode >= 500) {
          logger.error(
            { err, requestId: req.id, method: req.method },
            'OIDC callback failed with internal server error',
          );
        }

        const loginUrl = resolveBrowserPostLoginRedirect(
          req,
          authConfig,
          '/login?authError=callback_failed',
        );
        const retryLoginUrl = resolveBrowserPostLoginRedirect(
          req,
          authConfig,
          '/api/v1/auth/login?returnTo=%2F',
        );

        res
          .status(statusCode)
          .type('html')
          .send(
            renderCallbackRecoveryHtml({
              loginUrl,
              retryLoginUrl,
              statusCode,
            }),
          );
        return;
      }

      next(err);
    }
  });

  // 3. GET /me — Protected endpoint returning authenticated user identity & session anti-CSRF token
  router.get('/me', unauthenticatedRateLimiter, sessionAuthMiddleware, authenticatedRateLimiter, (req: Request, res: Response): void => {
    res.status(200).json({
      data: {
        actor: req.actor,
        sessionId: req.sessionId,
        csrfToken: req.sessionCsrfToken,
      },
    });
  });

  // 4. POST /logout — Protected endpoint requiring session authentication and CSRF token before body parsing
  router.post('/logout', unauthenticatedRateLimiter, sessionAuthMiddleware, authenticatedRateLimiter, csrfMiddleware, ...bodyParsers, async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const parsedResult = LogoutBodySchema.safeParse(req.body ?? {});
      if (!parsedResult.success) {
        throw new DomainValidationError('Invalid logout request body');
      }

      const endSessionUrl = await flowCoordinator.buildLogoutUrl({
        postLogoutRedirectUri: parsedResult.data.postLogoutRedirectUri,
      });

      const extraction = readSessionCookie(req.headers['cookie'], authConfig.cookies);
      if (extraction.present && extraction.status === 'ok' && extraction.value) {
        await authService.revokeSession(
          {
            rawSessionToken: extraction.value,
            reason: 'USER_LOGOUT',
            ipAddress: req.ip ?? null,
            userAgent: req.get('user-agent') ?? null,
          },
          new Date(),
        );
      }

      const clearSession = clearSessionCookie(authConfig.cookies);
      const clearTxn = clearOidcTxnCookie(authConfig.cookies);
      res.setHeader('Set-Cookie', [clearSession, clearTxn]);

      res.status(200).json({
        data: {
          loggedOut: true,
          endSessionUrl: endSessionUrl ? endSessionUrl.toString() : null,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
