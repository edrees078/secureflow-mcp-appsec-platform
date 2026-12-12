import type { Request, Response, NextFunction, RequestHandler } from 'express';
import {
  createRemoteJWKSet,
  decodeProtectedHeader,
  jwtVerify,
  errors as joseErrors,
  type JWTVerifyGetKey,
  type JWTPayload,
} from 'jose';
import {
  OAuthError,
  OAuthErrorCode,
  bearerAuthChallengeResponse,
  checkResourceAllowed,
  getOAuthProtectedResourceMetadataUrl,
  verifyBearerToken,
  type AuthInfo,
  type OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import type { ActorContext, IAuthService, UserProfileEntity } from '@secureflow/domain';
import { ForbiddenError, UnauthorizedError } from '@secureflow/shared';
import type { McpRuntimeConfig } from '../config/env.js';
import type { Logger } from 'pino';
import { mcpLogger } from '../logger/logger.js';

export const ALLOWED_MCP_JWS_ALGORITHMS = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const;

const ALLOWED_ALGS_SET = new Set<string>(ALLOWED_MCP_JWS_ALGORITHMS);

export interface VerifiedMcpTokenClaims {
  readonly issuer: string;
  readonly sub: string;
  readonly clientId: string;
  readonly scopes: readonly string[];
  readonly expiresAt: number;
  readonly audiences: readonly string[];
  readonly email?: string | undefined;
  readonly emailVerified?: boolean | undefined;
}

export interface McpAuthenticatedExtra extends Record<string, unknown> {
  readonly claims: VerifiedMcpTokenClaims;
  readonly actor?: ActorContext | undefined;
  readonly user?: UserProfileEntity | undefined;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      mcpActor?: ActorContext;
      mcpUser?: UserProfileEntity;
    }
  }
}

export interface McpTokenVerifierOptions {
  readonly config: McpRuntimeConfig;
  /** Optional injectable key resolver (e.g. `createLocalJWKSet` in unit tests). */
  readonly jwks?: JWTVerifyGetKey;
  readonly logger?: Logger;
}

function normalizeAudienceList(aud: string | string[] | undefined): string[] {
  if (!aud) {
    return [];
  }
  if (typeof aud === 'string') {
    const trimmed = aud.trim();
    return trimmed ? [trimmed] : [];
  }
  if (Array.isArray(aud)) {
    return aud
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
  }
  return [];
}

function normalizeScopeList(payload: JWTPayload): string[] {
  const scopes = new Set<string>();
  const rawScope = payload['scope'];
  if (typeof rawScope === 'string') {
    for (const item of rawScope.split(/\s+/)) {
      const trimmed = item.trim();
      if (trimmed) {
        scopes.add(trimmed);
      }
    }
  }
  const rawScp = payload['scp'];
  if (Array.isArray(rawScp)) {
    for (const item of rawScp) {
      if (typeof item === 'string' && item.trim()) {
        scopes.add(item.trim());
      }
    }
  }
  return Array.from(scopes);
}

/**
 * Strips trailing ASCII forward slashes in linear O(n) time without polynomial regex backtracking.
 */
export function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

export function normalizeUrlComparisonKey(raw: string): string {
  try {
    const parsed = new URL(raw);
    const cleanHref =
      parsed.href.endsWith('/') && parsed.pathname !== '/'
        ? parsed.href.slice(0, -1)
        : parsed.href;
    return cleanHref;
  } catch {
    return stripTrailingSlashes(raw.trim());
  }
}

/**
 * Extracts and validates the canonical MCP resource URL strictly from the verified token's
 * `aud` claim (`verifiedPayload.aud`), without fabricating a URL from server configuration.
 *
 * A token audience entry is accepted only if:
 * 1. It parses as a valid `http:` or `https:` URL with no embedded credentials, query string, or fragment.
 * 2. Its normalized URL matches one of the configured `expectedAudiences` AND passes the official
 *    MCP SDK `checkResourceAllowed({ requestedResource: configuredResource, configuredResource: tokenResourceUrl })`
 *    bidirectional resource check against `configuredResource`.
 */
function extractVerifiedResourceUrlFromTokenAudiences(
  tokenAudiences: readonly string[],
  configuredResourceUrl: URL,
  normalizedExpectedAudiences: ReadonlySet<string>,
): URL | null {
  const configuredComparisonKey = normalizeUrlComparisonKey(configuredResourceUrl.href);

  for (const rawAud of tokenAudiences) {
    let parsedAudUrl: URL;
    try {
      parsedAudUrl = new URL(rawAud);
    } catch {
      continue;
    }

    if (parsedAudUrl.protocol !== 'http:' && parsedAudUrl.protocol !== 'https:') {
      continue;
    }
    if (parsedAudUrl.username || parsedAudUrl.password || parsedAudUrl.search || parsedAudUrl.hash) {
      continue;
    }

    const tokenAudKey = normalizeUrlComparisonKey(parsedAudUrl.href);
    if (tokenAudKey !== configuredComparisonKey) {
      continue;
    }
    if (!normalizedExpectedAudiences.has(tokenAudKey)) {
      continue;
    }

    const allowedForward = checkResourceAllowed({
      requestedResource: configuredResourceUrl,
      configuredResource: parsedAudUrl,
    });
    const allowedReverse = checkResourceAllowed({
      requestedResource: parsedAudUrl,
      configuredResource: configuredResourceUrl,
    });
    if (allowedForward && allowedReverse) {
      return new URL(tokenAudKey);
    }
  }

  return null;
}

function classifyJoseError(err: unknown): OAuthError {
  if (err instanceof OAuthError) {
    return err;
  }
  if (err instanceof joseErrors.JWTExpired) {
    return new OAuthError(OAuthErrorCode.InvalidToken, 'Access token has expired');
  }
  if (err instanceof joseErrors.JWTClaimValidationFailed) {
    const claim = err.claim;
    if (claim === 'iss') {
      return new OAuthError(OAuthErrorCode.InvalidToken, 'Access token issuer is not trusted');
    }
    if (claim === 'aud') {
      return new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Access token audience does not match this MCP resource server',
      );
    }
    if (claim === 'nbf') {
      return new OAuthError(OAuthErrorCode.InvalidToken, 'Access token is not yet valid (nbf)');
    }
    return new OAuthError(
      OAuthErrorCode.InvalidToken,
      `Access token claim validation failed (${claim})`,
    );
  }
  if (
    err instanceof joseErrors.JWSSignatureVerificationFailed ||
    err instanceof joseErrors.JWSInvalid ||
    err instanceof joseErrors.JWTInvalid ||
    err instanceof joseErrors.JWKSNoMatchingKey
  ) {
    return new OAuthError(
      OAuthErrorCode.InvalidToken,
      'Access token signature or format verification failed',
    );
  }
  return new OAuthError(OAuthErrorCode.InvalidToken, 'Access token verification failed');
}

/**
 * OAuth 2.1 / RFC 9068 JWT Access Token Verifier for the SecureFlow MCP Resource Server.
 *
 * Security Invariants (Phase 6 — P6-03):
 * 1. Verifies cryptographic signatures via `jose` against Keycloak JWKS using an asymmetric
 *    algorithm allowlist (`RS*`, `PS*`, `ES*`, `EdDSA`); strictly rejects `alg=none` and `HS*`.
 * 2. Enforces exact `iss` match against configured `oauth.issuerUrl`.
 * 3. Enforces resource-specific `aud` match against `oauth.expectedAudiences` (e.g.
 *    `http://127.0.0.1:3001/mcp` or `secureflow-mcp`).
 * 4. Rejects OIDC ID tokens (`typ: "ID"` or `nonce` without `Bearer`/`at+jwt` access-token type).
 * 5. Rejects tokens issued to disallowed non-MCP clients (such as `secureflow-bff`).
 * 6. Enforces `exp` and `nbf` timestamps with bounded clock tolerance.
 */
export class McpJwtTokenVerifier implements OAuthTokenVerifier {
  private readonly config: McpRuntimeConfig;
  private readonly jwks: JWTVerifyGetKey;
  private readonly logger: Logger;
  private readonly normalizedExpectedAudiences: Set<string>;
  private readonly allowedClientIds: Set<string>;
  private readonly disallowedClientIds: Set<string>;

  public constructor(options: McpTokenVerifierOptions) {
    this.config = options.config;
    this.logger = options.logger ?? mcpLogger;
    this.normalizedExpectedAudiences = new Set(
      options.config.oauth.expectedAudiences.map((aud) => normalizeUrlComparisonKey(aud)),
    );
    this.allowedClientIds = new Set(
      (options.config.oauth.allowedClientIds ?? ['secureflow-mcp-client']).map((id) =>
        id.toLowerCase(),
      ),
    );
    this.disallowedClientIds = new Set(
      options.config.oauth.disallowedClientIds.map((id) => id.toLowerCase()),
    );
    this.jwks =
      options.jwks ??
      createRemoteJWKSet(new URL(options.config.oauth.jwksUri), {
        timeoutDuration: options.config.oauth.requestTimeoutSeconds * 1000,
        cooldownDuration: 30_000,
      });
  }

  public async verifyAccessToken(rawToken: string): Promise<AuthInfo> {
    const token = rawToken.trim();
    if (!token || token.length > 16_384) {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Malformed Bearer access token');
    }

    const parts = token.split('.');
    if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Bearer token must be a compact 3-part JWS access token',
      );
    }

    let protectedHeader: ReturnType<typeof decodeProtectedHeader>;
    try {
      protectedHeader = decodeProtectedHeader(token);
    } catch {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Malformed JWT protected header');
    }

    const alg = protectedHeader.alg;
    if (!alg || typeof alg !== 'string' || !ALLOWED_ALGS_SET.has(alg)) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Unsupported or disallowed JWT signing algorithm',
      );
    }

    const headerTyp =
      typeof protectedHeader.typ === 'string' ? protectedHeader.typ.trim().toLowerCase() : '';
    if (headerTyp === 'id' || headerTyp === 'id+jwt' || headerTyp === 'application/id+jwt') {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'OIDC ID tokens cannot be used as MCP access tokens',
      );
    }

    let verifiedPayload: JWTPayload;
    try {
      const verified = await jwtVerify(token, this.jwks, {
        issuer: this.config.oauth.issuerUrl,
        audience: this.config.resourceServerUrl.href,
        algorithms: [...ALLOWED_MCP_JWS_ALGORITHMS],
        clockTolerance: this.config.oauth.clockToleranceSeconds,
        requiredClaims: ['exp', 'sub', 'aud', 'iss'],
      });
      verifiedPayload = verified.payload;
    } catch (err: unknown) {
      const classified = classifyJoseError(err);
      this.logger.warn(
        { error: classified.toResponseObject().error, reason: classified.message },
        'MCP Bearer access token verification rejected',
      );
      throw classified;
    }

    // Reject OIDC ID tokens presented instead of access tokens (Keycloak sets payload.typ = "ID" on ID tokens)
    const payloadTyp =
      typeof verifiedPayload['typ'] === 'string'
        ? verifiedPayload['typ'].trim().toLowerCase()
        : '';
    if (payloadTyp === 'id' || payloadTyp === 'id_token') {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'OIDC ID tokens cannot be used as MCP access tokens',
      );
    }
    if (
      verifiedPayload['nonce'] !== undefined &&
      payloadTyp !== 'bearer' &&
      headerTyp !== 'at+jwt' &&
      headerTyp !== 'application/at+jwt'
    ) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'OIDC ID tokens with nonce claims are not valid MCP access tokens',
      );
    }

    // Validate subject & expiration
    const sub = typeof verifiedPayload.sub === 'string' ? verifiedPayload.sub.trim() : '';
    if (!sub) {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Access token is missing required sub claim');
    }

    const exp = verifiedPayload.exp;
    if (typeof exp !== 'number' || !Number.isFinite(exp) || exp <= 0) {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Access token is missing required exp claim');
    }

    // Validate client / authorized party (enforce explicit client allowlist and reject BFF client)
    const rawAzp =
      typeof verifiedPayload['azp'] === 'string' ? verifiedPayload['azp'].trim() : '';
    const rawClientId =
      typeof verifiedPayload['client_id'] === 'string' ? verifiedPayload['client_id'].trim() : '';
    if (rawAzp && rawClientId && rawAzp !== rawClientId) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Access token contains contradictory azp and client_id claims',
      );
    }
    const azp = rawAzp || rawClientId;
    if (!azp) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Access token is missing client identifier (azp or client_id)',
      );
    }
    if (
      this.disallowedClientIds.has(azp.toLowerCase()) ||
      !this.allowedClientIds.has(azp.toLowerCase())
    ) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        `Tokens issued for client '${azp}' are not authorized to access the MCP resource server`,
      );
    }

    // Derive AuthInfo.resource strictly from validated token aud claims (never fabricated from config)
    const audiences = normalizeAudienceList(verifiedPayload.aud);
    const verifiedTokenResourceUrl = extractVerifiedResourceUrlFromTokenAudiences(
      audiences,
      this.config.resourceServerUrl,
      this.normalizedExpectedAudiences,
    );
    if (!verifiedTokenResourceUrl) {
      throw new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Access token audience does not contain the canonical MCP resource URI',
      );
    }

    const scopes = normalizeScopeList(verifiedPayload);
    const email =
      typeof verifiedPayload['email'] === 'string' && verifiedPayload['email'].trim().length > 0
        ? verifiedPayload['email'].trim()
        : undefined;
    const emailVerified =
      typeof verifiedPayload['email_verified'] === 'boolean'
        ? verifiedPayload['email_verified']
        : undefined;

    const claims: VerifiedMcpTokenClaims = {
      issuer: verifiedPayload.iss ?? this.config.oauth.issuerUrl,
      sub,
      clientId: azp,
      scopes,
      expiresAt: exp,
      audiences,
      email,
      emailVerified,
    };

    const extra: McpAuthenticatedExtra = {
      claims,
    };

    return {
      token,
      clientId: azp,
      scopes,
      expiresAt: exp,
      resource: verifiedTokenResourceUrl,
      extra,
    };
  }
}

export interface CreateMcpBearerAuthMiddlewareOptions {
  readonly config: McpRuntimeConfig;
  readonly verifier: OAuthTokenVerifier;
  readonly authService?: IAuthService | undefined;
  readonly logger?: Logger | undefined;
}

/**
 * Express middleware enforcing OAuth 2.1 Bearer token authentication, RFC 9728 `WWW-Authenticate`
 * challenges, required MCP scopes (`403 insufficient_scope`), and authoritative PostgreSQL
 * `ActorContext` resolution via `AuthService.resolveMcpTokenActor`.
 *
 * Security Invariants:
 * - Never accepts browser session cookies (`sf_session` / `__Host-sf_session`).
 * - Rejects duplicate `Authorization` headers fail-closed with HTTP 401.
 * - Maps token/scope errors to RFC 6750 / RFC 9728 `WWW-Authenticate: Bearer ...` headers.
 * - Resolves local `ActorContext` strictly through `@secureflow/domain` (`authService.resolveMcpTokenActor`).
 */
export function createMcpBearerAuthMiddleware(
  options: CreateMcpBearerAuthMiddlewareOptions,
): RequestHandler {
  const { config, verifier, authService, logger = mcpLogger } = options;
  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(config.resourceServerUrl);
  const verifyOptions = {
    verifier,
    requiredScopes: [...config.oauth.requiredScopes],
    resourceMetadataUrl,
    expectedResource: config.resourceServerUrl,
  };

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    res.setHeader('Cache-Control', 'no-store');

    // Fail-closed if multiple Authorization headers were sent
    const rawAuthHeader = req.headers['authorization'];
    if (Array.isArray(rawAuthHeader)) {
      const err = new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Multiple Authorization headers are not permitted',
      );
      const challengeRes = bearerAuthChallengeResponse(err, verifyOptions);
      const challenge = challengeRes.headers.get('WWW-Authenticate');
      if (challenge) {
        res.setHeader('WWW-Authenticate', challenge);
      }
      res.status(401).json(err.toResponseObject());
      return;
    }

    let authInfo: AuthInfo;
    try {
      authInfo = await verifyBearerToken(rawAuthHeader, verifyOptions);
    } catch (err: unknown) {
      const challengeRes = bearerAuthChallengeResponse(err, verifyOptions);
      const challenge = challengeRes.headers.get('WWW-Authenticate');
      if (challenge) {
        res.setHeader('WWW-Authenticate', challenge);
      }
      const body =
        err instanceof OAuthError
          ? err.toResponseObject()
          : new OAuthError(OAuthErrorCode.ServerError, 'Internal Server Error').toResponseObject();
      res.status(challengeRes.status).json(body);
      return;
    }

    // Resolve authoritative SecureFlow ActorContext via @secureflow/domain AuthService
    if (!authService || typeof authService.resolveMcpTokenActor !== 'function') {
      logger.error('MCP authentication failed: domain AuthService.resolveMcpTokenActor is unavailable');
      res.status(500).json({
        error: 'server_error',
        error_description: 'Authentication service is unavailable',
      });
      return;
    }

    const extra = (authInfo.extra ?? {}) as Partial<McpAuthenticatedExtra>;
    const claims = extra.claims;
    if (!claims || typeof claims.sub !== 'string' || typeof claims.issuer !== 'string') {
      const invalidErr = new OAuthError(
        OAuthErrorCode.InvalidToken,
        'Verified token is missing required identity claims',
      );
      const challengeRes = bearerAuthChallengeResponse(invalidErr, verifyOptions);
      const challenge = challengeRes.headers.get('WWW-Authenticate');
      if (challenge) {
        res.setHeader('WWW-Authenticate', challenge);
      }
      res.status(401).json(invalidErr.toResponseObject());
      return;
    }

    try {
      const resolved = await authService.resolveMcpTokenActor({
        issuer: claims.issuer,
        expectedIssuer: config.oauth.issuerUrl,
        sub: claims.sub,
        ...(claims.email !== undefined ? { email: claims.email } : {}),
        ...(claims.emailVerified !== undefined ? { emailVerified: claims.emailVerified } : {}),
      });

      const enrichedExtra: McpAuthenticatedExtra = {
        claims,
        actor: resolved.actor,
        user: resolved.user,
      };
      req.auth = {
        ...authInfo,
        extra: enrichedExtra,
      };
      req.mcpActor = resolved.actor;
      req.mcpUser = resolved.user;
      next();
    } catch (domainErr: unknown) {
      if (domainErr instanceof UnauthorizedError) {
        const oauthErr = new OAuthError(OAuthErrorCode.InvalidToken, domainErr.message);
        const challengeRes = bearerAuthChallengeResponse(oauthErr, verifyOptions);
        const challenge = challengeRes.headers.get('WWW-Authenticate');
        if (challenge) {
          res.setHeader('WWW-Authenticate', challenge);
        }
        res.status(401).json(oauthErr.toResponseObject());
        return;
      }

      if (domainErr instanceof ForbiddenError) {
        res.status(403).json({
          error: 'access_denied',
          error_description: domainErr.message,
        });
        return;
      }

      logger.error({ err: domainErr }, 'Unexpected error resolving MCP actor context');
      res.status(500).json({
        error: 'server_error',
        error_description: 'Internal authentication error',
      });
    }
  };
}
