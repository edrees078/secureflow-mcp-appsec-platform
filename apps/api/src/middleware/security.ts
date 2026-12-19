import helmet from 'helmet';
import cors from 'cors';
import type { RequestHandler } from 'express';
import { env } from '../config/env.js';

export function createSecurityMiddleware(
  explicitAllowedOrigins?: readonly string[],
): RequestHandler[] {
  const isProduction = env.NODE_ENV === 'production';

  const cspDirectives: Record<string, readonly string[]> = {
    defaultSrc: ["'none'"],
    baseUri: ["'none'"],
    formAction: ["'none'"],
    frameAncestors: ["'none'"],
    objectSrc: ["'none'"],
    scriptSrc: ["'none'"],
    styleSrc: ["'none'"],
  };
  if (isProduction) {
    cspDirectives['upgradeInsecureRequests'] = [];
  }

  const helmetMiddleware = helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: cspDirectives,
    },
    frameguard: {
      action: 'sameorigin' as const,
    },
    xContentTypeOptions: true,
    hsts: isProduction
      ? {
          maxAge: 31536000,
          includeSubDomains: true,
          preload: env.HSTS_PRELOAD,
        }
      : false,
  });

  const corsMiddleware = cors({
    origin(requestOrigin, callback) {
      // Allow requests with no origin (e.g. curl, server-to-server)
      if (!requestOrigin) {
        callback(null, true);
        return;
      }

      const allowedOrigins =
        explicitAllowedOrigins && explicitAllowedOrigins.length > 0
          ? explicitAllowedOrigins
          : env.CORS_ORIGIN.split(',').map((o) => o.trim());

      if (allowedOrigins.includes(requestOrigin)) {
        callback(null, true);
      } else {
        callback(new Error(`CORS origin '${requestOrigin}' not allowed`));
      }
    },
    credentials: true,
    methods: ['GET', 'HEAD', 'PUT', 'PATCH', 'POST', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-Id', 'X-CSRF-Token'],
    exposedHeaders: ['X-Request-Id', 'RateLimit', 'RateLimit-Policy', 'Retry-After'],
  });

  return [helmetMiddleware, corsMiddleware];
}
