export type FrontendSecurityHeaderMode = 'production-bundle' | 'dev-hmr';

export interface FrontendSecurityHeaderOptions {
  readonly mode?: FrontendSecurityHeaderMode;
  readonly connectOrigins?: readonly string[];
  readonly https?: boolean;
  readonly hstsMaxAgeSeconds?: number;
  readonly hstsIncludeSubDomains?: boolean;
}

export const FRONTEND_SECURITY_MODES: readonly FrontendSecurityHeaderMode[];

export function buildFrontendCsp(
  options?: Pick<FrontendSecurityHeaderOptions, 'connectOrigins' | 'https'>,
): string;

export function buildFrontendSecurityHeaders(
  options?: FrontendSecurityHeaderOptions,
): Record<string, string>;
