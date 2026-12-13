import type { IncomingMessage, Server, ServerResponse } from 'node:http';

export interface TrustedUpstreamOrigin {
  readonly scheme: 'http:' | 'https:';
  readonly hostname: string;
  readonly port: number;
  readonly hostHeader: string;
  readonly origin: string;
}

export interface FrontendDistServerOptions {
  readonly distDir: string;
  readonly apiProxyTarget?: string | undefined;
  readonly connectOrigins?: readonly string[] | undefined;
  readonly https?: boolean | undefined;
  readonly securityHeaders?: Record<string, string> | undefined;
  readonly maxProxyBodyBytes?: number | undefined;
  readonly maxProxyResponseBytes?: number | undefined;
  readonly proxyTimeoutMs?: number | undefined;
  readonly bodyReadTimeoutMs?: number | undefined;
  readonly headersTimeoutMs?: number | undefined;
  readonly requestTimeoutMs?: number | undefined;
  readonly keepAliveTimeoutMs?: number | undefined;
}

export const FRONTEND_MIME_TYPES: Readonly<Record<string, string>>;

export const ALLOWED_PROXY_METHODS: ReadonlySet<string>;

export function parseTrustedUpstreamOrigin(target: string): TrustedUpstreamOrigin;

export function handleFrontendDistRequest(
  req: IncomingMessage,
  res: ServerResponse,
  options: FrontendDistServerOptions,
): Promise<void>;

export function createFrontendDistServer(
  options: FrontendDistServerOptions,
): Server;
