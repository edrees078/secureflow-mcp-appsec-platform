import type { IncomingMessage, Server, ServerResponse } from 'node:http';

export interface FrontendDistServerOptions {
  readonly distDir: string;
  readonly apiProxyTarget?: string | undefined;
  readonly connectOrigins?: readonly string[] | undefined;
  readonly https?: boolean | undefined;
  readonly securityHeaders?: Record<string, string> | undefined;
}

export const FRONTEND_MIME_TYPES: Readonly<Record<string, string>>;

export function handleFrontendDistRequest(
  req: IncomingMessage,
  res: ServerResponse,
  options: FrontendDistServerOptions,
): Promise<void>;

export function createFrontendDistServer(
  options: FrontendDistServerOptions,
): Server;
