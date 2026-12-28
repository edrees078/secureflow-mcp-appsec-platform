import type { Server as HttpServer } from 'node:http';
import { pathToFileURL } from 'node:url';
import { createDomainServices, type DomainServices } from '@secureflow/domain';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/server';
import type { Logger } from 'pino';
import { loadMcpConfig, type McpRuntimeConfig } from './config/env.js';
import {
  createMcpApp,
  type McpAppInstance,
  type McpAuthenticatedSessionContext,
} from './app.js';
import { createMcpLogger } from './logger/logger.js';
import type { McpToolInvocationLogEntry } from './tools/read-only-tools.js';

export interface StartMcpServerOptions {
  readonly config?: McpRuntimeConfig;
  readonly services?: DomainServices;
  readonly verifier?: OAuthTokenVerifier;
  readonly logger?: Logger;
  readonly onAuthenticatedRequest?: (context: McpAuthenticatedSessionContext) => void;
  readonly onToolInvocation?: (entry: McpToolInvocationLogEntry) => void;
}

export interface RunningMcpServer {
  readonly server: HttpServer;
  readonly mcpApp: McpAppInstance;
  readonly port: number;
  readonly host: string;
  readonly close: () => Promise<void>;
}

/**
 * Starts the SecureFlow MCP HTTP server with explicit startup validation,
 * port-binding error handling (`EADDRINUSE` / `EACCES`), and deterministic teardown.
 */
export async function startMcpServer(
  options?: StartMcpServerOptions,
): Promise<RunningMcpServer> {
  const config = options?.config ?? loadMcpConfig(process.env);
  const logger = options?.logger ?? createMcpLogger({ level: config.logLevel });
  const ownsServices = !options?.services;
  const services =
    options?.services ??
    createDomainServices({
      connectionString: config.databaseUrl,
    });

  let mcpApp: McpAppInstance;
  try {
    mcpApp = createMcpApp(services, {
      config,
      logger,
      ...(options?.verifier ? { verifier: options.verifier } : {}),
      ...(options?.onAuthenticatedRequest
        ? { onAuthenticatedRequest: options.onAuthenticatedRequest }
        : {}),
      ...(options?.onToolInvocation ? { onToolInvocation: options.onToolInvocation } : {}),
    });
  } catch (err: unknown) {
    if (ownsServices) {
      await services.close();
    }
    throw err;
  }

  const server = await new Promise<HttpServer>((resolve, reject) => {
    function onStartupError(err: Error): void {
      reject(
        new Error(
          `MCP server failed to bind ${config.host}:${config.port}: ${err.message}`,
          { cause: err },
        ),
      );
    }

    const srv = mcpApp.app.listen(config.port, config.host, (err?: Error) => {
      srv.removeListener('error', onStartupError);
      if (err) {
        onStartupError(err);
        return;
      }
      resolve(srv);
    });

    srv.once('error', onStartupError);
  }).catch(async (bindErr: unknown) => {
    await mcpApp.close();
    if (ownsServices) {
      await services.close();
    }
    throw bindErr;
  });

  server.on('error', (err: Error) => {
    logger.error({ err, host: config.host, port: config.port }, 'MCP HTTP server runtime error');
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr !== null ? addr.port : config.port;

  logger.info(
    {
      host: config.host,
      port: actualPort,
      resourceUrl: config.resourceServerUrl.href,
      protectedResourceMetadataUrl: mcpApp.protectedResourceMetadataUrl,
      issuerUrl: config.oauth.issuerUrl,
    },
    'SecureFlow MCP server listening',
  );

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) {
      return;
    }
    closed = true;

    await mcpApp.close();
    await new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      });
      server.closeIdleConnections?.();
    });

    if (ownsServices) {
      await services.close();
    }
    logger.info('SecureFlow MCP server shut down cleanly');
  };

  return {
    server,
    mcpApp,
    port: actualPort,
    host: config.host,
    close,
  };
}

const isMainEntry =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  let running: RunningMcpServer | undefined;
  let shuttingDown = false;

  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;

    if (!running) {
      process.exit(0);
    }

    const forceTimer = setTimeout(() => {
      console.error(`Forced MCP server shutdown timeout reached on ${signal}`);
      process.exit(1);
    }, 10_000);
    forceTimer.unref();

    try {
      await running.close();
      clearTimeout(forceTimer);
      process.exit(0);
    } catch (err: unknown) {
      console.error(`Failed to shut down MCP server cleanly on ${signal}:`, err);
      process.exit(1);
    }
  };

  process.once('SIGINT', () => void shutdown('SIGINT'));
  process.once('SIGTERM', () => void shutdown('SIGTERM'));

  startMcpServer().then(
    (srv) => {
      running = srv;
    },
    (err: unknown) => {
      console.error('Fatal MCP server startup error:', err);
      process.exit(1);
    },
  );
}
