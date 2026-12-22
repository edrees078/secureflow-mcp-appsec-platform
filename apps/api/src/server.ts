import { createApp } from './app.js';
import { env } from './config/env.js';
import { loadAuthConfig } from './config/auth.js';
import { logger } from './logger/logger.js';
import { createDomainServices } from '@secureflow/domain';

// Initialize production domain services container through the approved composition root
const domainServices = createDomainServices({
  connectionString: env.DATABASE_URL,
});

const authConfig = env.AUTH_ENABLED ? loadAuthConfig(process.env) : undefined;
const app = createApp(domainServices, {
  ...(authConfig ? { authConfig } : {}),
  trustProxyHops: env.TRUST_PROXY_HOPS,
});

const server = app.listen(env.PORT, () => {
  logger.info(
    {
      port: env.PORT,
      nodeEnv: env.NODE_ENV,
      logLevel: env.LOG_LEVEL,
      corsOrigin: env.CORS_ORIGIN,
      trustProxyHops: env.TRUST_PROXY_HOPS,
    },
    'SecureFlow API server listening'
  );
});

let shuttingDown = false;

async function gracefulShutdown(signal: string): Promise<void> {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  logger.info({ signal }, 'Received shutdown signal, closing HTTP server gracefully...');

  // Force shutdown after 10 seconds timeout
  const forceTimer = setTimeout(() => {
    logger.error('Forced shutdown timeout reached, exiting process');
    process.exit(1);
  }, 10_000);
  forceTimer.unref();

  server.close(async (err) => {
    if (err) {
      logger.error({ err }, 'Error during HTTP server close');
      process.exit(1);
    }
    try {
      await domainServices.close();
      logger.info('Domain services connection pool closed successfully');
      logger.info('HTTP server closed successfully');
      clearTimeout(forceTimer);
      process.exit(0);
    } catch (closeErr) {
      logger.error({ err: closeErr }, 'Error closing domain services connection pool');
      process.exit(1);
    }
  });
  server.closeIdleConnections?.();
}

process.on('SIGTERM', () => void gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => void gracefulShutdown('SIGINT'));
