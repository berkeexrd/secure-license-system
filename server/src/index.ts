import { buildServer } from './app.js';
import { loadServerConfig } from './config.js';

async function main(): Promise<void> {
  const config = loadServerConfig();
  const built = await buildServer({ config });
  const { logger } = built.ctx;

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'Received shutdown signal; draining server cleanly');

    const hardExitTimer = setTimeout(() => {
      logger.error('Graceful shutdown exceeded timeout; forcing exit');
      process.exit(1);
    }, config.shutdownTimeoutMs);
    hardExitTimer.unref();

    try {
      await built.stop();
      clearTimeout(hardExitTimer);
      logger.info('Server shutdown complete');
      process.exit(0);
    } catch (err) {
      clearTimeout(hardExitTimer);
      logger.error({ err }, 'Error during graceful shutdown');
      process.exit(1);
    }
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  const started = await built.start();
  logger.info(
    {
      mode: config.serverMode,
      httpUrl: started.httpUrl,
      tlsHost: started.tlsHost,
      tlsPort: started.tlsPort,
    },
    'Secure License System v2.0 server started',
  );
}

main().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
