const SocketServer = require('./socket_server');
const config = require('./config');
const logger = require('./logger');

class LicenseServer {
  constructor() {
    this.socketServer = new SocketServer();
    this.isShuttingDown = false;
  }

  async start() {
    try {
      logger.logInfo('Lisans sunucusu başlatılıyor...');

      // Graceful shutdown handlers
      this.setupGracefulShutdown();

      // Socket sunucusunu başlat
      await this.socketServer.start();

      logger.logInfo('Lisans sunucusu başarıyla başlatıldı');

    } catch (error) {
      logger.logError(error, { context: 'Server Start' });
      process.exit(1);
    }
  }

  async stop() {
    if (this.isShuttingDown) return;
    
    this.isShuttingDown = true;
    logger.logInfo('Lisans sunucusu durduruluyor...');

    try {
      await this.socketServer.stop();
      logger.logInfo('Lisans sunucusu başarıyla durduruldu');
    } catch (error) {
      logger.logError(error, { context: 'Server Stop' });
    }
  }

  setupGracefulShutdown() {
    // SIGTERM handler
    process.on('SIGTERM', async () => {
      logger.logInfo('SIGTERM sinyali alındı, sunucu durduruluyor...');
      await this.stop();
      process.exit(0);
    });

    // SIGINT handler (Ctrl+C)
    process.on('SIGINT', async () => {
      logger.logInfo('SIGINT sinyali alındı, sunucu durduruluyor...');
      await this.stop();
      process.exit(0);
    });

    // Uncaught exception handler
    process.on('uncaughtException', async (error) => {
      logger.logError(error, { context: 'Uncaught Exception' });
      await this.stop();
      process.exit(1);
    });

    // Unhandled rejection handler
    process.on('unhandledRejection', async (reason, promise) => {
      logger.logError(new Error(`Unhandled Rejection: ${reason}`), { 
        context: 'Unhandled Rejection',
        promise: promise.toString()
      });
      await this.stop();
      process.exit(1);
    });
  }
}

// Sunucuyu başlat
const server = new LicenseServer();
server.start().catch(error => {
  logger.logError(error, { context: 'Server Initialization' });
  process.exit(1);
});
