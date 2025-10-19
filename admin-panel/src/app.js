const express = require('express');
const session = require('express-session');
const cors = require('cors');
const helmet = require('helmet');
const compression = require('compression');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const path = require('path');

const config = require('./config');
const database = require('./database');
const logger = require('./logger');

// Routes
const authRoutes = require('./routes/auth');
const userRoutes = require('./routes/users');
const fileRoutes = require('./routes/files');
const dashboardRoutes = require('./routes/dashboard');

// Middleware
const { 
  checkSessionTimeout, 
  logRequest, 
  errorHandler 
} = require('./middleware/auth');

class AdminPanel {
  constructor() {
    this.app = express();
    this.setupMiddleware();
    this.setupRoutes();
    this.setupErrorHandling();
  }

  setupMiddleware() {
    // Security middleware
    this.app.use(helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'", "https://cdnjs.cloudflare.com"],
          scriptSrc: ["'self'", "https://cdnjs.cloudflare.com"],
          imgSrc: ["'self'", "data:", "https:"],
          connectSrc: ["'self'"],
          fontSrc: ["'self'", "https://cdnjs.cloudflare.com"]
        }
      }
    }));

    // CORS
    this.app.use(cors({
      origin: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : true,
      credentials: true
    }));

    // Compression
    this.app.use(compression());

    // Logging
    this.app.use(morgan('combined', {
      stream: {
        write: (message) => logger.logInfo(message.trim())
      }
    }));

    // Rate limiting
    const limiter = rateLimit({
      windowMs: config.rateLimit.windowMs,
      max: config.rateLimit.max,
      message: {
        error: 'Too Many Requests',
        message: config.rateLimit.message
      },
      standardHeaders: true,
      legacyHeaders: false
    });
    this.app.use('/api/', limiter);

    // Body parsing
    this.app.use(express.json({ limit: '10mb' }));
    this.app.use(express.urlencoded({ extended: true, limit: '10mb' }));

    // Session configuration
    this.app.use(session({
      secret: config.server.sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        secure: process.env.NODE_ENV === 'production',
        httpOnly: true,
        maxAge: config.security.sessionTimeout * 1000
      }
    }));

    // Custom middleware
    this.app.use(checkSessionTimeout);
    this.app.use(logRequest);

    // Static files
    this.app.use(express.static(path.join(__dirname, '../public')));
  }

  setupRoutes() {
    // API routes
    this.app.use('/api/auth', authRoutes);
    this.app.use('/api/users', userRoutes);
    this.app.use('/api/files', fileRoutes);
    this.app.use('/api/dashboard', dashboardRoutes);

    // Health check
    this.app.get('/api/health', (req, res) => {
      res.json({
        status: 'ok',
        timestamp: new Date().toISOString(),
        uptime: process.uptime(),
        version: require('../package.json').version
      });
    });

    // Serve admin panel
    this.app.get('*', (req, res) => {
      res.sendFile(path.join(__dirname, '../public/index.html'));
    });
  }

  setupErrorHandling() {
    // 404 handler
    this.app.use((req, res) => {
      res.status(404).json({
        error: 'Not Found',
        message: 'Endpoint bulunamadı'
      });
    });

    // Error handler
    this.app.use(errorHandler);
  }

  async start() {
    try {
      // Veritabanına bağlan
      await database.connect();

      // Sunucuyu başlat
      this.app.listen(config.server.port, config.server.host, () => {
        logger.logInfo(`Admin panel başlatıldı: http://${config.server.host}:${config.server.port}`);
      });

    } catch (error) {
      logger.logError(error, { context: 'Admin Panel Start' });
      process.exit(1);
    }
  }

  async stop() {
    try {
      await database.disconnect();
      logger.logInfo('Admin panel durduruldu');
    } catch (error) {
      logger.logError(error, { context: 'Admin Panel Stop' });
    }
  }
}

// Graceful shutdown
process.on('SIGTERM', async () => {
  logger.logInfo('SIGTERM sinyali alındı, admin panel durduruluyor...');
  if (global.adminPanel) {
    await global.adminPanel.stop();
  }
  process.exit(0);
});

process.on('SIGINT', async () => {
  logger.logInfo('SIGINT sinyali alındı, admin panel durduruluyor...');
  if (global.adminPanel) {
    await global.adminPanel.stop();
  }
  process.exit(0);
});

// Admin paneli başlat
const adminPanel = new AdminPanel();
global.adminPanel = adminPanel;
adminPanel.start().catch(error => {
  logger.logError(error, { context: 'Admin Panel Initialization' });
  process.exit(1);
});

module.exports = adminPanel;
