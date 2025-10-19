const path = require('path');
require('dotenv').config();

const config = {
  // Server settings
  server: {
    port: process.env.ADMIN_PORT || 3000,
    host: process.env.ADMIN_HOST || '0.0.0.0',
    sessionSecret: process.env.ADMIN_SESSION_SECRET || 'admin-session-secret-change-in-production',
    maxSessions: parseInt(process.env.ADMIN_MAX_SESSIONS) || 10
  },

  // Database settings (same as socket server)
  database: {
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || 'password',
    database: process.env.DB_NAME || 'license_system',
    connectionLimit: process.env.DB_CONNECTION_LIMIT || 10,
    acquireTimeout: process.env.DB_ACQUIRE_TIMEOUT || 60000,
    timeout: process.env.DB_TIMEOUT || 60000,
    reconnect: true
  },

  // Socket server settings
  socketServer: {
    host: process.env.SOCKET_SERVER_HOST || 'localhost',
    port: process.env.SOCKET_SERVER_PORT || 8443,
    apiPort: process.env.SOCKET_API_PORT || 8444
  },

  // Security settings
  security: {
    sessionTimeout: parseInt(process.env.ADMIN_SESSION_TIMEOUT) || 3600, // 1 hour
    maxLoginAttempts: parseInt(process.env.ADMIN_MAX_LOGIN_ATTEMPTS) || 5,
    lockoutDuration: parseInt(process.env.ADMIN_LOCKOUT_DURATION) || 900, // 15 minutes
    bcryptRounds: parseInt(process.env.BCRYPT_ROUNDS) || 12,
    jwtSecret: process.env.ADMIN_JWT_SECRET || 'admin-jwt-secret-change-in-production'
  },

  // File upload settings
  upload: {
    maxFileSize: parseInt(process.env.MAX_FILE_SIZE) || 100 * 1024 * 1024, // 100MB
    allowedExtensions: (process.env.ALLOWED_EXTENSIONS || 'exe,zip,json,csv,txt').split(','),
    uploadPath: process.env.FILES_UPLOAD_PATH || path.join(__dirname, '../files')
  },

  // Logging settings
  logging: {
    level: process.env.LOG_LEVEL || 'info',
    file: process.env.ADMIN_LOG_FILE || path.join(__dirname, '../logs/admin.log'),
    maxSize: process.env.LOG_MAX_SIZE || '10m',
    maxFiles: parseInt(process.env.LOG_MAX_FILES) || 5
  },

  // Rate limiting
  rateLimit: {
    windowMs: parseInt(process.env.ADMIN_RATE_LIMIT_WINDOW) || 15 * 60 * 1000, // 15 minutes
    max: parseInt(process.env.ADMIN_RATE_LIMIT_MAX) || 50, // limit each IP to 50 requests per windowMs
    message: 'Çok fazla istek gönderildi, lütfen daha sonra tekrar deneyin.'
  },

  // Pagination settings
  pagination: {
    defaultLimit: parseInt(process.env.PAGINATION_LIMIT) || 20,
    maxLimit: parseInt(process.env.PAGINATION_MAX_LIMIT) || 100
  },

  // Dashboard settings
  dashboard: {
    refreshInterval: parseInt(process.env.DASHBOARD_REFRESH_INTERVAL) || 30000, // 30 seconds
    chartDataPoints: parseInt(process.env.CHART_DATA_POINTS) || 24
  },

  // Development settings
  development: {
    debug: process.env.NODE_ENV === 'development',
    verbose: process.env.VERBOSE === 'true'
  }
};

// Validation
const requiredEnvVars = [
  'DB_PASSWORD',
  'ADMIN_SESSION_SECRET',
  'ADMIN_JWT_SECRET'
];

const missingVars = requiredEnvVars.filter(varName => !process.env[varName]);
if (missingVars.length > 0 && process.env.NODE_ENV === 'production') {
  console.error('HATA: Aşağıdaki environment değişkenleri production ortamında zorunludur:');
  missingVars.forEach(varName => console.error(`  - ${varName}`));
  process.exit(1);
}

module.exports = config;
