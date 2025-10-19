const path = require('path');
require('dotenv').config();

const config = {
  // Server settings
  server: {
    port: process.env.SERVER_PORT || 8443,
    host: process.env.SERVER_HOST || '0.0.0.0',
    tls: {
      key: process.env.TLS_KEY_PATH || path.join(__dirname, '../../certificates/server.key'),
      cert: process.env.TLS_CERT_PATH || path.join(__dirname, '../../certificates/server.crt'),
      ca: process.env.TLS_CA_PATH || path.join(__dirname, '../../certificates/ca.crt')
    }
  },

  // Database settings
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

  // Security settings
  security: {
    sessionTimeout: parseInt(process.env.SESSION_TIMEOUT) || 300, // 5 minutes
    maxLoginAttempts: parseInt(process.env.MAX_LOGIN_ATTEMPTS) || 5,
    lockoutDuration: parseInt(process.env.LOCKOUT_DURATION) || 900, // 15 minutes
    tokenSecret: process.env.TOKEN_SECRET || 'your-secret-key-change-in-production',
    encryptionKey: process.env.ENCRYPTION_KEY || 'your-encryption-key-change-in-production',
    hmacKey: process.env.HMAC_KEY || 'your-hmac-key-change-in-production',
    bcryptRounds: parseInt(process.env.BCRYPT_ROUNDS) || 12
  },

  // File settings
  files: {
    uploadPath: process.env.FILES_UPLOAD_PATH || path.join(__dirname, '../files'),
    chunkSize: parseInt(process.env.FILE_CHUNK_SIZE) || 8192,
    maxFileSize: parseInt(process.env.MAX_FILE_SIZE) || 100 * 1024 * 1024, // 100MB
    allowedExtensions: (process.env.ALLOWED_EXTENSIONS || 'exe,zip,json,csv,txt').split(',')
  },

  // Logging settings
  logging: {
    level: process.env.LOG_LEVEL || 'info',
    file: process.env.LOG_FILE || path.join(__dirname, '../logs/server.log'),
    maxSize: process.env.LOG_MAX_SIZE || '10m',
    maxFiles: parseInt(process.env.LOG_MAX_FILES) || 5
  },

  // Rate limiting
  rateLimit: {
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW) || 15 * 60 * 1000, // 15 minutes
    max: parseInt(process.env.RATE_LIMIT_MAX) || 100, // limit each IP to 100 requests per windowMs
    message: 'Çok fazla istek gönderildi, lütfen daha sonra tekrar deneyin.'
  },

  // Admin panel settings
  admin: {
    port: process.env.ADMIN_PORT || 3000,
    sessionSecret: process.env.ADMIN_SESSION_SECRET || 'admin-session-secret-change-in-production',
    maxSessions: parseInt(process.env.ADMIN_MAX_SESSIONS) || 10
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
  'TOKEN_SECRET',
  'ENCRYPTION_KEY',
  'HMAC_KEY'
];

const missingVars = requiredEnvVars.filter(varName => !process.env[varName]);
if (missingVars.length > 0 && process.env.NODE_ENV === 'production') {
  console.error('HATA: Aşağıdaki environment değişkenleri production ortamında zorunludur:');
  missingVars.forEach(varName => console.error(`  - ${varName}`));
  process.exit(1);
}

module.exports = config;
