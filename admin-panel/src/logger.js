const winston = require('winston');
const path = require('path');
const config = require('./config');

// Log format
const logFormat = winston.format.combine(
  winston.format.timestamp({
    format: 'YYYY-MM-DD HH:mm:ss'
  }),
  winston.format.errors({ stack: true }),
  winston.format.json()
);

// Console format for development
const consoleFormat = winston.format.combine(
  winston.format.colorize(),
  winston.format.timestamp({
    format: 'HH:mm:ss'
  }),
  winston.format.printf(({ timestamp, level, message, ...meta }) => {
    let msg = `${timestamp} [${level}]: ${message}`;
    if (Object.keys(meta).length > 0) {
      msg += ` ${JSON.stringify(meta)}`;
    }
    return msg;
  })
);

// Create logger
const logger = winston.createLogger({
  level: config.logging.level,
  format: logFormat,
  defaultMeta: { service: 'admin-panel' },
  transports: [
    // File transport
    new winston.transports.File({
      filename: config.logging.file,
      maxsize: config.logging.maxSize,
      maxFiles: config.logging.maxFiles,
      tailable: true
    }),
    
    // Error file transport
    new winston.transports.File({
      filename: path.join(path.dirname(config.logging.file), 'admin-error.log'),
      level: 'error',
      maxsize: config.logging.maxSize,
      maxFiles: config.logging.maxFiles,
      tailable: true
    })
  ]
});

// Add console transport in development
if (config.development.debug) {
  logger.add(new winston.transports.Console({
    format: consoleFormat
  }));
}

// Security event logger
const securityLogger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  defaultMeta: { service: 'admin-security' },
  transports: [
    new winston.transports.File({
      filename: path.join(path.dirname(config.logging.file), 'admin-security.log'),
      maxsize: config.logging.maxSize,
      maxFiles: config.logging.maxFiles,
      tailable: true
    })
  ]
});

// Access logger
const accessLogger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  defaultMeta: { service: 'admin-access' },
  transports: [
    new winston.transports.File({
      filename: path.join(path.dirname(config.logging.file), 'admin-access.log'),
      maxsize: config.logging.maxSize,
      maxFiles: config.logging.maxFiles,
      tailable: true
    })
  ]
});

// Helper functions
const logSecurityEvent = (eventType, userId, clientIp, userAgent, eventData, severity = 'medium') => {
  securityLogger.info('Admin Security Event', {
    event_type: eventType,
    user_id: userId,
    client_ip: clientIp,
    user_agent: userAgent,
    event_data: eventData,
    severity: severity,
    timestamp: new Date().toISOString()
  });
};

const logAccess = (method, url, clientIp, userAgent, statusCode, responseTime) => {
  accessLogger.info('Admin Access Log', {
    method,
    url,
    client_ip: clientIp,
    user_agent: userAgent,
    status_code: statusCode,
    response_time: responseTime,
    timestamp: new Date().toISOString()
  });
};

const logError = (error, context = {}) => {
  logger.error('Admin Panel Error', {
    error: error.message,
    stack: error.stack,
    context
  });
};

const logInfo = (message, meta = {}) => {
  logger.info(message, meta);
};

const logWarning = (message, meta = {}) => {
  logger.warn(message, meta);
};

const logDebug = (message, meta = {}) => {
  if (config.development.debug) {
    logger.debug(message, meta);
  }
};

module.exports = {
  logger,
  securityLogger,
  accessLogger,
  logSecurityEvent,
  logAccess,
  logError,
  logInfo,
  logWarning,
  logDebug
};
