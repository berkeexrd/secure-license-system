const jwt = require('jsonwebtoken');
const config = require('../config');
const database = require('../database');
const logger = require('../logger');

// Admin authentication middleware
const requireAuth = async (req, res, next) => {
  try {
    const token = req.session.adminToken || req.headers.authorization?.replace('Bearer ', '');
    
    if (!token) {
      return res.status(401).json({ 
        error: 'Unauthorized', 
        message: 'Admin token gerekli' 
      });
    }

    // JWT token doğrula
    const decoded = jwt.verify(token, config.security.jwtSecret);
    
    // Kullanıcıyı veritabanından kontrol et
    const user = await database.getUserById(decoded.userId);
    if (!user || user.role !== 'admin' || user.is_banned) {
      return res.status(401).json({ 
        error: 'Unauthorized', 
        message: 'Geçersiz admin kullanıcısı' 
      });
    }

    // Session'ı güncelle
    req.user = user;
    req.session.lastActivity = new Date();
    
    next();
  } catch (error) {
    logger.logWarning('Admin auth hatası', { 
      error: error.message, 
      ip: req.ip,
      userAgent: req.get('User-Agent')
    });
    
    return res.status(401).json({ 
      error: 'Unauthorized', 
      message: 'Geçersiz token' 
    });
  }
};

// Admin role kontrolü
const requireAdmin = (req, res, next) => {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ 
      error: 'Forbidden', 
      message: 'Admin yetkisi gerekli' 
    });
  }
  next();
};

// Session timeout kontrolü
const checkSessionTimeout = (req, res, next) => {
  if (req.session.lastActivity) {
    const timeSinceActivity = Date.now() - new Date(req.session.lastActivity).getTime();
    const sessionTimeout = config.security.sessionTimeout * 1000;
    
    if (timeSinceActivity > sessionTimeout) {
      req.session.destroy();
      return res.status(401).json({ 
        error: 'Session Expired', 
        message: 'Oturum süresi doldu' 
      });
    }
  }
  next();
};

// Login attempt limiting
const loginAttemptLimiter = async (req, res, next) => {
  const clientIp = req.ip;
  const key = `login_attempts_${clientIp}`;
  
  try {
    // Redis veya memory store kullanılabilir
    // Şimdilik basit memory store
    if (!global.loginAttempts) {
      global.loginAttempts = new Map();
    }
    
    const attempts = global.loginAttempts.get(key) || { count: 0, lastAttempt: 0 };
    const now = Date.now();
    const timeSinceLastAttempt = now - attempts.lastAttempt;
    
    // 15 dakika sonra sıfırla
    if (timeSinceLastAttempt > config.security.lockoutDuration * 1000) {
      attempts.count = 0;
    }
    
    if (attempts.count >= config.security.maxLoginAttempts) {
      return res.status(429).json({ 
        error: 'Too Many Attempts', 
        message: 'Çok fazla giriş denemesi, lütfen daha sonra tekrar deneyin' 
      });
    }
    
    req.loginAttempts = attempts;
    next();
  } catch (error) {
    logger.logError(error, { context: 'Login Attempt Limiter' });
    next();
  }
};

// Failed login attempt kaydet
const recordFailedLogin = (req, res, next) => {
  const clientIp = req.ip;
  const key = `login_attempts_${clientIp}`;
  
  if (!global.loginAttempts) {
    global.loginAttempts = new Map();
  }
  
  const attempts = global.loginAttempts.get(key) || { count: 0, lastAttempt: 0 };
  attempts.count += 1;
  attempts.lastAttempt = Date.now();
  
  global.loginAttempts.set(key, attempts);
  
  next();
};

// Successful login - attempts sıfırla
const clearLoginAttempts = (req, res, next) => {
  const clientIp = req.ip;
  const key = `login_attempts_${clientIp}`;
  
  if (global.loginAttempts) {
    global.loginAttempts.delete(key);
  }
  
  next();
};

// Request logging middleware
const logRequest = (req, res, next) => {
  const start = Date.now();
  
  res.on('finish', () => {
    const duration = Date.now() - start;
    logger.logInfo('Admin Panel Request', {
      method: req.method,
      url: req.originalUrl,
      statusCode: res.statusCode,
      duration: duration,
      ip: req.ip,
      userAgent: req.get('User-Agent'),
      userId: req.user?.id
    });
  });
  
  next();
};

// Error handling middleware
const errorHandler = (err, req, res, next) => {
  logger.logError(err, {
    context: 'Admin Panel',
    method: req.method,
    url: req.originalUrl,
    ip: req.ip,
    userAgent: req.get('User-Agent'),
    userId: req.user?.id
  });
  
  res.status(500).json({
    error: 'Internal Server Error',
    message: config.development.debug ? err.message : 'Bir hata oluştu'
  });
};

module.exports = {
  requireAuth,
  requireAdmin,
  checkSessionTimeout,
  loginAttemptLimiter,
  recordFailedLogin,
  clearLoginAttempts,
  logRequest,
  errorHandler
};
