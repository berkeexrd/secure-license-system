const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const config = require('../config');
const database = require('../database');
const logger = require('../logger');
const { 
  loginAttemptLimiter, 
  recordFailedLogin, 
  clearLoginAttempts,
  requireAuth 
} = require('../middleware/auth');
const { validateUser } = require('../middleware/validation');

const router = express.Router();

// Login endpoint
router.post('/login', loginAttemptLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      recordFailedLogin(req, res, () => {});
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Kullanıcı adı ve parola gerekli'
      });
    }

    // Kullanıcıyı bul
    const user = await database.getUserByUsername(username);
    if (!user) {
      recordFailedLogin(req, res, () => {});
      await logger.logSecurityEvent('admin_login_failed', null, req.ip, req.get('User-Agent'), {
        reason: 'user_not_found',
        username
      }, 'medium');
      
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Geçersiz kimlik bilgileri'
      });
    }

    // Admin kontrolü
    if (user.role !== 'admin') {
      recordFailedLogin(req, res, () => {});
      await logger.logSecurityEvent('admin_login_failed', user.id, req.ip, req.get('User-Agent'), {
        reason: 'insufficient_privileges',
        username
      }, 'high');
      
      return res.status(403).json({
        error: 'Forbidden',
        message: 'Admin yetkisi gerekli'
      });
    }

    // Hesap kilidi kontrolü
    if (user.locked_until && new Date() < new Date(user.locked_until)) {
      await logger.logSecurityEvent('admin_login_failed', user.id, req.ip, req.get('User-Agent'), {
        reason: 'account_locked',
        locked_until: user.locked_until
      }, 'high');
      
      return res.status(423).json({
        error: 'Locked',
        message: 'Hesap kilitli'
      });
    }

    // Parola doğrulama
    const passwordValid = await bcrypt.compare(password, user.password_hash);
    if (!passwordValid) {
      recordFailedLogin(req, res, () => {});
      
      // Başarısız giriş sayısını artır
      const newAttempts = user.login_attempts + 1;
      const lockUntil = newAttempts >= config.security.maxLoginAttempts 
        ? new Date(Date.now() + config.security.lockoutDuration * 1000)
        : null;

      await database.updateUserLoginAttempts(user.id, newAttempts, lockUntil);

      await logger.logSecurityEvent('admin_login_failed', user.id, req.ip, req.get('User-Agent'), {
        reason: 'invalid_password',
        attempts: newAttempts
      }, 'medium');
      
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Geçersiz kimlik bilgileri'
      });
    }

    // Başarılı giriş
    clearLoginAttempts(req, res, () => {});
    await database.resetUserLoginAttempts(user.id);
    
    // JWT token oluştur
    const token = jwt.sign(
      { 
        userId: user.id, 
        username: user.username, 
        role: user.role 
      },
      config.security.jwtSecret,
      { expiresIn: '1h' }
    );

    // Session oluştur
    req.session.adminToken = token;
    req.session.userId = user.id;
    req.session.username = user.username;
    req.session.role = user.role;
    req.session.lastActivity = new Date();

    // Son giriş tarihini güncelle
    await database.updateUser(user.id, { last_login: new Date() });

    await logger.logSecurityEvent('admin_login_success', user.id, req.ip, req.get('User-Agent'), {
      username: user.username
    }, 'low');

    res.json({
      success: true,
      message: 'Giriş başarılı',
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        last_login: user.last_login
      },
      token: token
    });

  } catch (error) {
    logger.logError(error, { context: 'Admin Login' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Sunucu hatası'
    });
  }
});

// Logout endpoint
router.post('/logout', requireAuth, async (req, res) => {
  try {
    await logger.logSecurityEvent('admin_logout', req.user.id, req.ip, req.get('User-Agent'), {
      username: req.user.username
    }, 'low');

    req.session.destroy((err) => {
      if (err) {
        logger.logError(err, { context: 'Session Destroy' });
        return res.status(500).json({
          error: 'Internal Server Error',
          message: 'Çıkış yapılırken hata oluştu'
        });
      }

      res.json({
        success: true,
        message: 'Çıkış başarılı'
      });
    });

  } catch (error) {
    logger.logError(error, { context: 'Admin Logout' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Sunucu hatası'
    });
  }
});

// Session kontrolü
router.get('/session', requireAuth, (req, res) => {
  res.json({
    success: true,
    user: {
      id: req.user.id,
      username: req.user.username,
      role: req.user.role,
      last_login: req.user.last_login
    }
  });
});

// Parola değiştirme
router.post('/change-password', requireAuth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Mevcut parola ve yeni parola gerekli'
      });
    }

    // Mevcut parolayı doğrula
    const passwordValid = await bcrypt.compare(currentPassword, req.user.password_hash);
    if (!passwordValid) {
      await logger.logSecurityEvent('admin_password_change_failed', req.user.id, req.ip, req.get('User-Agent'), {
        reason: 'invalid_current_password'
      }, 'medium');
      
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Mevcut parola yanlış'
      });
    }

    // Yeni parolayı hash'le
    const newPasswordHash = await bcrypt.hash(newPassword, config.security.bcryptRounds);

    // Parolayı güncelle
    await database.updateUser(req.user.id, { password_hash: newPasswordHash });

    await logger.logSecurityEvent('admin_password_changed', req.user.id, req.ip, req.get('User-Agent'), {
      username: req.user.username
    }, 'medium');

    res.json({
      success: true,
      message: 'Parola başarıyla değiştirildi'
    });

  } catch (error) {
    logger.logError(error, { context: 'Change Password' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Sunucu hatası'
    });
  }
});

// Admin kullanıcısı oluşturma (sadece mevcut admin'ler)
router.post('/create-admin', requireAuth, validateUser, async (req, res) => {
  try {
    // Sadece admin'ler admin oluşturabilir
    if (req.user.role !== 'admin') {
      return res.status(403).json({
        error: 'Forbidden',
        message: 'Admin oluşturma yetkisi yok'
      });
    }

    const { username, password, license_expiry } = req.body;

    // Kullanıcı adı kontrolü
    const existingUser = await database.getUserByUsername(username);
    if (existingUser) {
      return res.status(409).json({
        error: 'Conflict',
        message: 'Bu kullanıcı adı zaten kullanılıyor'
      });
    }

    // Parolayı hash'le
    const passwordHash = await bcrypt.hash(password, config.security.bcryptRounds);

    // Admin kullanıcısı oluştur
    const userId = await database.createUser({
      username,
      password_hash: passwordHash,
      hwid_hash: 'admin_hwid_placeholder', // Admin'ler için HWID kontrolü yok
      license_expiry: license_expiry || new Date(Date.now() + 365 * 24 * 60 * 60 * 1000), // 1 yıl
      role: 'admin',
      is_banned: false
    });

    await logger.logSecurityEvent('admin_created', req.user.id, req.ip, req.get('User-Agent'), {
      created_user_id: userId,
      created_username: username,
      created_by: req.user.username
    }, 'medium');

    res.status(201).json({
      success: true,
      message: 'Admin kullanıcısı oluşturuldu',
      user: {
        id: userId,
        username,
        role: 'admin'
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Create Admin' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Sunucu hatası'
    });
  }
});

module.exports = router;
