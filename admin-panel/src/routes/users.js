const express = require('express');
const bcrypt = require('bcrypt');
const config = require('../config');
const database = require('../database');
const logger = require('../logger');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { validateUser, validateId, validatePagination, validateSearch } = require('../middleware/validation');

const router = express.Router();

// Tüm kullanıcıları listele
router.get('/', requireAuth, validatePagination, validateSearch, async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = Math.min(parseInt(req.query.limit) || config.pagination.defaultLimit, config.pagination.maxLimit);
    const offset = (page - 1) * limit;
    const search = req.query.q || '';
    const sort = req.query.sort || 'id';
    const order = req.query.order || 'asc';

    let sql = `
      SELECT id, username, role, license_expiry, is_banned, created_at, last_login, login_attempts, locked_until
      FROM users 
      WHERE 1=1
    `;
    const params = [];

    // Arama filtresi
    if (search) {
      sql += ` AND (username LIKE ? OR role LIKE ?)`;
      params.push(`%${search}%`, `%${search}%`);
    }

    // Sıralama
    sql += ` ORDER BY ${sort} ${order.toUpperCase()}`;
    
    // Sayfalama
    sql += ` LIMIT ? OFFSET ?`;
    params.push(limit, offset);

    const users = await database.query(sql, params);

    // Toplam sayıyı al
    let countSql = `SELECT COUNT(*) as total FROM users WHERE 1=1`;
    const countParams = [];
    
    if (search) {
      countSql += ` AND (username LIKE ? OR role LIKE ?)`;
      countParams.push(`%${search}%`, `%${search}%`);
    }

    const countResult = await database.query(countSql, countParams);
    const total = countResult[0].total;

    res.json({
      success: true,
      data: users,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Get Users' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Kullanıcılar alınamadı'
    });
  }
});

// Kullanıcı detayını getir
router.get('/:id', requireAuth, validateId, async (req, res) => {
  try {
    const user = await database.getUserById(req.params.id);
    
    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Kullanıcı bulunamadı'
      });
    }

    // Hassas bilgileri çıkar
    delete user.password_hash;
    delete user.hwid_hash;

    res.json({
      success: true,
      data: user
    });

  } catch (error) {
    logger.logError(error, { context: 'Get User' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Kullanıcı bilgileri alınamadı'
    });
  }
});

// Yeni kullanıcı oluştur
router.post('/', requireAuth, requireAdmin, validateUser, async (req, res) => {
  try {
    const { username, password, role, license_expiry, hwid } = req.body;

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

    // Kullanıcı oluştur
    const userId = await database.createUser({
      username,
      password_hash: passwordHash,
      hwid_hash: hwid || 'placeholder_hwid',
      license_expiry: new Date(license_expiry),
      role: role || 'user',
      is_banned: false
    });

    // Lisans geçmişine kaydet
    await database.query(
      'INSERT INTO license_history (user_id, action_type, new_expiry, admin_user_id, reason) VALUES (?, ?, ?, ?, ?)',
      [userId, 'created', new Date(license_expiry), req.user.id, 'Admin tarafından oluşturuldu']
    );

    await logger.logSecurityEvent('user_created', req.user.id, req.ip, req.get('User-Agent'), {
      created_user_id: userId,
      created_username: username,
      role: role || 'user',
      created_by: req.user.username
    }, 'medium');

    res.status(201).json({
      success: true,
      message: 'Kullanıcı oluşturuldu',
      data: {
        id: userId,
        username,
        role: role || 'user'
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Create User' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Kullanıcı oluşturulamadı'
    });
  }
});

// Kullanıcı güncelle
router.put('/:id', requireAuth, requireAdmin, validateId, async (req, res) => {
  try {
    const userId = req.params.id;
    const { username, role, license_expiry, is_banned } = req.body;

    // Kullanıcıyı kontrol et
    const user = await database.getUserById(userId);
    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Kullanıcı bulunamadı'
      });
    }

    // Kullanıcı adı değişikliği kontrolü
    if (username && username !== user.username) {
      const existingUser = await database.getUserByUsername(username);
      if (existingUser) {
        return res.status(409).json({
          error: 'Conflict',
          message: 'Bu kullanıcı adı zaten kullanılıyor'
        });
      }
    }

    // Güncelleme verilerini hazırla
    const updateData = {};
    if (username) updateData.username = username;
    if (role) updateData.role = role;
    if (license_expiry) updateData.license_expiry = new Date(license_expiry);
    if (typeof is_banned === 'boolean') updateData.is_banned = is_banned;

    // Kullanıcıyı güncelle
    await database.updateUser(userId, updateData);

    // Lisans geçmişine kaydet
    if (license_expiry && new Date(license_expiry) !== new Date(user.license_expiry)) {
      await database.query(
        'INSERT INTO license_history (user_id, action_type, old_expiry, new_expiry, admin_user_id, reason) VALUES (?, ?, ?, ?, ?, ?)',
        [userId, 'extended', user.license_expiry, new Date(license_expiry), req.user.id, 'Admin tarafından güncellendi']
      );
    }

    await logger.logSecurityEvent('user_updated', req.user.id, req.ip, req.get('User-Agent'), {
      updated_user_id: userId,
      updated_username: user.username,
      changes: updateData,
      updated_by: req.user.username
    }, 'medium');

    res.json({
      success: true,
      message: 'Kullanıcı güncellendi'
    });

  } catch (error) {
    logger.logError(error, { context: 'Update User' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Kullanıcı güncellenemedi'
    });
  }
});

// Kullanıcı parolasını sıfırla
router.post('/:id/reset-password', requireAuth, requireAdmin, validateId, async (req, res) => {
  try {
    const userId = req.params.id;
    const { newPassword } = req.body;

    if (!newPassword) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Yeni parola gerekli'
      });
    }

    // Kullanıcıyı kontrol et
    const user = await database.getUserById(userId);
    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Kullanıcı bulunamadı'
      });
    }

    // Yeni parolayı hash'le
    const passwordHash = await bcrypt.hash(newPassword, config.security.bcryptRounds);

    // Parolayı güncelle
    await database.updateUser(userId, { password_hash: passwordHash });

    // Login attempts'ı sıfırla
    await database.resetUserLoginAttempts(userId);

    await logger.logSecurityEvent('user_password_reset', req.user.id, req.ip, req.get('User-Agent'), {
      target_user_id: userId,
      target_username: user.username,
      reset_by: req.user.username
    }, 'high');

    res.json({
      success: true,
      message: 'Parola sıfırlandı'
    });

  } catch (error) {
    logger.logError(error, { context: 'Reset Password' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Parola sıfırlanamadı'
    });
  }
});

// Kullanıcıyı sil
router.delete('/:id', requireAuth, requireAdmin, validateId, async (req, res) => {
  try {
    const userId = req.params.id;

    // Kendi hesabını silmeye çalışıyor mu?
    if (parseInt(userId) === req.user.id) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Kendi hesabınızı silemezsiniz'
      });
    }

    // Kullanıcıyı kontrol et
    const user = await database.getUserById(userId);
    if (!user) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Kullanıcı bulunamadı'
      });
    }

    // Kullanıcıyı sil (soft delete - is_banned = true)
    await database.updateUser(userId, { is_banned: true });

    await logger.logSecurityEvent('user_deleted', req.user.id, req.ip, req.get('User-Agent'), {
      deleted_user_id: userId,
      deleted_username: user.username,
      deleted_by: req.user.username
    }, 'high');

    res.json({
      success: true,
      message: 'Kullanıcı silindi'
    });

  } catch (error) {
    logger.logError(error, { context: 'Delete User' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Kullanıcı silinemedi'
    });
  }
});

// Kullanıcı istatistikleri
router.get('/stats/overview', requireAuth, async (req, res) => {
  try {
    const stats = await database.getStatistics();
    
    // Ek istatistikler
    const additionalStats = await database.query(`
      SELECT 
        COUNT(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) THEN 1 END) as new_users_week,
        COUNT(CASE WHEN created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY) THEN 1 END) as new_users_month,
        COUNT(CASE WHEN last_login >= DATE_SUB(NOW(), INTERVAL 7 DAY) THEN 1 END) as active_users_week,
        COUNT(CASE WHEN license_expiry < DATE_ADD(NOW(), INTERVAL 30 DAY) THEN 1 END) as expiring_licenses
      FROM users 
      WHERE is_banned = FALSE
    `);

    res.json({
      success: true,
      data: {
        ...stats,
        ...additionalStats[0]
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'User Stats' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'İstatistikler alınamadı'
    });
  }
});

// Kullanıcı lisans geçmişi
router.get('/:id/license-history', requireAuth, validateId, async (req, res) => {
  try {
    const userId = req.params.id;
    const page = parseInt(req.query.page) || 1;
    const limit = Math.min(parseInt(req.query.limit) || 20, 100);
    const offset = (page - 1) * limit;

    const history = await database.query(`
      SELECT lh.*, u.username as admin_username
      FROM license_history lh
      LEFT JOIN users u ON lh.admin_user_id = u.id
      WHERE lh.user_id = ?
      ORDER BY lh.created_at DESC
      LIMIT ? OFFSET ?
    `, [userId, limit, offset]);

    const countResult = await database.query(
      'SELECT COUNT(*) as total FROM license_history WHERE user_id = ?',
      [userId]
    );
    const total = countResult[0].total;

    res.json({
      success: true,
      data: history,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'License History' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Lisans geçmişi alınamadı'
    });
  }
});

module.exports = router;
