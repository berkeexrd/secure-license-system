const express = require('express');
const database = require('../database');
const logger = require('../logger');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

// Dashboard ana verileri
router.get('/overview', requireAuth, async (req, res) => {
  try {
    // Genel istatistikler
    const stats = await database.getStatistics();

    // Son 24 saatteki aktiviteler
    const recentActivity = await database.query(`
      SELECT 
        'login' as type,
        'Giriş yapıldı' as description,
        u.username,
        se.created_at
      FROM security_events se
      LEFT JOIN users u ON se.user_id = u.id
      WHERE se.event_type = 'login_success' 
        AND se.created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
      UNION ALL
      SELECT 
        'download' as type,
        CONCAT('Dosya indirildi: ', f.filename) as description,
        u.username,
        dl.download_started_at as created_at
      FROM download_logs dl
      JOIN users u ON dl.user_id = u.id
      JOIN files f ON dl.file_id = f.id
      WHERE dl.download_started_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
      ORDER BY created_at DESC
      LIMIT 20
    `);

    // Son 7 günlük giriş grafiği
    const loginChart = await database.query(`
      SELECT 
        DATE(created_at) as date,
        COUNT(*) as count
      FROM security_events 
      WHERE event_type = 'login_success' 
        AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
      GROUP BY DATE(created_at)
      ORDER BY date
    `);

    // Son 7 günlük indirme grafiği
    const downloadChart = await database.query(`
      SELECT 
        DATE(download_started_at) as date,
        COUNT(*) as count
      FROM download_logs 
      WHERE download_started_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
      GROUP BY DATE(download_started_at)
      ORDER BY date
    `);

    // Aktif kullanıcılar (son 1 saatte giriş yapan)
    const activeUsers = await database.query(`
      SELECT COUNT(DISTINCT user_id) as count
      FROM security_events 
      WHERE event_type = 'login_success' 
        AND created_at >= DATE_SUB(NOW(), INTERVAL 1 HOUR)
    `);

    // Lisans süresi yaklaşan kullanıcılar (30 gün)
    const expiringLicenses = await database.query(`
      SELECT id, username, license_expiry
      FROM users 
      WHERE is_banned = FALSE 
        AND license_expiry BETWEEN NOW() AND DATE_ADD(NOW(), INTERVAL 30 DAY)
      ORDER BY license_expiry ASC
      LIMIT 10
    `);

    // En çok indirilen dosyalar
    const topFiles = await database.query(`
      SELECT fileid, filename, download_count
      FROM files 
      WHERE is_active = TRUE
      ORDER BY download_count DESC
      LIMIT 5
    `);

    res.json({
      success: true,
      data: {
        stats: {
          ...stats,
          active_users_last_hour: activeUsers[0].count
        },
        recent_activity: recentActivity,
        charts: {
          logins: loginChart,
          downloads: downloadChart
        },
        expiring_licenses: expiringLicenses,
        top_files: topFiles
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Dashboard Overview' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dashboard verileri alınamadı'
    });
  }
});

// Sistem durumu
router.get('/system-status', requireAuth, async (req, res) => {
  try {
    // Veritabanı bağlantı durumu
    const dbStatus = await database.query('SELECT 1 as status');
    const dbConnected = dbStatus.length > 0;

    // Son hata logları
    const recentErrors = await database.query(`
      SELECT event_type, created_at, event_data
      FROM security_events 
      WHERE severity IN ('high', 'critical')
        AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
      ORDER BY created_at DESC
      LIMIT 10
    `);

    // Sistem ayarları
    const systemSettings = await database.query(`
      SELECT setting_key, setting_value, setting_type
      FROM system_settings
      WHERE setting_key IN ('session_timeout', 'max_login_attempts', 'lockout_duration')
    `);

    // Disk kullanımı (basit kontrol)
    const fs = require('fs');
    const path = require('path');
    const uploadPath = process.env.FILES_UPLOAD_PATH || path.join(__dirname, '../../files');
    
    let diskUsage = null;
    try {
      const stats = fs.statSync(uploadPath);
      diskUsage = {
        path: uploadPath,
        exists: true,
        lastModified: stats.mtime
      };
    } catch (error) {
      diskUsage = {
        path: uploadPath,
        exists: false,
        error: error.message
      };
    }

    res.json({
      success: true,
      data: {
        database: {
          connected: dbConnected,
          status: dbConnected ? 'healthy' : 'error'
        },
        recent_errors: recentErrors,
        system_settings: systemSettings.reduce((acc, setting) => {
          acc[setting.setting_key] = {
            value: setting.setting_value,
            type: setting.setting_type
          };
          return acc;
        }, {}),
        disk_usage: diskUsage,
        uptime: process.uptime(),
        memory_usage: process.memoryUsage(),
        node_version: process.version
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'System Status' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Sistem durumu alınamadı'
    });
  }
});

// Güvenlik olayları
router.get('/security-events', requireAuth, async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = Math.min(parseInt(req.query.limit) || 20, 100);
    const offset = (page - 1) * limit;
    const severity = req.query.severity;
    const eventType = req.query.event_type;

    let sql = `
      SELECT se.*, u.username
      FROM security_events se
      LEFT JOIN users u ON se.user_id = u.id
      WHERE 1=1
    `;
    const params = [];

    if (severity) {
      sql += ` AND se.severity = ?`;
      params.push(severity);
    }

    if (eventType) {
      sql += ` AND se.event_type = ?`;
      params.push(eventType);
    }

    sql += ` ORDER BY se.created_at DESC LIMIT ? OFFSET ?`;
    params.push(limit, offset);

    const events = await database.query(sql, params);

    // Toplam sayıyı al
    let countSql = `SELECT COUNT(*) as total FROM security_events WHERE 1=1`;
    const countParams = [];
    
    if (severity) {
      countSql += ` AND severity = ?`;
      countParams.push(severity);
    }

    if (eventType) {
      countSql += ` AND event_type = ?`;
      countParams.push(eventType);
    }

    const countResult = await database.query(countSql, countParams);
    const total = countResult[0].total;

    res.json({
      success: true,
      data: events,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Security Events' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Güvenlik olayları alınamadı'
    });
  }
});

// Grafik verileri
router.get('/charts/:type', requireAuth, async (req, res) => {
  try {
    const { type } = req.params;
    const { period = '7d' } = req.query;

    let interval, dateFormat;
    switch (period) {
      case '1d':
        interval = 'INTERVAL 1 HOUR';
        dateFormat = '%Y-%m-%d %H:00:00';
        break;
      case '7d':
        interval = 'INTERVAL 1 DAY';
        dateFormat = '%Y-%m-%d';
        break;
      case '30d':
        interval = 'INTERVAL 1 DAY';
        dateFormat = '%Y-%m-%d';
        break;
      default:
        interval = 'INTERVAL 1 DAY';
        dateFormat = '%Y-%m-%d';
    }

    let data = [];

    switch (type) {
      case 'logins':
        data = await database.query(`
          SELECT 
            DATE_FORMAT(created_at, '${dateFormat}') as date,
            COUNT(*) as count
          FROM security_events 
          WHERE event_type = 'login_success' 
            AND created_at >= DATE_SUB(NOW(), ${interval})
          GROUP BY DATE_FORMAT(created_at, '${dateFormat}')
          ORDER BY date
        `);
        break;

      case 'downloads':
        data = await database.query(`
          SELECT 
            DATE_FORMAT(download_started_at, '${dateFormat}') as date,
            COUNT(*) as count
          FROM download_logs 
          WHERE download_started_at >= DATE_SUB(NOW(), ${interval})
          GROUP BY DATE_FORMAT(download_started_at, '${dateFormat}')
          ORDER BY date
        `);
        break;

      case 'errors':
        data = await database.query(`
          SELECT 
            DATE_FORMAT(created_at, '${dateFormat}') as date,
            COUNT(*) as count
          FROM security_events 
          WHERE severity IN ('high', 'critical')
            AND created_at >= DATE_SUB(NOW(), ${interval})
          GROUP BY DATE_FORMAT(created_at, '${dateFormat}')
          ORDER BY date
        `);
        break;

      case 'users':
        data = await database.query(`
          SELECT 
            DATE_FORMAT(created_at, '${dateFormat}') as date,
            COUNT(*) as count
          FROM users 
          WHERE created_at >= DATE_SUB(NOW(), ${interval})
          GROUP BY DATE_FORMAT(created_at, '${dateFormat}')
          ORDER BY date
        `);
        break;

      default:
        return res.status(400).json({
          error: 'Bad Request',
          message: 'Geçersiz grafik tipi'
        });
    }

    res.json({
      success: true,
      data: data
    });

  } catch (error) {
    logger.logError(error, { context: 'Charts' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Grafik verileri alınamadı'
    });
  }
});

// Gerçek zamanlı istatistikler (WebSocket için)
router.get('/realtime', requireAuth, async (req, res) => {
  try {
    // Aktif session sayısı
    const activeSessions = await database.query(`
      SELECT COUNT(*) as count
      FROM sessions 
      WHERE is_active = TRUE AND expires_at > NOW()
    `);

    // Son 5 dakikadaki girişler
    const recentLogins = await database.query(`
      SELECT COUNT(*) as count
      FROM security_events 
      WHERE event_type = 'login_success' 
        AND created_at >= DATE_SUB(NOW(), INTERVAL 5 MINUTE)
    `);

    // Son 5 dakikadaki indirmeler
    const recentDownloads = await database.query(`
      SELECT COUNT(*) as count
      FROM download_logs 
      WHERE download_started_at >= DATE_SUB(NOW(), INTERVAL 5 MINUTE)
    `);

    // Son hata
    const lastError = await database.query(`
      SELECT event_type, created_at, event_data
      FROM security_events 
      WHERE severity IN ('high', 'critical')
      ORDER BY created_at DESC
      LIMIT 1
    `);

    res.json({
      success: true,
      data: {
        active_sessions: activeSessions[0].count,
        recent_logins: recentLogins[0].count,
        recent_downloads: recentDownloads[0].count,
        last_error: lastError[0] || null,
        timestamp: new Date().toISOString()
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Realtime Stats' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Gerçek zamanlı veriler alınamadı'
    });
  }
});

module.exports = router;
