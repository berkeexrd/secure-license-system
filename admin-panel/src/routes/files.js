const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const config = require('../config');
const database = require('../database');
const logger = require('../logger');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { validateFile, validateId, validatePagination, validateFileUpload } = require('../middleware/validation');

const router = express.Router();

// Multer yapılandırması
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const uploadPath = config.upload.uploadPath;
    if (!fs.existsSync(uploadPath)) {
      fs.mkdirSync(uploadPath, { recursive: true });
    }
    cb(null, uploadPath);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: config.upload.maxFileSize
  },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase().substring(1);
    if (config.upload.allowedExtensions.includes(ext)) {
      cb(null, true);
    } else {
      cb(new Error(`Geçersiz dosya türü. İzin verilen türler: ${config.upload.allowedExtensions.join(', ')}`));
    }
  }
});

// Tüm dosyaları listele
router.get('/', requireAuth, validatePagination, async (req, res) => {
  try {
    const page = parseInt(req.query.page) || 1;
    const limit = Math.min(parseInt(req.query.limit) || config.pagination.defaultLimit, config.pagination.maxLimit);
    const offset = (page - 1) * limit;
    const search = req.query.q || '';
    const sort = req.query.sort || 'id';
    const order = req.query.order || 'asc';

    let sql = `
      SELECT id, fileid, filename, file_size, file_hash, allowed_roles, is_encrypted, 
             is_active, created_at, download_count
      FROM files 
      WHERE 1=1
    `;
    const params = [];

    // Arama filtresi
    if (search) {
      sql += ` AND (fileid LIKE ? OR filename LIKE ?)`;
      params.push(`%${search}%`, `%${search}%`);
    }

    // Sıralama
    sql += ` ORDER BY ${sort} ${order.toUpperCase()}`;
    
    // Sayfalama
    sql += ` LIMIT ? OFFSET ?`;
    params.push(limit, offset);

    const files = await database.query(sql, params);

    // Toplam sayıyı al
    let countSql = `SELECT COUNT(*) as total FROM files WHERE 1=1`;
    const countParams = [];
    
    if (search) {
      countSql += ` AND (fileid LIKE ? OR filename LIKE ?)`;
      countParams.push(`%${search}%`, `%${search}%`);
    }

    const countResult = await database.query(countSql, countParams);
    const total = countResult[0].total;

    res.json({
      success: true,
      data: files,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'Get Files' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dosyalar alınamadı'
    });
  }
});

// Dosya detayını getir
router.get('/:id', requireAuth, validateId, async (req, res) => {
  try {
    const file = await database.query('SELECT * FROM files WHERE id = ?', [req.params.id]);
    
    if (file.length === 0) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Dosya bulunamadı'
      });
    }

    res.json({
      success: true,
      data: file[0]
    });

  } catch (error) {
    logger.logError(error, { context: 'Get File' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dosya bilgileri alınamadı'
    });
  }
});

// Yeni dosya yükle
router.post('/upload', requireAuth, requireAdmin, upload.single('file'), validateFileUpload, async (req, res) => {
  try {
    const { fileid, allowed_roles, description } = req.body;
    const file = req.file;

    if (!fileid) {
      // Dosyayı sil
      fs.unlinkSync(file.path);
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Dosya ID gerekli'
      });
    }

    // Dosya ID kontrolü
    const existingFile = await database.getFileById(fileid);
    if (existingFile) {
      fs.unlinkSync(file.path);
      return res.status(409).json({
        error: 'Conflict',
        message: 'Bu dosya ID zaten kullanılıyor'
      });
    }

    // Dosya hash'ini hesapla
    const fileBuffer = fs.readFileSync(file.path);
    const fileHash = crypto.createHash('sha256').update(fileBuffer).digest('hex');

    // Dosya boyutunu kontrol et
    if (file.size > config.upload.maxFileSize) {
      fs.unlinkSync(file.path);
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Dosya boyutu çok büyük'
      });
    }

    // Dosyayı veritabanına kaydet
    const fileId = await database.query(`
      INSERT INTO files (fileid, filename, file_path, file_size, file_hash, allowed_roles, 
                        is_encrypted, checksum, is_active, description)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [
      fileid,
      file.originalname,
      path.relative(config.upload.uploadPath, file.path),
      file.size,
      fileHash,
      JSON.stringify(JSON.parse(allowed_roles)),
      true, // Şifreli
      fileHash, // Checksum
      true, // Aktif
      description || null
    ]);

    await logger.logSecurityEvent('file_uploaded', req.user.id, req.ip, req.get('User-Agent'), {
      file_id: fileId.insertId,
      fileid: fileid,
      filename: file.originalname,
      file_size: file.size,
      uploaded_by: req.user.username
    }, 'medium');

    res.status(201).json({
      success: true,
      message: 'Dosya başarıyla yüklendi',
      data: {
        id: fileId.insertId,
        fileid: fileid,
        filename: file.originalname,
        file_size: file.size,
        file_hash: fileHash
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'File Upload' });
    
    // Hata durumunda dosyayı sil
    if (req.file) {
      try {
        fs.unlinkSync(req.file.path);
      } catch (unlinkError) {
        logger.logError(unlinkError, { context: 'File Cleanup' });
      }
    }

    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dosya yüklenemedi'
    });
  }
});

// Dosya güncelle
router.put('/:id', requireAuth, requireAdmin, validateId, async (req, res) => {
  try {
    const fileId = req.params.id;
    const { fileid, filename, allowed_roles, is_active, description } = req.body;

    // Dosyayı kontrol et
    const file = await database.query('SELECT * FROM files WHERE id = ?', [fileId]);
    if (file.length === 0) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Dosya bulunamadı'
      });
    }

    // Dosya ID değişikliği kontrolü
    if (fileid && fileid !== file[0].fileid) {
      const existingFile = await database.getFileById(fileid);
      if (existingFile) {
        return res.status(409).json({
          error: 'Conflict',
          message: 'Bu dosya ID zaten kullanılıyor'
        });
      }
    }

    // Güncelleme verilerini hazırla
    const updateData = {};
    if (fileid) updateData.fileid = fileid;
    if (filename) updateData.filename = filename;
    if (allowed_roles) updateData.allowed_roles = JSON.stringify(JSON.parse(allowed_roles));
    if (typeof is_active === 'boolean') updateData.is_active = is_active;
    if (description !== undefined) updateData.description = description;

    // Dosyayı güncelle
    await database.query(
      `UPDATE files SET ${Object.keys(updateData).map(key => `${key} = ?`).join(', ')} WHERE id = ?`,
      [...Object.values(updateData), fileId]
    );

    await logger.logSecurityEvent('file_updated', req.user.id, req.ip, req.get('User-Agent'), {
      file_id: fileId,
      fileid: file[0].fileid,
      changes: updateData,
      updated_by: req.user.username
    }, 'medium');

    res.json({
      success: true,
      message: 'Dosya güncellendi'
    });

  } catch (error) {
    logger.logError(error, { context: 'Update File' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dosya güncellenemedi'
    });
  }
});

// Dosyayı sil
router.delete('/:id', requireAuth, requireAdmin, validateId, async (req, res) => {
  try {
    const fileId = req.params.id;

    // Dosyayı kontrol et
    const file = await database.query('SELECT * FROM files WHERE id = ?', [fileId]);
    if (file.length === 0) {
      return res.status(404).json({
        error: 'Not Found',
        message: 'Dosya bulunamadı'
      });
    }

    // Dosyayı soft delete yap (is_active = false)
    await database.query('UPDATE files SET is_active = FALSE WHERE id = ?', [fileId]);

    // Fiziksel dosyayı sil
    const filePath = path.join(config.upload.uploadPath, file[0].file_path);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }

    await logger.logSecurityEvent('file_deleted', req.user.id, req.ip, req.get('User-Agent'), {
      file_id: fileId,
      fileid: file[0].fileid,
      filename: file[0].filename,
      deleted_by: req.user.username
    }, 'high');

    res.json({
      success: true,
      message: 'Dosya silindi'
    });

  } catch (error) {
    logger.logError(error, { context: 'Delete File' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dosya silinemedi'
    });
  }
});

// Dosya indirme istatistikleri
router.get('/:id/downloads', requireAuth, validateId, async (req, res) => {
  try {
    const fileId = req.params.id;
    const page = parseInt(req.query.page) || 1;
    const limit = Math.min(parseInt(req.query.limit) || 20, 100);
    const offset = (page - 1) * limit;

    const downloads = await database.query(`
      SELECT dl.*, u.username
      FROM download_logs dl
      JOIN users u ON dl.user_id = u.id
      WHERE dl.file_id = ?
      ORDER BY dl.download_started_at DESC
      LIMIT ? OFFSET ?
    `, [fileId, limit, offset]);

    const countResult = await database.query(
      'SELECT COUNT(*) as total FROM download_logs WHERE file_id = ?',
      [fileId]
    );
    const total = countResult[0].total;

    res.json({
      success: true,
      data: downloads,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit)
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'File Downloads' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'İndirme geçmişi alınamadı'
    });
  }
});

// Dosya istatistikleri
router.get('/stats/overview', requireAuth, async (req, res) => {
  try {
    const stats = await database.query(`
      SELECT 
        COUNT(*) as total_files,
        SUM(file_size) as total_size,
        SUM(download_count) as total_downloads,
        COUNT(CASE WHEN is_active = TRUE THEN 1 END) as active_files,
        COUNT(CASE WHEN is_encrypted = TRUE THEN 1 END) as encrypted_files
      FROM files
    `);

    // En çok indirilen dosyalar
    const topDownloads = await database.query(`
      SELECT fileid, filename, download_count
      FROM files
      WHERE is_active = TRUE
      ORDER BY download_count DESC
      LIMIT 10
    `);

    // Son yüklenen dosyalar
    const recentFiles = await database.query(`
      SELECT fileid, filename, file_size, created_at
      FROM files
      WHERE is_active = TRUE
      ORDER BY created_at DESC
      LIMIT 10
    `);

    res.json({
      success: true,
      data: {
        ...stats[0],
        top_downloads: topDownloads,
        recent_files: recentFiles
      }
    });

  } catch (error) {
    logger.logError(error, { context: 'File Stats' });
    res.status(500).json({
      error: 'Internal Server Error',
      message: 'Dosya istatistikleri alınamadı'
    });
  }
});

module.exports = router;
