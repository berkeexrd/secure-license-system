const mysql = require('mysql2/promise');
const config = require('./config');
const logger = require('./logger');

class Database {
  constructor() {
    this.pool = null;
    this.connected = false;
  }

  async connect() {
    try {
      this.pool = mysql.createPool({
        host: config.database.host,
        port: config.database.port,
        user: config.database.user,
        password: config.database.password,
        database: config.database.database,
        connectionLimit: config.database.connectionLimit,
        acquireTimeout: config.database.acquireTimeout,
        timeout: config.database.timeout,
        reconnect: config.database.reconnect,
        charset: 'utf8mb4',
        timezone: '+00:00'
      });

      // Test connection
      const connection = await this.pool.getConnection();
      await connection.ping();
      connection.release();

      this.connected = true;
      logger.info('Veritabanı bağlantısı başarılı');
      return true;
    } catch (error) {
      logger.error('Veritabanı bağlantı hatası:', error);
      this.connected = false;
      return false;
    }
  }

  async disconnect() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
      this.connected = false;
      logger.info('Veritabanı bağlantısı kapatıldı');
    }
  }

  async query(sql, params = []) {
    if (!this.connected || !this.pool) {
      throw new Error('Veritabanı bağlantısı yok');
    }

    try {
      const [rows] = await this.pool.execute(sql, params);
      return rows;
    } catch (error) {
      logger.error('Veritabanı sorgu hatası:', { sql, params, error: error.message });
      throw error;
    }
  }

  async transaction(callback) {
    if (!this.connected || !this.pool) {
      throw new Error('Veritabanı bağlantısı yok');
    }

    const connection = await this.pool.getConnection();
    try {
      await connection.beginTransaction();
      const result = await callback(connection);
      await connection.commit();
      return result;
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
  }

  // User operations
  async getUserByUsername(username) {
    const sql = 'SELECT * FROM users WHERE username = ? AND is_banned = FALSE';
    const users = await this.query(sql, [username]);
    return users.length > 0 ? users[0] : null;
  }

  async getUserById(id) {
    const sql = 'SELECT * FROM users WHERE id = ? AND is_banned = FALSE';
    const users = await this.query(sql, [id]);
    return users.length > 0 ? users[0] : null;
  }

  async createUser(userData) {
    const sql = `INSERT INTO users (username, password_hash, hwid_hash, license_expiry, role, is_banned) 
                 VALUES (?, ?, ?, ?, ?, ?)`;
    const result = await this.query(sql, [
      userData.username,
      userData.password_hash,
      userData.hwid_hash,
      userData.license_expiry,
      userData.role || 'user',
      userData.is_banned || false
    ]);
    return result.insertId;
  }

  async updateUser(id, userData) {
    const fields = [];
    const values = [];

    Object.keys(userData).forEach(key => {
      if (userData[key] !== undefined) {
        fields.push(`${key} = ?`);
        values.push(userData[key]);
      }
    });

    if (fields.length === 0) return false;

    values.push(id);
    const sql = `UPDATE users SET ${fields.join(', ')} WHERE id = ?`;
    const result = await this.query(sql, values);
    return result.affectedRows > 0;
  }

  async updateUserLoginAttempts(id, attempts, lockedUntil = null) {
    const sql = 'UPDATE users SET login_attempts = ?, locked_until = ? WHERE id = ?';
    await this.query(sql, [attempts, lockedUntil, id]);
  }

  async resetUserLoginAttempts(id) {
    const sql = 'UPDATE users SET login_attempts = 0, locked_until = NULL WHERE id = ?';
    await this.query(sql, [id]);
  }

  // Session operations
  async createSession(sessionData) {
    const sql = `INSERT INTO sessions (session_token, user_id, client_ip, user_agent, expires_at) 
                 VALUES (?, ?, ?, ?, ?)`;
    const result = await this.query(sql, [
      sessionData.session_token,
      sessionData.user_id,
      sessionData.client_ip,
      sessionData.user_agent,
      sessionData.expires_at
    ]);
    return result.insertId;
  }

  async getSessionByToken(token) {
    const sql = `SELECT s.*, u.username, u.role, u.license_expiry, u.is_banned 
                 FROM sessions s 
                 JOIN users u ON s.user_id = u.id 
                 WHERE s.session_token = ? AND s.is_active = TRUE AND s.expires_at > NOW()`;
    const sessions = await this.query(sql, [token]);
    return sessions.length > 0 ? sessions[0] : null;
  }

  async updateSessionActivity(token) {
    const sql = 'UPDATE sessions SET last_activity = NOW() WHERE session_token = ?';
    await this.query(sql, [token]);
  }

  async invalidateSession(token) {
    const sql = 'UPDATE sessions SET is_active = FALSE WHERE session_token = ?';
    const result = await this.query(sql, [token]);
    return result.affectedRows > 0;
  }

  async cleanupExpiredSessions() {
    const sql = 'DELETE FROM sessions WHERE expires_at < NOW() OR is_active = FALSE';
    const result = await this.query(sql);
    return result.affectedRows;
  }

  // File operations
  async getFileById(fileid) {
    const sql = 'SELECT * FROM files WHERE fileid = ? AND is_active = TRUE';
    const files = await this.query(sql, [fileid]);
    return files.length > 0 ? files[0] : null;
  }

  async getFilesByUserRole(role) {
    const sql = `SELECT * FROM files 
                 WHERE is_active = TRUE 
                 AND JSON_CONTAINS(allowed_roles, JSON_QUOTE(?))`;
    return await this.query(sql, [role]);
  }

  async updateFileDownloadCount(fileid) {
    const sql = 'UPDATE files SET download_count = download_count + 1 WHERE fileid = ?';
    await this.query(sql, [fileid]);
  }

  // Security operations
  async logSecurityEvent(eventData) {
    const sql = `INSERT INTO security_events (event_type, user_id, client_ip, user_agent, event_data, severity) 
                 VALUES (?, ?, ?, ?, ?, ?)`;
    const result = await this.query(sql, [
      eventData.event_type,
      eventData.user_id,
      eventData.client_ip,
      eventData.user_agent,
      JSON.stringify(eventData.event_data),
      eventData.severity || 'medium'
    ]);
    return result.insertId;
  }

  async getSecurityEvents(limit = 100, offset = 0) {
    const sql = `SELECT se.*, u.username 
                 FROM security_events se 
                 LEFT JOIN users u ON se.user_id = u.id 
                 ORDER BY se.created_at DESC 
                 LIMIT ? OFFSET ?`;
    return await this.query(sql, [limit, offset]);
  }

  // Download log operations
  async createDownloadLog(logData) {
    const sql = `INSERT INTO download_logs (user_id, file_id, session_token, file_size, client_ip, status) 
                 VALUES (?, ?, ?, ?, ?, ?)`;
    const result = await this.query(sql, [
      logData.user_id,
      logData.file_id,
      logData.session_token,
      logData.file_size,
      logData.client_ip,
      logData.status
    ]);
    return result.insertId;
  }

  async updateDownloadLog(logId, updateData) {
    const fields = [];
    const values = [];

    Object.keys(updateData).forEach(key => {
      if (updateData[key] !== undefined) {
        fields.push(`${key} = ?`);
        values.push(updateData[key]);
      }
    });

    if (fields.length === 0) return false;

    values.push(logId);
    const sql = `UPDATE download_logs SET ${fields.join(', ')} WHERE id = ?`;
    const result = await this.query(sql, values);
    return result.affectedRows > 0;
  }

  // Nonce operations
  async createNonce(nonceValue, userId = null, expiresInMinutes = 60) {
    const expiresAt = new Date(Date.now() + expiresInMinutes * 60 * 1000);
    const sql = 'INSERT INTO nonces (nonce_value, user_id, expires_at) VALUES (?, ?, ?)';
    const result = await this.query(sql, [nonceValue, userId, expiresAt]);
    return result.insertId;
  }

  async validateNonce(nonceValue) {
    const sql = 'DELETE FROM nonces WHERE nonce_value = ? AND expires_at > NOW()';
    const result = await this.query(sql, [nonceValue]);
    return result.affectedRows > 0;
  }

  async cleanupExpiredNonces() {
    const sql = 'DELETE FROM nonces WHERE expires_at < NOW()';
    const result = await this.query(sql);
    return result.affectedRows;
  }

  // System settings
  async getSystemSetting(key) {
    const sql = 'SELECT setting_value, setting_type FROM system_settings WHERE setting_key = ?';
    const settings = await this.query(sql, [key]);
    if (settings.length === 0) return null;

    const setting = settings[0];
    switch (setting.setting_type) {
      case 'number':
        return parseInt(setting.setting_value);
      case 'boolean':
        return setting.setting_value === 'true';
      case 'json':
        return JSON.parse(setting.setting_value);
      default:
        return setting.setting_value;
    }
  }

  async setSystemSetting(key, value, type = 'string') {
    const sql = `INSERT INTO system_settings (setting_key, setting_value, setting_type) 
                 VALUES (?, ?, ?) 
                 ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), setting_type = VALUES(setting_type)`;
    await this.query(sql, [key, String(value), type]);
  }

  // Statistics
  async getStatistics() {
    const stats = {};
    
    // User statistics
    const userStats = await this.query(`
      SELECT 
        COUNT(*) as total_users,
        SUM(CASE WHEN is_banned = FALSE THEN 1 ELSE 0 END) as active_users,
        SUM(CASE WHEN is_banned = TRUE THEN 1 ELSE 0 END) as banned_users,
        SUM(CASE WHEN license_expiry > NOW() THEN 1 ELSE 0 END) as valid_licenses
      FROM users
    `);
    Object.assign(stats, userStats[0]);

    // Session statistics
    const sessionStats = await this.query(`
      SELECT COUNT(*) as active_sessions 
      FROM sessions 
      WHERE is_active = TRUE AND expires_at > NOW()
    `);
    stats.active_sessions = sessionStats[0].active_sessions;

    // File statistics
    const fileStats = await this.query(`
      SELECT 
        COUNT(*) as total_files,
        SUM(download_count) as total_downloads
      FROM files 
      WHERE is_active = TRUE
    `);
    Object.assign(stats, fileStats[0]);

    return stats;
  }
}

module.exports = new Database();
