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
      logger.logInfo('Admin panel veritabanı bağlantısı başarılı');
      return true;
    } catch (error) {
      logger.logError(error, { context: 'Admin Database Connection' });
      this.connected = false;
      return false;
    }
  }

  async disconnect() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
      this.connected = false;
      logger.logInfo('Admin panel veritabanı bağlantısı kapatıldı');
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
      logger.logError(error, { context: 'Admin Database Query', sql, params });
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
    const sql = 'SELECT * FROM users WHERE username = ?';
    const users = await this.query(sql, [username]);
    return users.length > 0 ? users[0] : null;
  }

  async getUserById(id) {
    const sql = 'SELECT * FROM users WHERE id = ?';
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
