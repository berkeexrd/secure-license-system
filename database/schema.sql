-- Güvenli Yazılım Lisanslama Sistemi Veritabanı Şeması
-- MySQL/MariaDB için tasarlanmıştır

-- Veritabanı oluştur
CREATE DATABASE IF NOT EXISTS license_system 
CHARACTER SET utf8mb4 
COLLATE utf8mb4_unicode_ci;

USE license_system;

-- Kullanıcılar tablosu
CREATE TABLE users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    hwid_hash VARCHAR(255) NOT NULL,
    license_expiry DATETIME NOT NULL,
    is_banned BOOLEAN DEFAULT FALSE,
    role ENUM('admin', 'user', 'trial') DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    last_login TIMESTAMP NULL,
    login_attempts INT DEFAULT 0,
    locked_until TIMESTAMP NULL,
    INDEX idx_username (username),
    INDEX idx_hwid (hwid_hash),
    INDEX idx_license_expiry (license_expiry),
    INDEX idx_role (role)
);

-- Dosyalar tablosu
CREATE TABLE files (
    id INT PRIMARY KEY AUTO_INCREMENT,
    fileid VARCHAR(100) UNIQUE NOT NULL,
    filename VARCHAR(255) NOT NULL,
    file_path VARCHAR(500) NOT NULL,
    file_size BIGINT NOT NULL,
    file_hash VARCHAR(255) NOT NULL,
    allowed_roles JSON NOT NULL,
    is_encrypted BOOLEAN DEFAULT TRUE,
    encryption_key VARCHAR(255) NULL,
    checksum VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    download_count INT DEFAULT 0,
    INDEX idx_fileid (fileid),
    INDEX idx_allowed_roles (allowed_roles),
    INDEX idx_is_active (is_active)
);

-- Oturumlar tablosu
CREATE TABLE sessions (
    id INT PRIMARY KEY AUTO_INCREMENT,
    session_token VARCHAR(255) UNIQUE NOT NULL,
    user_id INT NOT NULL,
    client_ip VARCHAR(45) NOT NULL,
    user_agent TEXT,
    issued_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_session_token (session_token),
    INDEX idx_user_id (user_id),
    INDEX idx_expires_at (expires_at),
    INDEX idx_is_active (is_active)
);

-- İndirme geçmişi tablosu
CREATE TABLE download_logs (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    file_id INT NOT NULL,
    session_token VARCHAR(255) NOT NULL,
    download_started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    download_completed_at TIMESTAMP NULL,
    file_size BIGINT NOT NULL,
    bytes_downloaded BIGINT DEFAULT 0,
    client_ip VARCHAR(45) NOT NULL,
    status ENUM('started', 'completed', 'failed', 'cancelled') DEFAULT 'started',
    error_message TEXT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (file_id) REFERENCES files(id) ON DELETE CASCADE,
    INDEX idx_user_id (user_id),
    INDEX idx_file_id (file_id),
    INDEX idx_download_started_at (download_started_at),
    INDEX idx_status (status)
);

-- Sistem ayarları tablosu
CREATE TABLE system_settings (
    id INT PRIMARY KEY AUTO_INCREMENT,
    setting_key VARCHAR(100) UNIQUE NOT NULL,
    setting_value TEXT NOT NULL,
    setting_type ENUM('string', 'number', 'boolean', 'json') DEFAULT 'string',
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_setting_key (setting_key)
);

-- Güvenlik olayları tablosu
CREATE TABLE security_events (
    id INT PRIMARY KEY AUTO_INCREMENT,
    event_type ENUM('login_success', 'login_failed', 'logout', 'session_expired', 
                   'invalid_token', 'hwid_mismatch', 'license_expired', 
                   'suspicious_activity', 'admin_action') NOT NULL,
    user_id INT NULL,
    client_ip VARCHAR(45) NOT NULL,
    user_agent TEXT,
    event_data JSON NULL,
    severity ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_event_type (event_type),
    INDEX idx_user_id (user_id),
    INDEX idx_created_at (created_at),
    INDEX idx_severity (severity)
);

-- Lisans geçmişi tablosu
CREATE TABLE license_history (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    action_type ENUM('created', 'extended', 'suspended', 'activated', 'deactivated') NOT NULL,
    old_expiry DATETIME NULL,
    new_expiry DATETIME NULL,
    admin_user_id INT NULL,
    reason TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (admin_user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user_id (user_id),
    INDEX idx_action_type (action_type),
    INDEX idx_created_at (created_at)
);

-- Nonce'lar tablosu (replay saldırılarına karşı)
CREATE TABLE nonces (
    id INT PRIMARY KEY AUTO_INCREMENT,
    nonce_value VARCHAR(255) UNIQUE NOT NULL,
    user_id INT NULL,
    used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    INDEX idx_nonce_value (nonce_value),
    INDEX idx_expires_at (expires_at),
    INDEX idx_user_id (user_id)
);

-- Nonce'ları temizlemek için event scheduler
CREATE EVENT IF NOT EXISTS cleanup_expired_nonces
ON SCHEDULE EVERY 1 HOUR
DO
  DELETE FROM nonces WHERE expires_at < NOW();

-- Eski oturumları temizlemek için event scheduler
CREATE EVENT IF NOT EXISTS cleanup_expired_sessions
ON SCHEDULE EVERY 30 MINUTE
DO
  DELETE FROM sessions WHERE expires_at < NOW() OR is_active = FALSE;

-- Güvenlik olaylarını temizlemek için event scheduler (90 gün)
CREATE EVENT IF NOT EXISTS cleanup_old_security_events
ON SCHEDULE EVERY 1 DAY
DO
  DELETE FROM security_events WHERE created_at < DATE_SUB(NOW(), INTERVAL 90 DAY);

-- Event scheduler'ı etkinleştir
SET GLOBAL event_scheduler = ON;
