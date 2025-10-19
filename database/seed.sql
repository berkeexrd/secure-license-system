-- Güvenli Yazılım Lisanslama Sistemi Seed Data
-- Test ve geliştirme için örnek veriler

USE license_system;

-- Sistem ayarları
INSERT INTO system_settings (setting_key, setting_value, setting_type, description) VALUES
('session_timeout', '300', 'number', 'Session timeout süresi (saniye)'),
('max_login_attempts', '5', 'number', 'Maksimum giriş denemesi'),
('lockout_duration', '900', 'number', 'Hesap kilitleme süresi (saniye)'),
('heartbeat_interval', '30', 'number', 'Heartbeat aralığı (saniye)'),
('max_concurrent_sessions', '3', 'number', 'Kullanıcı başına maksimum eşzamanlı oturum'),
('file_chunk_size', '8192', 'number', 'Dosya chunk boyutu (byte)'),
('license_check_interval', '3600', 'number', 'Lisans kontrol aralığı (saniye)'),
('encryption_algorithm', 'AES-256-GCM', 'string', 'Dosya şifreleme algoritması'),
('token_secret', 'your-secret-key-change-in-production', 'string', 'Token imzalama anahtarı'),
('admin_email', 'admin@example.com', 'string', 'Sistem yöneticisi e-posta adresi');

-- Örnek kullanıcılar (parolalar: password123)
-- Gerçek production'da güçlü parolalar kullanın!
INSERT INTO users (username, password_hash, hwid_hash, license_expiry, role, is_banned) VALUES
('admin', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/7KzKz2G', 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6', '2025-12-31 23:59:59', 'admin', FALSE),
('testuser', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/7KzKz2G', 'b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a1', '2025-06-30 23:59:59', 'user', FALSE),
('trialuser', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/7KzKz2G', 'c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a1b2', '2024-12-31 23:59:59', 'trial', FALSE),
('banneduser', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/7KzKz2G', 'd4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a1b2c3', '2025-12-31 23:59:59', 'user', TRUE);

-- Örnek dosyalar
INSERT INTO files (fileid, filename, file_path, file_size, file_hash, allowed_roles, is_encrypted, checksum) VALUES
('app_v1_0_0', 'application_v1.0.0.exe', '/files/applications/app_v1_0_0.exe', 10485760, 'sha256_hash_of_file', '["admin", "user"]', TRUE, 'sha256_checksum'),
('config_template', 'config_template.json', '/files/templates/config_template.json', 1024, 'sha256_hash_of_config', '["admin", "user", "trial"]', FALSE, 'sha256_checksum'),
('admin_tools', 'admin_tools.zip', '/files/admin/admin_tools.zip', 5242880, 'sha256_hash_of_admin_tools', '["admin"]', TRUE, 'sha256_checksum'),
('sample_data', 'sample_data.csv', '/files/data/sample_data.csv', 2048, 'sha256_hash_of_sample_data', '["admin", "user"]', FALSE, 'sha256_checksum'),
('update_patch', 'update_patch_1.0.1.exe', '/files/updates/update_patch_1.0.1.exe', 2097152, 'sha256_hash_of_patch', '["admin", "user"]', TRUE, 'sha256_checksum');

-- Örnek lisans geçmişi
INSERT INTO license_history (user_id, action_type, old_expiry, new_expiry, admin_user_id, reason) VALUES
(2, 'created', NULL, '2025-06-30 23:59:59', 1, 'Yeni kullanıcı hesabı oluşturuldu'),
(3, 'created', NULL, '2024-12-31 23:59:59', 1, 'Deneme hesabı oluşturuldu'),
(2, 'extended', '2025-06-30 23:59:59', '2025-12-31 23:59:59', 1, 'Lisans 6 ay uzatıldı'),
(4, 'suspended', '2025-12-31 23:59:59', '2025-12-31 23:59:59', 1, 'Kullanıcı yasaklandı');

-- Örnek güvenlik olayları
INSERT INTO security_events (event_type, user_id, client_ip, user_agent, event_data, severity) VALUES
('login_success', 1, '192.168.1.100', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', '{"login_method": "password"}', 'low'),
('login_success', 2, '192.168.1.101', 'LicenseClient/1.0.0', '{"login_method": "password"}', 'low'),
('login_failed', 2, '192.168.1.101', 'LicenseClient/1.0.0', '{"reason": "invalid_password", "attempts": 1}', 'medium'),
('hwid_mismatch', 2, '192.168.1.102', 'LicenseClient/1.0.0', '{"expected_hwid": "b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a1", "received_hwid": "different_hwid"}', 'high'),
('admin_action', 1, '192.168.1.100', 'AdminPanel/1.0.0', '{"action": "user_ban", "target_user": 4}', 'medium'),
('suspicious_activity', 2, '192.168.1.101', 'LicenseClient/1.0.0', '{"activity": "multiple_rapid_requests", "count": 15}', 'high');

-- Örnek indirme geçmişi
INSERT INTO download_logs (user_id, file_id, session_token, download_started_at, download_completed_at, file_size, bytes_downloaded, client_ip, status) VALUES
(2, 1, 'sample_session_token_1', '2024-01-15 10:30:00', '2024-01-15 10:32:15', 10485760, 10485760, '192.168.1.101', 'completed'),
(2, 2, 'sample_session_token_2', '2024-01-15 11:00:00', '2024-01-15 11:00:05', 1024, 1024, '192.168.1.101', 'completed'),
(3, 2, 'sample_session_token_3', '2024-01-15 12:00:00', '2024-01-15 12:00:03', 1024, 1024, '192.168.1.103', 'completed'),
(1, 3, 'sample_session_token_4', '2024-01-15 14:00:00', '2024-01-15 14:01:30', 5242880, 5242880, '192.168.1.100', 'completed');

-- Örnek nonce'lar (test için)
INSERT INTO nonces (nonce_value, user_id, expires_at) VALUES
('test_nonce_1', 1, DATE_ADD(NOW(), INTERVAL 1 HOUR)),
('test_nonce_2', 2, DATE_ADD(NOW(), INTERVAL 1 HOUR)),
('test_nonce_3', NULL, DATE_ADD(NOW(), INTERVAL 1 HOUR));

-- Güncelleme istatistikleri
UPDATE files SET download_count = (
    SELECT COUNT(*) FROM download_logs 
    WHERE file_id = files.id AND status = 'completed'
);

-- Kullanıcı son giriş tarihlerini güncelle
UPDATE users SET last_login = NOW() WHERE id IN (1, 2, 3);

-- Test için aktif oturumlar oluştur
INSERT INTO sessions (session_token, user_id, client_ip, user_agent, expires_at) VALUES
('active_session_admin', 1, '192.168.1.100', 'AdminPanel/1.0.0', DATE_ADD(NOW(), INTERVAL 5 MINUTE)),
('active_session_user', 2, '192.168.1.101', 'LicenseClient/1.0.0', DATE_ADD(NOW(), INTERVAL 5 MINUTE));

-- Veritabanı istatistikleri
SELECT 
    'Kullanıcılar' as tablo,
    COUNT(*) as kayit_sayisi
FROM users
UNION ALL
SELECT 
    'Dosyalar' as tablo,
    COUNT(*) as kayit_sayisi
FROM files
UNION ALL
SELECT 
    'Aktif Oturumlar' as tablo,
    COUNT(*) as kayit_sayisi
FROM sessions WHERE is_active = TRUE AND expires_at > NOW()
UNION ALL
SELECT 
    'Güvenlik Olayları' as tablo,
    COUNT(*) as kayit_sayisi
FROM security_events
UNION ALL
SELECT 
    'İndirme Kayıtları' as tablo,
    COUNT(*) as kayit_sayisi
FROM download_logs;
