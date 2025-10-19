# Güvenlik Rehberi

Bu dokümantasyon, güvenli yazılım lisanslama sisteminin production ortamında güvenli bir şekilde çalıştırılması için gerekli güvenlik önlemlerini açıklar.

## Genel Güvenlik Prensipleri

### 1. Defense in Depth (Derinlemesine Savunma)
- Birden fazla güvenlik katmanı kullanın
- Her katmanda farklı güvenlik önlemleri alın
- Tek bir noktada güvenlik bağımlılığı oluşturmayın

### 2. Least Privilege (En Az Yetki)
- Kullanıcılara sadece ihtiyaç duydukları yetkileri verin
- Sistem hesaplarını minimum yetkilerle çalıştırın
- Regular olarak yetki gözden geçirmesi yapın

### 3. Fail Secure (Güvenli Hata)
- Hata durumlarında sistem güvenli moda geçsin
- Varsayılan olarak erişimi reddet
- Hata mesajlarında hassas bilgi sızdırmayın

## Sunucu Güvenliği

### 1. İşletim Sistemi Güvenliği

#### Linux/Unix Sistemler
```bash
# Sistem güncellemelerini yapın
sudo apt update && sudo apt upgrade -y

# Gereksiz servisleri kapatın
sudo systemctl disable apache2
sudo systemctl disable nginx

# Firewall yapılandırması
sudo ufw enable
sudo ufw allow ssh
sudo ufw allow 8443/tcp  # TLS Socket Server
sudo ufw allow 3000/tcp  # Admin Panel
sudo ufw deny 3306/tcp   # MySQL (sadece localhost)

# SSH güvenliği
sudo nano /etc/ssh/sshd_config
# PasswordAuthentication no
# PermitRootLogin no
# Port 2222  # Varsayılan port değiştir
```

#### Windows Sistemler
- Windows Update'i etkinleştirin
- Windows Defender'ı güncelleyin
- Gereksiz servisleri devre dışı bırakın
- Windows Firewall'ı yapılandırın

### 2. Ağ Güvenliği

#### Firewall Yapılandırması
```bash
# iptables kuralları
iptables -A INPUT -p tcp --dport 8443 -j ACCEPT
iptables -A INPUT -p tcp --dport 3000 -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -j DROP
```

#### DDoS Koruması
- Cloudflare veya benzeri CDN kullanın
- Rate limiting implementasyonu
- Connection limiting
- IP whitelist/blacklist

### 3. TLS/SSL Güvenliği

#### Sertifika Yönetimi
```bash
# Güçlü private key oluşturma
openssl genrsa -out server.key 4096

# Certificate Signing Request
openssl req -new -key server.key -out server.csr

# Self-signed sertifika (development)
openssl x509 -req -days 365 -in server.csr -signkey server.key -out server.crt

# Production için Let's Encrypt
certbot --nginx -d yourdomain.com
```

#### TLS Yapılandırması
```javascript
// Güvenli TLS ayarları
const tlsOptions = {
  key: fs.readFileSync('server.key'),
  cert: fs.readFileSync('server.crt'),
  ciphers: [
    'ECDHE-RSA-AES256-GCM-SHA384',
    'ECDHE-RSA-AES128-GCM-SHA256',
    'ECDHE-RSA-AES256-SHA384',
    'ECDHE-RSA-AES128-SHA256'
  ].join(':'),
  honorCipherOrder: true,
  secureProtocol: 'TLSv1_2_method',
  rejectUnauthorized: true
};
```

## Veritabanı Güvenliği

### 1. MySQL/MariaDB Güvenliği

#### Güvenli Kurulum
```sql
-- Güvenlik scripti çalıştırın
mysql_secure_installation

-- Yeni kullanıcı oluşturun
CREATE USER 'license_user'@'localhost' IDENTIFIED BY 'strong_password';
GRANT SELECT, INSERT, UPDATE, DELETE ON license_system.* TO 'license_user'@'localhost';
FLUSH PRIVILEGES;

-- Root erişimini kısıtlayın
UPDATE mysql.user SET plugin='auth_socket' WHERE User='root' AND Host='localhost';
FLUSH PRIVILEGES;
```

#### Güvenlik Ayarları
```ini
# /etc/mysql/mysql.conf.d/mysqld.cnf
[mysqld]
# Güvenlik ayarları
local-infile = 0
skip-show-database
skip-networking = 0  # Sadece localhost bağlantısı için
bind-address = 127.0.0.1

# Logging
log-error = /var/log/mysql/error.log
general_log = 1
general_log_file = /var/log/mysql/general.log

# Performance ve güvenlik
max_connections = 100
max_user_connections = 50
```

### 2. Veri Şifreleme

#### At Rest Encryption
```sql
-- Tablo seviyesinde şifreleme
ALTER TABLE users ENCRYPTION='Y';

-- Sensitive kolonları şifrele
UPDATE users SET 
  password_hash = AES_ENCRYPT(password_hash, 'encryption_key'),
  hwid_hash = AES_ENCRYPT(hwid_hash, 'encryption_key');
```

#### In Transit Encryption
- TLS bağlantıları kullanın
- SSL/TLS sertifikalarını doğrulayın
- Perfect Forward Secrecy (PFS) etkinleştirin

## Uygulama Güvenliği

### 1. Kimlik Doğrulama ve Yetkilendirme

#### Güçlü Parola Politikaları
```javascript
// Parola güçlülük kontrolü
const passwordPolicy = {
  minLength: 12,
  requireUppercase: true,
  requireLowercase: true,
  requireNumbers: true,
  requireSpecialChars: true,
  maxAge: 90, // gün
  historyCount: 5
};
```

#### Multi-Factor Authentication (MFA)
```javascript
// TOTP implementasyonu
const speakeasy = require('speakeasy');

const secret = speakeasy.generateSecret({
  name: 'License System',
  issuer: 'Your Company'
});

// QR kod oluşturma
const qrCodeUrl = speakeasy.otpauthURL({
  secret: secret.base32,
  label: 'License System',
  issuer: 'Your Company'
});
```

### 2. Session Güvenliği

#### Güvenli Session Yönetimi
```javascript
// Session yapılandırması
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: true, // HTTPS only
    httpOnly: true, // XSS koruması
    maxAge: 3600000, // 1 saat
    sameSite: 'strict' // CSRF koruması
  },
  store: new RedisStore({
    host: 'localhost',
    port: 6379,
    password: 'redis_password'
  })
}));
```

### 3. Input Validation ve Sanitization

#### Express Validator Kullanımı
```javascript
const { body, validationResult } = require('express-validator');

const validateUser = [
  body('username')
    .isLength({ min: 3, max: 50 })
    .matches(/^[a-zA-Z0-9_]+$/)
    .escape(),
  body('password')
    .isLength({ min: 8 })
    .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/),
  body('email')
    .isEmail()
    .normalizeEmail()
];
```

### 4. Rate Limiting ve DDoS Koruması

#### Express Rate Limit
```javascript
const rateLimit = require('express-rate-limit');

// Genel rate limiting
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 dakika
  max: 100, // IP başına 100 istek
  message: 'Çok fazla istek gönderildi'
});

// Login rate limiting
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5, // IP başına 5 giriş denemesi
  skipSuccessfulRequests: true
});
```

## İstemci Güvenliği

### 1. Anti-Tamper Koruması

#### Code Obfuscation
```cpp
// Basit obfuscation örneği
#define OBFUSCATE(str) obfuscate_impl(str, __COUNTER__)

constexpr auto obfuscate_impl(const char* str, int index) {
    return obfuscated_string<str, index>{};
}
```

#### Anti-Debug Koruması
```cpp
// Debugger detection
bool is_debugger_present() {
    return IsDebuggerPresent() || 
           CheckRemoteDebuggerPresent(GetCurrentProcess(), nullptr);
}

// VM detection
bool is_running_in_vm() {
    // VMware detection
    HKEY hKey;
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, 
                     L"SYSTEM\\ControlSet001\\Services\\VMTools", 
                     0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}
```

### 2. Lisans Dosyası Güvenliği

#### Dosya Şifreleme
```cpp
// AES-256-GCM şifreleme
std::vector<uint8_t> encrypt_license(const std::string& data) {
    const std::string key = derive_key_from_hwid();
    const std::string iv = generate_random_iv();
    
    // AES-256-GCM şifreleme implementasyonu
    return aes_encrypt(data, key, iv);
}
```

#### HMAC Doğrulama
```cpp
// HMAC-SHA256 ile dosya bütünlüğü kontrolü
bool verify_license_integrity(const std::string& data, const std::string& signature) {
    const std::string key = get_hmac_key();
    const std::string calculated_hmac = hmac_sha256(data, key);
    
    return constant_time_compare(calculated_hmac, signature);
}
```

## Monitoring ve Logging

### 1. Güvenlik Loglama

#### Winston Logger Yapılandırması
```javascript
const winston = require('winston');

const securityLogger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'security.log' }),
    new winston.transports.Console()
  ]
});

// Güvenlik olayı loglama
const logSecurityEvent = (eventType, userId, ip, details) => {
  securityLogger.info('Security Event', {
    event_type: eventType,
    user_id: userId,
    ip_address: ip,
    details: details,
    timestamp: new Date().toISOString()
  });
};
```

### 2. Intrusion Detection

#### Anormal Aktivite Tespiti
```javascript
// Başarısız giriş denemeleri
const failedLoginAttempts = new Map();

const checkFailedLogins = (ip) => {
  const attempts = failedLoginAttempts.get(ip) || 0;
  if (attempts > 10) {
    // IP'yi blacklist'e ekle
    addToBlacklist(ip);
    logSecurityEvent('ip_blacklisted', null, ip, { reason: 'too_many_failed_logins' });
  }
};
```

### 3. Real-time Monitoring

#### Prometheus Metrics
```javascript
const prometheus = require('prom-client');

// Güvenlik metrikleri
const securityMetrics = {
  failedLogins: new prometheus.Counter({
    name: 'security_failed_logins_total',
    help: 'Total number of failed login attempts'
  }),
  successfulLogins: new prometheus.Counter({
    name: 'security_successful_logins_total',
    help: 'Total number of successful logins'
  }),
  activeSessions: new prometheus.Gauge({
    name: 'security_active_sessions',
    help: 'Number of active sessions'
  })
};
```

## Incident Response

### 1. Güvenlik Olayı Müdahale Planı

#### 1. Tespit ve Analiz
- Log dosyalarını inceleyin
- Olayın kapsamını belirleyin
- Etkilenen sistemleri tespit edin

#### 2. Müdahale
- Etkilenen sistemleri izole edin
- Güvenlik açığını kapatın
- Geçici çözümler uygulayın

#### 3. İyileştirme
- Root cause analizi yapın
- Kalıcı çözümler uygulayın
- Güvenlik önlemlerini güçlendirin

### 2. Backup ve Recovery

#### Veritabanı Backup
```bash
#!/bin/bash
# Günlük backup scripti

DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/backup/mysql"
DB_NAME="license_system"

# Backup oluştur
mysqldump -u backup_user -p$BACKUP_PASSWORD $DB_NAME > $BACKUP_DIR/backup_$DATE.sql

# Eski backup'ları temizle (30 günden eski)
find $BACKUP_DIR -name "backup_*.sql" -mtime +30 -delete

# Backup'ı şifrele
gpg --symmetric --cipher-algo AES256 $BACKUP_DIR/backup_$DATE.sql
```

## Compliance ve Yasal Gereksinimler

### 1. GDPR Uyumluluğu

#### Veri Koruma
- Kullanıcı verilerini şifreleyin
- Veri saklama sürelerini belirleyin
- Kullanıcı haklarını destekleyin

#### Privacy by Design
```javascript
// Veri minimizasyonu
const sanitizeUserData = (user) => {
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    // Hassas verileri çıkar
    // password_hash, hwid_hash, etc.
  };
};
```

### 2. PCI DSS (Eğer ödeme işlemi varsa)

#### Güvenlik Gereksinimleri
- Güçlü şifreleme kullanın
- Güvenli ağ yapılandırması
- Düzenli güvenlik testleri
- Access control implementasyonu

## Güvenlik Testleri

### 1. Penetration Testing

#### OWASP Top 10 Kontrolü
- Injection saldırıları
- Broken Authentication
- Sensitive Data Exposure
- XML External Entities (XXE)
- Broken Access Control
- Security Misconfiguration
- Cross-Site Scripting (XSS)
- Insecure Deserialization
- Using Components with Known Vulnerabilities
- Insufficient Logging & Monitoring

### 2. Vulnerability Scanning

#### Otomatik Tarama
```bash
# Nmap ile port tarama
nmap -sS -O target_server

# Nikto ile web vulnerability tarama
nikto -h https://yourdomain.com

# OWASP ZAP ile güvenlik testi
zap-baseline.py -t https://yourdomain.com
```

### 3. Code Security Review

#### Static Analysis
```bash
# ESLint güvenlik kuralları
npm install --save-dev eslint-plugin-security
npx eslint --ext .js src/

# SonarQube ile kod analizi
sonar-scanner -Dsonar.projectKey=license-system
```

## Production Deployment Checklist

### 1. Pre-deployment
- [ ] Tüm güvenlik güncellemeleri yapıldı
- [ ] Güvenlik testleri tamamlandı
- [ ] SSL sertifikaları yapılandırıldı
- [ ] Firewall kuralları ayarlandı
- [ ] Backup stratejisi hazırlandı

### 2. Deployment
- [ ] Production ortamı izole edildi
- [ ] Monitoring araçları kuruldu
- [ ] Log aggregation yapılandırıldı
- [ ] Alerting sistemi aktif edildi

### 3. Post-deployment
- [ ] Güvenlik testleri tekrarlandı
- [ ] Performance testleri yapıldı
- [ ] Backup'lar test edildi
- [ ] Incident response planı test edildi

## Sonuç

Bu güvenlik rehberi, lisanslama sisteminizin production ortamında güvenli bir şekilde çalışması için gerekli temel güvenlik önlemlerini kapsar. Güvenlik sürekli bir süreçtir ve düzenli olarak gözden geçirilmesi ve güncellenmesi gerekir.

**Önemli Notlar:**
- Bu rehber genel güvenlik önerilerini içerir
- Spesifik güvenlik gereksinimleriniz için uzman görüşü alın
- Düzenli güvenlik güncellemeleri yapın
- Güvenlik olaylarına hızlı müdahale planınız olsun
