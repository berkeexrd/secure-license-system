# Lisans Sunucusu

Bu dizin, güvenli yazılım lisanslama sistemi için Node.js socket sunucusunu içerir.

## Özellikler

- **TLS Güvenli Bağlantı**: TLS 1.2 ile şifrelenmiş socket iletişimi
- **Kimlik Doğrulama**: Kullanıcı adı/parola ve HWID tabanlı doğrulama
- **Session Yönetimi**: HMAC imzalı session token'ları
- **Dosya İndirme**: AES-256 ile şifrelenmiş dosya transferi
- **Güvenlik Loglama**: Tüm güvenlik olaylarının detaylı loglanması
- **Rate Limiting**: Brute force saldırılarına karşı koruma

## Gereksinimler

- Node.js 16.0.0+
- MySQL 5.7+ veya MariaDB 10.3+
- OpenSSL (TLS sertifikaları için)

## Kurulum

1. Bağımlılıkları yükleyin:
```bash
npm install
```

2. Environment dosyasını oluşturun:
```bash
cp env.example .env
```

3. `.env` dosyasını düzenleyin ve gerekli ayarları yapın.

4. Veritabanını oluşturun:
```bash
mysql -u root -p < ../database/schema.sql
mysql -u root -p < ../database/seed.sql
```

5. TLS sertifikalarını oluşturun (development için):
```bash
cd ../certificates
./generate_certificates.sh
```

## Çalıştırma

### Development:
```bash
npm run dev
```

### Production:
```bash
npm start
```

## Yapılandırma

### Environment Değişkenleri

| Değişken | Açıklama | Varsayılan |
|----------|----------|------------|
| `SERVER_PORT` | Socket sunucu portu | 8443 |
| `SERVER_HOST` | Sunucu IP adresi | 0.0.0.0 |
| `DB_HOST` | Veritabanı sunucu adresi | localhost |
| `DB_PASSWORD` | Veritabanı parolası | - |
| `TOKEN_SECRET` | JWT imzalama anahtarı | - |
| `ENCRYPTION_KEY` | Dosya şifreleme anahtarı | - |
| `HMAC_KEY` | HMAC imzalama anahtarı | - |

### TLS Sertifikaları

Sunucu TLS sertifikaları gerektirir. Development için self-signed sertifikalar kullanabilirsiniz:

```bash
# Sertifika dizinini oluştur
mkdir -p ../certificates

# Private key oluştur
openssl genrsa -out ../certificates/server.key 2048

# Certificate Signing Request oluştur
openssl req -new -key ../certificates/server.key -out ../certificates/server.csr

# Self-signed sertifika oluştur
openssl x509 -req -days 365 -in ../certificates/server.csr -signkey ../certificates/server.key -out ../certificates/server.crt
```

## API Endpoints

### Socket Mesajları

#### AUTH_REQUEST
```json
{
  "type": "AUTH_REQUEST",
  "payload": {
    "username": "kullanici_adi",
    "password_hash": "sha256_hash",
    "hwid": "hardware_id_hash",
    "client_version": "1.0.0",
    "nonce": "unique_nonce"
  },
  "timestamp": 1640995200000,
  "nonce": "unique_nonce"
}
```

#### AUTH_RESPONSE
```json
{
  "type": "AUTH_RESPONSE",
  "payload": {
    "status": "ok",
    "session_token": "jwt_token",
    "allowed_fileids": ["file1", "file2"],
    "server_time": 1640995200000,
    "expires_at": 1640995500000
  },
  "timestamp": 1640995200000,
  "nonce": "server_nonce"
}
```

## Güvenlik

### Kimlik Doğrulama
- Parolalar bcrypt ile hashlenir
- HWID kontrolü yapılır
- Session token'ları HMAC ile imzalanır
- Brute force koruması

### Dosya Güvenliği
- Dosyalar AES-256 ile şifrelenir
- Chunk bazlı transfer
- Checksum doğrulaması
- Yetki kontrolü

### Loglama
- Tüm güvenlik olayları loglanır
- Winston ile yapılandırılabilir log seviyeleri
- Log rotasyonu

## Monitoring

### Log Dosyaları
- `logs/server.log` - Genel sunucu logları
- `logs/error.log` - Hata logları
- `logs/security.log` - Güvenlik olayları
- `logs/access.log` - Erişim logları

### Metrikler
- Aktif istemci sayısı
- Session sayısı
- İndirme istatistikleri
- Hata oranları

## Sorun Giderme

### Bağlantı Sorunları
- TLS sertifikalarını kontrol edin
- Firewall ayarlarını kontrol edin
- Port çakışması olup olmadığını kontrol edin

### Veritabanı Sorunları
- Bağlantı bilgilerini kontrol edin
- Veritabanı servisinin çalıştığından emin olun
- Tablo yapısının doğru olduğunu kontrol edin

### Performans Sorunları
- Connection pool ayarlarını optimize edin
- Log seviyesini azaltın
- Chunk boyutunu ayarlayın

## Production Önerileri

1. **Güvenlik**:
   - Güçlü parolalar kullanın
   - TLS sertifikalarını güncelleyin
   - Rate limiting ayarlarını optimize edin

2. **Performans**:
   - Load balancer kullanın
   - Database connection pool'u optimize edin
   - Log rotasyonunu ayarlayın

3. **Monitoring**:
   - APM araçları kullanın
   - Log aggregation sistemi kurun
   - Alerting sistemi oluşturun
