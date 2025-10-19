# Admin Panel

Bu dizin, güvenli yazılım lisanslama sistemi için Express.js tabanlı admin panelini içerir.

## Özellikler

- **Kullanıcı Yönetimi**: Kullanıcı oluşturma, düzenleme, silme
- **Dosya Yönetimi**: Dosya yükleme, düzenleme, silme
- **Lisans Yönetimi**: Lisans sürelerini uzatma, iptal etme
- **Dashboard**: Gerçek zamanlı istatistikler ve grafikler
- **Güvenlik Logları**: Tüm güvenlik olaylarının takibi
- **Session Yönetimi**: Admin oturum kontrolü

## Gereksinimler

- Node.js 16.0.0+
- MySQL 5.7+ veya MariaDB 10.3+
- Socket sunucusu çalışıyor olmalı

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

4. Admin paneli başlatın:
```bash
npm start
```

## API Endpoints

### Authentication

#### POST /api/auth/login
Admin girişi yapar.

**Request:**
```json
{
  "username": "admin",
  "password": "password123"
}
```

**Response:**
```json
{
  "success": true,
  "message": "Giriş başarılı",
  "user": {
    "id": 1,
    "username": "admin",
    "role": "admin"
  },
  "token": "jwt_token"
}
```

#### POST /api/auth/logout
Admin çıkışı yapar.

#### GET /api/auth/session
Mevcut session bilgilerini getirir.

### Users

#### GET /api/users
Tüm kullanıcıları listeler.

**Query Parameters:**
- `page`: Sayfa numarası (varsayılan: 1)
- `limit`: Sayfa başına kayıt (varsayılan: 20)
- `q`: Arama terimi
- `sort`: Sıralama alanı
- `order`: Sıralama yönü (asc/desc)

#### GET /api/users/:id
Belirli kullanıcının detaylarını getirir.

#### POST /api/users
Yeni kullanıcı oluşturur.

**Request:**
```json
{
  "username": "testuser",
  "password": "password123",
  "role": "user",
  "license_expiry": "2025-12-31T23:59:59Z",
  "hwid": "optional_hwid_hash"
}
```

#### PUT /api/users/:id
Kullanıcı bilgilerini günceller.

#### DELETE /api/users/:id
Kullanıcıyı siler (soft delete).

#### POST /api/users/:id/reset-password
Kullanıcı parolasını sıfırlar.

### Files

#### GET /api/files
Tüm dosyaları listeler.

#### GET /api/files/:id
Belirli dosyanın detaylarını getirir.

#### POST /api/files/upload
Yeni dosya yükler.

**Form Data:**
- `file`: Dosya
- `fileid`: Dosya ID
- `allowed_roles`: JSON array (["admin", "user"])
- `description`: Açıklama

#### PUT /api/files/:id
Dosya bilgilerini günceller.

#### DELETE /api/files/:id
Dosyayı siler.

### Dashboard

#### GET /api/dashboard/overview
Dashboard ana verilerini getirir.

#### GET /api/dashboard/system-status
Sistem durumunu getirir.

#### GET /api/dashboard/security-events
Güvenlik olaylarını listeler.

#### GET /api/dashboard/charts/:type
Grafik verilerini getirir.

**Chart Types:**
- `logins`: Giriş grafiği
- `downloads`: İndirme grafiği
- `errors`: Hata grafiği
- `users`: Kullanıcı grafiği

## Güvenlik

### Authentication
- JWT token tabanlı kimlik doğrulama
- Session timeout kontrolü
- Brute force koruması

### Authorization
- Role-based access control
- Admin-only endpoints
- Request validation

### Rate Limiting
- IP bazlı rate limiting
- Endpoint bazlı limitler
- Configurable limits

## Frontend

Admin paneli için basit bir HTML arayüzü sağlanmıştır. Production ortamında modern bir frontend framework (React, Vue.js, Angular) kullanılması önerilir.

### Özellikler
- Responsive tasarım
- Real-time updates
- Chart.js grafikleri
- Bootstrap CSS framework

## Monitoring

### Log Files
- `logs/admin.log` - Genel admin panel logları
- `logs/admin-error.log` - Hata logları
- `logs/admin-security.log` - Güvenlik olayları
- `logs/admin-access.log` - Erişim logları

### Metrics
- Request/response times
- Error rates
- User activity
- System performance

## Sorun Giderme

### Bağlantı Sorunları
- Veritabanı bağlantı bilgilerini kontrol edin
- Socket sunucusunun çalıştığından emin olun
- Port çakışması olup olmadığını kontrol edin

### Authentication Sorunları
- JWT secret'ı kontrol edin
- Session ayarlarını kontrol edin
- Cookie ayarlarını kontrol edin

### Performance Sorunları
- Database connection pool'u optimize edin
- Rate limiting ayarlarını kontrol edin
- Log seviyesini azaltın

## Production Önerileri

1. **Güvenlik**:
   - HTTPS kullanın
   - Güçlü parolalar kullanın
   - Regular security updates
   - WAF (Web Application Firewall) kullanın

2. **Performance**:
   - Load balancer kullanın
   - CDN kullanın
   - Database indexing optimize edin
   - Caching implementasyonu

3. **Monitoring**:
   - APM araçları kullanın
   - Log aggregation sistemi
   - Alerting sistemi
   - Health checks

4. **Backup**:
   - Regular database backups
   - File system backups
   - Configuration backups
   - Disaster recovery plan
