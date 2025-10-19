# Lisans Sistemi by berkeexrd

Bu proje, C++ istemci ve Node.js sunucu tabanlı güvenli bir yazılım lisanslama/authentication sistemi içerir.

## 🚀 Özellikler

- **🔐 Güvenli İletişim**: TLS 1.3 ile şifrelenmiş socket iletişimi
- **🆔 Kimlik Doğrulama**: HWID tabanlı donanım kimlik doğrulama
- **📄 Lisans Yönetimi**: Süreli lisans kontrolü ve yönetimi
- **📁 Dosya İndirme**: AES-256 ile şifrelenmiş dosya transferi
- **🖥️ Admin Panel**: Web tabanlı yönetim arayüzü
- **🔑 Session Yönetimi**: HMAC imzalı session token'ları
- **🛡️ Anti-Tamper**: Temel güvenlik korumaları
- **📊 Monitoring**: Gerçek zamanlı istatistikler ve loglama

## 📁 Proje Yapısı

```
socketlicanseauth/
├── client/                 # C++ istemci uygulaması
│   ├── src/               # Kaynak kodlar
│   ├── include/           # Header dosyaları
│   ├── build/             # Derleme çıktıları
│   ├── CMakeLists.txt     # CMake yapılandırması
│   └── README.md          # İstemci dokümantasyonu
├── server/                 # Node.js socket sunucusu
│   ├── src/               # Sunucu kaynak kodları
│   ├── package.json       # Node.js bağımlılıkları
│   └── README.md          # Sunucu dokümantasyonu
├── admin-panel/            # Express admin paneli
│   ├── src/               # Admin panel kaynak kodları
│   ├── package.json       # Admin panel bağımlılıkları
│   └── README.md          # Admin panel dokümantasyonu
├── database/               # Veritabanı şemaları
│   ├── schema.sql         # Veritabanı şeması
│   └── seed.sql           # Örnek veriler
├── certificates/           # TLS sertifikaları
├── docs/                   # Dokümantasyon
│   ├── protocol.md        # Socket protokol dokümantasyonu
│   └── security-guide.md  # Güvenlik rehberi
├── scripts/                # Build ve deployment scriptleri
│   ├── setup.js           # Otomatik kurulum
│   ├── build-client.*     # İstemci derleme scriptleri
│   └── start-all.*        # Tüm servisleri başlatma
└── package.json            # Ana proje yapılandırması
```

## ⚡ Hızlı Başlangıç

### 1. Kurulum
```bash
# Projeyi klonlayın
git clone https://github.com/berkeexrd/secure-license-system.git
cd secure-license-system

# Otomatik kurulum
npm run setup
```

### 2. Veritabanı Kurulumu
```bash
# MySQL/MariaDB'de veritabanını oluşturun
mysql -u root -p < database/schema.sql
mysql -u root -p < database/seed.sql
```

### 3. Yapılandırma
```bash
# Environment dosyalarını düzenleyin
nano server/.env
nano admin-panel/.env
```

### 4. Servisleri Başlatın
```bash
# Tüm servisleri başlat
npm run start:all

# Veya ayrı ayrı
npm run start:server    # Socket sunucusu (port 8443)
npm run start:admin     # Admin panel (port 3000)
```

### 5. İstemci Derleme
```bash
# C++ istemciyi derleyin
npm run build:client
```

## 🔧 Geliştirme

### Gereksinimler
- **Node.js**: 16.0.0+
- **MySQL/MariaDB**: 5.7+
- **C++ Compiler**: Visual Studio 2019+ (Windows) veya GCC 7+ (Linux)
- **CMake**: 3.16+
- **OpenSSL**: TLS sertifikaları için

### Geliştirme Komutları
```bash
# Bağımlılıkları yükle
npm install

# Linting
npm run lint

# Testleri çalıştır
npm run test

# C++ istemciyi derle
npm run build:client

# Tüm servisleri başlat
npm run start:all
```

## 📚 Dokümantasyon

- [Socket Protokol Dokümantasyonu](docs/protocol.md) - İstemci-sunucu iletişim protokolü
- [Güvenlik Rehberi](docs/security-guide.md) - Production güvenlik önerileri
- [İstemci Dokümantasyonu](client/README.md) - C++ istemci kullanımı
- [Sunucu Dokümantasyonu](server/README.md) - Node.js sunucu yapılandırması
- [Admin Panel Dokümantasyonu](admin-panel/README.md) - Web yönetim arayüzü

## 🔒 Güvenlik

Bu sistem production ortamında kullanılmadan önce mutlaka [güvenlik rehberini](docs/security-guide.md) inceleyin.

### Temel Güvenlik Özellikleri
- TLS 1.3 şifreleme
- HWID tabanlı donanım kimlik doğrulama
- HMAC imzalı session token'ları
- Brute force koruması
- Rate limiting
- Anti-tamper korumaları
- Güvenlik olayı loglama

## 🚀 Production Deployment

### 1. Sunucu Gereksinimleri
- **CPU**: 2+ core
- **RAM**: 4GB+
- **Disk**: 50GB+ SSD
- **OS**: Ubuntu 20.04+ / CentOS 8+ / Windows Server 2019+

### 2. Güvenlik Yapılandırması
- Firewall kuralları
- SSL/TLS sertifikaları
- Veritabanı güvenliği
- Log monitoring
- Backup stratejisi

### 3. Monitoring
- Application Performance Monitoring (APM)
- Log aggregation
- Health checks
- Alerting

## 🤝 Katkıda Bulunma

1. Fork yapın
2. Feature branch oluşturun (`git checkout -b feature/amazing-feature`)
3. Commit yapın (`git commit -m 'Add amazing feature'`)
4. Push yapın (`git push origin feature/amazing-feature`)
5. Pull Request oluşturun

## 📄 Lisans

Bu proje MIT lisansı altında lisanslanmıştır. Detaylar için [LICENSE](LICENSE) dosyasına bakın.

## 🆘 Destek

- **Dokümantasyon**: [docs/](docs/)
- **Issues**: [GitHub Issues](https://github.com/berkeexrd/secure-license-system/issues)


## 📊 Sistem Mimarisi

```mermaid
graph TB
    A[C++ Client] -->|TLS 1.3| B[Socket Server]
    B --> C[MySQL Database]
    B --> D[File Storage]
    E[Admin Panel] -->|HTTPS| B
    E --> C
    F[Admin User] --> E
    G[End User] --> A
```

## 🔄 Workflow

1. **İstemci Bağlantısı**: C++ istemci TLS ile sunucuya bağlanır
2. **Kimlik Doğrulama**: HWID ve kullanıcı bilgileri doğrulanır
3. **Session Oluşturma**: HMAC imzalı session token oluşturulur
4. **Dosya İndirme**: AES-256 ile şifrelenmiş dosya transferi
5. **Monitoring**: Tüm aktiviteler loglanır ve admin panelde görüntülenir

---

**⚠️ Önemli Not**: Bu sistem eğitim ve geliştirme amaçlıdır. Production ortamında kullanmadan önce güvenlik testlerini yapın ve gerekli güvenlik önlemlerini alın.
