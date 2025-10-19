@echo off
echo ========================================
echo Server Setup Script (Windows)
echo ========================================

REM Node.js versiyonunu kontrol et
echo Node.js versiyonu kontrol ediliyor...
node --version
if %errorlevel% neq 0 (
    echo HATA: Node.js yüklü değil! Lütfen Node.js 16+ yükleyin.
    pause
    exit /b 1
)

REM NPM versiyonunu kontrol et
echo NPM versiyonu kontrol ediliyor...
npm --version
if %errorlevel% neq 0 (
    echo HATA: NPM yüklü değil!
    pause
    exit /b 1
)

REM Socket server bağımlılıklarını yükle
echo Socket server bağımlılıkları yükleniyor...
cd server
npm install
if %errorlevel% neq 0 (
    echo HATA: Socket server bağımlılıkları yüklenemedi!
    pause
    exit /b 1
)

REM Admin panel bağımlılıklarını yükle
echo Admin panel bağımlılıkları yükleniyor...
cd ..\admin-panel
npm install
if %errorlevel% neq 0 (
    echo HATA: Admin panel bağımlılıkları yüklenemedi!
    pause
    exit /b 1
)

REM Log dizinlerini oluştur
echo Log dizinleri oluşturuluyor...
if not exist "..\logs" mkdir "..\logs"
if not exist "..\files" mkdir "..\files"

REM Environment dosyalarını kopyala
echo Environment dosyaları oluşturuluyor...
if not exist "server\.env" (
    copy "server\env.example" "server\.env"
    echo UYARI: server\.env dosyasını düzenleyin!
)

if not exist "admin-panel\.env" (
    copy "admin-panel\env.example" "admin-panel\.env"
    echo UYARI: admin-panel\.env dosyasını düzenleyin!
)

REM TLS sertifikaları oluştur (development için)
echo TLS sertifikaları oluşturuluyor...
cd ..\certificates
if not exist "server.key" (
    echo Self-signed sertifikalar oluşturuluyor...
    
    REM Private key oluştur
    openssl genrsa -out server.key 2048
    
    REM Certificate Signing Request oluştur
    openssl req -new -key server.key -out server.csr -subj "/C=TR/ST=Istanbul/L=Istanbul/O=YourCompany/OU=IT/CN=localhost"
    
    REM Self-signed sertifika oluştur
    openssl x509 -req -days 365 -in server.csr -signkey server.key -out server.crt
    
    REM CSR dosyasını sil
    del server.csr
    
    echo Development sertifikaları oluşturuldu!
    echo UYARI: Production için gerçek sertifikalar kullanın!
)

cd ..

echo ========================================
echo Kurulum tamamlandı!
echo.
echo Sonraki adımlar:
echo 1. Veritabanını oluşturun:
echo    mysql -u root -p ^< database\schema.sql
echo    mysql -u root -p ^< database\seed.sql
echo.
echo 2. Environment dosyalarını düzenleyin:
echo    - server\.env
echo    - admin-panel\.env
echo.
echo 3. Sunucuları başlatın:
echo    npm run start:server
echo    npm run start:admin
echo ========================================

pause
