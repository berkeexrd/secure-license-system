#!/bin/bash

echo "========================================"
echo "Server Setup Script"
echo "========================================"

# Node.js versiyonunu kontrol et
echo "Node.js versiyonu kontrol ediliyor..."
node --version
if [ $? -ne 0 ]; then
    echo "HATA: Node.js yüklü değil! Lütfen Node.js 16+ yükleyin."
    exit 1
fi

# NPM versiyonunu kontrol et
echo "NPM versiyonu kontrol ediliyor..."
npm --version
if [ $? -ne 0 ]; then
    echo "HATA: NPM yüklü değil!"
    exit 1
fi

# Socket server bağımlılıklarını yükle
echo "Socket server bağımlılıkları yükleniyor..."
cd server
npm install
if [ $? -ne 0 ]; then
    echo "HATA: Socket server bağımlılıkları yüklenemedi!"
    exit 1
fi

# Admin panel bağımlılıklarını yükle
echo "Admin panel bağımlılıkları yükleniyor..."
cd ../admin-panel
npm install
if [ $? -ne 0 ]; then
    echo "HATA: Admin panel bağımlılıkları yüklenemedi!"
    exit 1
fi

# Log dizinlerini oluştur
echo "Log dizinleri oluşturuluyor..."
mkdir -p ../logs
mkdir -p ../files

# Environment dosyalarını kopyala
echo "Environment dosyaları oluşturuluyor..."
if [ ! -f server/.env ]; then
    cp server/env.example server/.env
    echo "UYARI: server/.env dosyasını düzenleyin!"
fi

if [ ! -f admin-panel/.env ]; then
    cp admin-panel/env.example admin-panel/.env
    echo "UYARI: admin-panel/.env dosyasını düzenleyin!"
fi

# TLS sertifikaları oluştur (development için)
echo "TLS sertifikaları oluşturuluyor..."
cd ../certificates
if [ ! -f server.key ] || [ ! -f server.crt ]; then
    echo "Self-signed sertifikalar oluşturuluyor..."
    
    # Private key oluştur
    openssl genrsa -out server.key 2048
    
    # Certificate Signing Request oluştur
    openssl req -new -key server.key -out server.csr -subj "/C=TR/ST=Istanbul/L=Istanbul/O=YourCompany/OU=IT/CN=localhost"
    
    # Self-signed sertifika oluştur
    openssl x509 -req -days 365 -in server.csr -signkey server.key -out server.crt
    
    # CSR dosyasını sil
    rm server.csr
    
    echo "Development sertifikaları oluşturuldu!"
    echo "UYARI: Production için gerçek sertifikalar kullanın!"
fi

cd ..

echo "========================================"
echo "Kurulum tamamlandı!"
echo ""
echo "Sonraki adımlar:"
echo "1. Veritabanını oluşturun:"
echo "   mysql -u root -p < database/schema.sql"
echo "   mysql -u root -p < database/seed.sql"
echo ""
echo "2. Environment dosyalarını düzenleyin:"
echo "   - server/.env"
echo "   - admin-panel/.env"
echo ""
echo "3. Sunucuları başlatın:"
echo "   npm run start:server"
echo "   npm run start:admin"
echo "========================================"
