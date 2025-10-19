const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

console.log('========================================');
console.log('Secure License System Setup');
console.log('========================================');

// Gerekli dizinleri oluştur
const directories = [
  'logs',
  'files',
  'certificates',
  'client/build'
];

console.log('Dizinler oluşturuluyor...');
directories.forEach(dir => {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
    console.log(`✓ ${dir} oluşturuldu`);
  } else {
    console.log(`✓ ${dir} zaten mevcut`);
  }
});

// Environment dosyalarını kopyala
console.log('\nEnvironment dosyaları oluşturuluyor...');

const envFiles = [
  { src: 'server/env.example', dest: 'server/.env' },
  { src: 'admin-panel/env.example', dest: 'admin-panel/.env' }
];

envFiles.forEach(({ src, dest }) => {
  if (!fs.existsSync(dest)) {
    if (fs.existsSync(src)) {
      fs.copyFileSync(src, dest);
      console.log(`✓ ${dest} oluşturuldu`);
    } else {
      console.log(`⚠ ${src} bulunamadı`);
    }
  } else {
    console.log(`✓ ${dest} zaten mevcut`);
  }
});

// TLS sertifikaları oluştur (development için)
console.log('\nTLS sertifikaları kontrol ediliyor...');
const certFiles = ['certificates/server.key', 'certificates/server.crt'];

if (!certFiles.every(file => fs.existsSync(file))) {
  console.log('Development sertifikaları oluşturuluyor...');
  
  try {
    // Private key oluştur
    execSync('openssl genrsa -out certificates/server.key 2048', { stdio: 'inherit' });
    
    // CSR oluştur
    execSync('openssl req -new -key certificates/server.key -out certificates/server.csr -subj "/C=TR/ST=Istanbul/L=Istanbul/O=YourCompany/OU=IT/CN=localhost"', { stdio: 'inherit' });
    
    // Self-signed sertifika oluştur
    execSync('openssl x509 -req -days 365 -in certificates/server.csr -signkey certificates/server.key -out certificates/server.crt', { stdio: 'inherit' });
    
    // CSR dosyasını sil
    fs.unlinkSync('certificates/server.csr');
    
    console.log('✓ Development sertifikaları oluşturuldu');
  } catch (error) {
    console.log('⚠ OpenSSL bulunamadı, sertifikalar manuel oluşturulmalı');
  }
} else {
  console.log('✓ TLS sertifikaları mevcut');
}

// Bağımlılıkları yükle
console.log('\nBağımlılıklar yükleniyor...');

try {
  console.log('Server bağımlılıkları yükleniyor...');
  execSync('cd server && npm install', { stdio: 'inherit' });
  console.log('✓ Server bağımlılıkları yüklendi');
} catch (error) {
  console.log('⚠ Server bağımlılıkları yüklenemedi');
}

try {
  console.log('Admin panel bağımlılıkları yükleniyor...');
  execSync('cd admin-panel && npm install', { stdio: 'inherit' });
  console.log('✓ Admin panel bağımlılıkları yüklendi');
} catch (error) {
  console.log('⚠ Admin panel bağımlılıkları yüklenemedi');
}

console.log('\n========================================');
console.log('Kurulum tamamlandı!');
console.log('');
console.log('Sonraki adımlar:');
console.log('1. Veritabanını oluşturun:');
console.log('   mysql -u root -p < database/schema.sql');
console.log('   mysql -u root -p < database/seed.sql');
console.log('');
console.log('2. Environment dosyalarını düzenleyin:');
console.log('   - server/.env');
console.log('   - admin-panel/.env');
console.log('');
console.log('3. Sunucuları başlatın:');
console.log('   npm run start:all');
console.log('');
console.log('4. C++ client\'ı derleyin:');
console.log('   npm run build:client');
console.log('========================================');
