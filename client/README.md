# C++ Lisans İstemcisi

Bu dizin, güvenli yazılım lisanslama sistemi için C++ istemci uygulamasını içerir.

## Özellikler

- **TLS Güvenli Bağlantı**: OpenSSL tabanlı güvenli socket iletişimi
- **HWID Koruması**: Donanım kimliği tabanlı lisans kontrolü
- **Anti-Tamper**: Temel güvenlik korumaları
- **Lisans Yönetimi**: Yerel lisans dosyası yönetimi
- **Dosya İndirme**: Güvenli dosya transferi

## Gereksinimler

- Windows 10/11
- Visual Studio 2019+ veya MinGW-w64
- CMake 3.16+
- OpenSSL (libssl-dev)

## Derleme

### Visual Studio ile:

```bash
mkdir build
cd build
cmake .. -G "Visual Studio 16 2019"
cmake --build . --config Release
```

### MinGW ile:

```bash
mkdir build
cd build
cmake .. -G "MinGW Makefiles"
cmake --build . --config Release
```

## Kullanım

```bash
./LicenseClient.exe
```

### Komutlar

- `q` - Çıkış
- `d` - Dosya indir
- `s` - Durum göster
- `h` - Yardım

## Yapılandırma

Sunucu adresi ve port bilgilerini `main.cpp` dosyasında değiştirebilirsiniz:

```cpp
client.connect_to_server("localhost", 8443);
```

## Güvenlik Notları

- Production ortamında güçlü şifreleme anahtarları kullanın
- Anti-tamper korumalarını güçlendirin
- Lisans dosyası izinlerini kısıtlayın
- VM detection'ı geliştirin

## Sorun Giderme

### Bağlantı Sorunları
- Sunucunun çalıştığından emin olun
- Firewall ayarlarını kontrol edin
- TLS sertifikalarını doğrulayın

### Lisans Sorunları
- HWID'nin doğru hesaplandığından emin olun
- Lisans dosyasının bozulmadığını kontrol edin
- Sunucu ile senkronizasyonu sağlayın
