# Socket Protokol Dokümantasyonu

Bu dokümantasyon, güvenli yazılım lisanslama sistemi için kullanılan socket protokolünü açıklar.

## Genel Protokol Yapısı

Tüm mesajlar JSON formatında gönderilir ve aşağıdaki yapıya sahiptir:

```json
{
  "type": "MESSAGE_TYPE",
  "payload": {
    // Mesaj içeriği
  },
  "timestamp": 1640995200000,
  "nonce": "unique_nonce_string"
}
```

## Mesaj Tipleri

### 1. AUTH_REQUEST (İstemci → Sunucu)

Kimlik doğrulama isteği.

```json
{
  "type": "AUTH_REQUEST",
  "payload": {
    "username": "kullanici_adi",
    "password_hash": "sha256_hash_of_password",
    "hwid": "hardware_id_hash",
    "client_version": "1.0.0",
    "nonce": "client_generated_nonce"
  },
  "timestamp": 1640995200000,
  "nonce": "unique_nonce_string"
}
```

**Alanlar:**
- `username`: Kullanıcı adı
- `password_hash`: SHA-256 ile hashlenmiş parola
- `hwid`: Donanım kimliği (SHA-256 hash)
- `client_version`: İstemci uygulama versiyonu
- `nonce`: Replay saldırılarına karşı benzersiz değer

### 2. AUTH_RESPONSE (Sunucu → İstemci)

Kimlik doğrulama yanıtı.

**Başarılı:**
```json
{
  "type": "AUTH_RESPONSE",
  "payload": {
    "status": "ok",
    "session_token": "hmac_signed_token",
    "allowed_fileids": ["file1", "file2", "file3"],
    "server_time": 1640995200000,
    "expires_at": 1640995500000
  },
  "timestamp": 1640995200000,
  "nonce": "server_generated_nonce"
}
```

**Hatalı:**
```json
{
  "type": "AUTH_RESPONSE",
  "payload": {
    "status": "error",
    "reason": "invalid_credentials",
    "error_code": "AUTH_001"
  },
  "timestamp": 1640995200000,
  "nonce": "server_generated_nonce"
}
```

**Hata Kodları:**
- `AUTH_001`: Geçersiz kimlik bilgileri
- `AUTH_002`: Lisans süresi dolmuş
- `AUTH_003`: HWID eşleşmiyor
- `AUTH_004`: Kullanıcı yasaklanmış
- `AUTH_005`: Geçersiz istemci versiyonu

### 3. DOWNLOAD_REQUEST (İstemci → Sunucu)

Dosya indirme isteği.

```json
{
  "type": "DOWNLOAD_REQUEST",
  "payload": {
    "session_token": "hmac_signed_token",
    "fileid": "file_identifier",
    "chunk_size": 8192
  },
  "timestamp": 1640995200000,
  "nonce": "unique_nonce_string"
}
```

### 4. DOWNLOAD_CHUNK (Sunucu → İstemci)

Dosya parçası.

```json
{
  "type": "DOWNLOAD_CHUNK",
  "payload": {
    "fileid": "file_identifier",
    "chunk_index": 0,
    "total_chunks": 100,
    "data": "base64_encoded_encrypted_data",
    "checksum": "sha256_hash_of_chunk"
  },
  "timestamp": 1640995200000,
  "nonce": "server_generated_nonce"
}
```

### 5. DOWNLOAD_COMPLETE (Sunucu → İstemci)

İndirme tamamlandı.

```json
{
  "type": "DOWNLOAD_COMPLETE",
  "payload": {
    "fileid": "file_identifier",
    "file_checksum": "sha256_hash_of_complete_file",
    "file_size": 1048576
  },
  "timestamp": 1640995200000,
  "nonce": "server_generated_nonce"
}
```

### 6. HEARTBEAT (İstemci → Sunucu)

Bağlantı canlılık kontrolü.

```json
{
  "type": "HEARTBEAT",
  "payload": {
    "session_token": "hmac_signed_token"
  },
  "timestamp": 1640995200000,
  "nonce": "unique_nonce_string"
}
```

### 7. HEARTBEAT_RESPONSE (Sunucu → İstemci)

Heartbeat yanıtı.

```json
{
  "type": "HEARTBEAT_RESPONSE",
  "payload": {
    "status": "ok",
    "server_time": 1640995200000
  },
  "timestamp": 1640995200000,
  "nonce": "server_generated_nonce"
}
```

### 8. LOGOUT (İstemci → Sunucu)

Oturum kapatma.

```json
{
  "type": "LOGOUT",
  "payload": {
    "session_token": "hmac_signed_token"
  },
  "timestamp": 1640995200000,
  "nonce": "unique_nonce_string"
}
```

### 9. ERROR (Sunucu → İstemci)

Genel hata mesajı.

```json
{
  "type": "ERROR",
  "payload": {
    "error_code": "GEN_001",
    "message": "Hata açıklaması",
    "details": "Detaylı hata bilgisi"
  },
  "timestamp": 1640995200000,
  "nonce": "server_generated_nonce"
}
```

## Güvenlik Özellikleri

### 1. TLS Şifreleme
- Tüm iletişim TLS 1.3 ile şifrelenir
- Sunucu sertifikası doğrulanır
- Perfect Forward Secrecy (PFS) kullanılır

### 2. Token Güvenliği
- Session token'ları HMAC-SHA256 ile imzalanır
- Token'lar kısa ömürlüdür (300 saniye)
- Her token benzersiz nonce içerir

### 3. Replay Koruması
- Her mesaj benzersiz nonce içerir
- Timestamp kontrolü yapılır
- Nonce'lar tekrar kullanılamaz

### 4. Dosya Güvenliği
- Dosyalar AES-256 ile şifrelenir
- Her chunk'ın checksum'ı kontrol edilir
- İndirme yetkisi session token ile kontrol edilir

## Bağlantı Akışı

1. **TLS Bağlantısı**: İstemci sunucuya TLS bağlantısı kurar
2. **Kimlik Doğrulama**: AUTH_REQUEST gönderilir
3. **Session Oluşturma**: Başarılı auth sonrası session token alınır
4. **Heartbeat**: Düzenli aralıklarla bağlantı canlı tutulur
5. **Dosya İndirme**: Gerekirse dosya indirilir
6. **Oturum Kapatma**: LOGOUT ile bağlantı sonlandırılır

## Hata Yönetimi

- Tüm hatalar ERROR mesajı ile bildirilir
- Hata kodları standartlaştırılmıştır
- Kritik hatalar sonrası bağlantı kapatılır
- Loglama tüm hatalar için yapılır
