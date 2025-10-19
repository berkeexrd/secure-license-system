#pragma once

#include <string>
#include <vector>
#include <windows.h>

namespace CryptoUtils {
    // SHA-256 hash hesaplama
    std::string sha256(const std::string& input);
    
    // HMAC-SHA256 hesaplama
    std::string hmac_sha256(const std::string& key, const std::string& data);
    
    // AES-256-GCM şifreleme
    std::vector<uint8_t> aes_encrypt(const std::vector<uint8_t>& data, const std::string& key, const std::string& iv);
    
    // AES-256-GCM şifre çözme
    std::vector<uint8_t> aes_decrypt(const std::vector<uint8_t>& encrypted_data, const std::string& key, const std::string& iv);
    
    // Base64 kodlama
    std::string base64_encode(const std::vector<uint8_t>& data);
    
    // Base64 çözme
    std::vector<uint8_t> base64_decode(const std::string& encoded);
    
    // Rastgele string üretme
    std::string generate_random_string(size_t length);
    
    // Rastgele nonce üretme
    std::string generate_nonce();
    
    // PBKDF2 key derivation
    std::string pbkdf2(const std::string& password, const std::string& salt, int iterations = 10000);
}
