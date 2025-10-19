#include "../include/license_manager.h"
#include "../include/crypto_utils.h"
#include <windows.h>
#include <shlobj.h>
#include <fstream>
#include <sstream>
#include <filesystem>

#pragma comment(lib, "shell32.lib")

namespace LicenseManager {

LicenseFile::LicenseFile() {
    // ProgramData dizininde lisans dosyası oluştur
    char path[MAX_PATH];
    if (SHGetFolderPathA(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, path) == S_OK) {
        m_license_path = std::string(path) + "\\YourApp\\license.lock";
        
        // Dizin oluştur
        std::filesystem::create_directories(std::filesystem::path(m_license_path).parent_path());
    } else {
        m_license_path = "C:\\ProgramData\\YourApp\\license.lock";
    }
    
    // Şifreleme anahtarları (production'da güvenli şekilde saklayın)
    m_encryption_key = "your-encryption-key-change-in-production";
    m_hmac_key = "your-hmac-key-change-in-production";
}

LicenseFile::~LicenseFile() {
    // Cleanup
}

bool LicenseFile::save_license(const LicenseInfo& license_info) {
    try {
        // Lisans bilgilerini JSON formatında hazırla
        std::stringstream ss;
        ss << "{"
           << "\"session_token\":\"" << license_info.session_token << "\","
           << "\"issued_at\":" << std::chrono::duration_cast<std::chrono::milliseconds>(
                  license_info.issued_at.time_since_epoch()).count() << ","
           << "\"expires_at\":" << std::chrono::duration_cast<std::chrono::milliseconds>(
                  license_info.expires_at.time_since_epoch()).count() << ","
           << "\"server_time\":\"" << license_info.server_time << "\","
           << "\"allowed_files\":[";
        
        for (size_t i = 0; i < license_info.allowed_files.size(); i++) {
            if (i > 0) ss << ",";
            ss << "\"" << license_info.allowed_files[i] << "\"";
        }
        
        ss << "],"
           << "\"is_valid\":" << (license_info.is_valid ? "true" : "false")
           << "}";
        
        std::string json_data = ss.str();
        
        // HMAC hesapla
        std::string hmac = calculate_hmac(json_data);
        
        // JSON + HMAC'i birleştir
        std::string data_with_hmac = json_data + "|" + hmac;
        
        // Şifrele
        std::string encrypted_data = encrypt_license_data(data_with_hmac);
        
        // Dosyaya yaz
        return write_to_file(encrypted_data);
        
    } catch (const std::exception& e) {
        return false;
    }
}

bool LicenseFile::load_license(LicenseInfo& license_info) {
    try {
        std::string encrypted_data = read_from_file();
        if (encrypted_data.empty()) {
            return false;
        }
        
        // Şifreyi çöz
        std::string decrypted_data = decrypt_license_data(encrypted_data);
        
        // HMAC'i ayır
        size_t separator_pos = decrypted_data.find("|");
        if (separator_pos == std::string::npos) {
            return false;
        }
        
        std::string json_data = decrypted_data.substr(0, separator_pos);
        std::string hmac = decrypted_data.substr(separator_pos + 1);
        
        // HMAC doğrula
        if (!verify_hmac(json_data, hmac)) {
            return false;
        }
        
        // JSON parse et (basit implementation)
        // Production'da proper JSON parser kullanın
        size_t token_pos = json_data.find("\"session_token\":");
        if (token_pos != std::string::npos) {
            size_t token_start = json_data.find("\"", token_pos + 16) + 1;
            size_t token_end = json_data.find("\"", token_start);
            license_info.session_token = json_data.substr(token_start, token_end - token_start);
        }
        
        // Timestamp'leri parse et
        size_t issued_pos = json_data.find("\"issued_at\":");
        if (issued_pos != std::string::npos) {
            size_t issued_start = json_data.find(":", issued_pos) + 1;
            size_t issued_end = json_data.find(",", issued_start);
            std::string issued_str = json_data.substr(issued_start, issued_end - issued_start);
            uint64_t issued_ms = std::stoull(issued_str);
            license_info.issued_at = std::chrono::system_clock::time_point(
                std::chrono::milliseconds(issued_ms));
        }
        
        size_t expires_pos = json_data.find("\"expires_at\":");
        if (expires_pos != std::string::npos) {
            size_t expires_start = json_data.find(":", expires_pos) + 1;
            size_t expires_end = json_data.find(",", expires_start);
            std::string expires_str = json_data.substr(expires_start, expires_end - expires_start);
            uint64_t expires_ms = std::stoull(expires_str);
            license_info.expires_at = std::chrono::system_clock::time_point(
                std::chrono::milliseconds(expires_ms));
        }
        
        // Server time parse et
        size_t server_time_pos = json_data.find("\"server_time\":");
        if (server_time_pos != std::string::npos) {
            size_t server_time_start = json_data.find("\"", server_time_pos + 14) + 1;
            size_t server_time_end = json_data.find("\"", server_time_start);
            license_info.server_time = json_data.substr(server_time_start, 
                                                      server_time_end - server_time_start);
        }
        
        // Is valid parse et
        size_t valid_pos = json_data.find("\"is_valid\":");
        if (valid_pos != std::string::npos) {
            size_t valid_start = json_data.find(":", valid_pos) + 1;
            size_t valid_end = json_data.find("}", valid_start);
            std::string valid_str = json_data.substr(valid_start, valid_end - valid_start);
            license_info.is_valid = (valid_str.find("true") != std::string::npos);
        }
        
        return true;
        
    } catch (const std::exception& e) {
        return false;
    }
}

bool LicenseFile::delete_license() {
    try {
        return std::filesystem::remove(m_license_path);
    } catch (const std::exception& e) {
        return false;
    }
}

bool LicenseFile::exists() const {
    return std::filesystem::exists(m_license_path);
}

bool LicenseFile::validate_license() {
    LicenseInfo info;
    if (!load_license(info)) {
        return false;
    }
    
    auto now = std::chrono::system_clock::now();
    return info.is_valid && now < info.expires_at;
}

bool LicenseFile::is_license_expired() const {
    LicenseInfo info;
    if (!load_license(info)) {
        return true;
    }
    
    auto now = std::chrono::system_clock::now();
    return now >= info.expires_at;
}

bool LicenseFile::is_license_tampered() const {
    try {
        std::string encrypted_data = read_from_file();
        if (encrypted_data.empty()) {
            return true;
        }
        
        std::string decrypted_data = decrypt_license_data(encrypted_data);
        size_t separator_pos = decrypted_data.find("|");
        if (separator_pos == std::string::npos) {
            return true;
        }
        
        std::string json_data = decrypted_data.substr(0, separator_pos);
        std::string hmac = decrypted_data.substr(separator_pos + 1);
        
        return !verify_hmac(json_data, hmac);
        
    } catch (const std::exception& e) {
        return true;
    }
}

std::string LicenseFile::get_license_path() const {
    return m_license_path;
}

std::string LicenseFile::encrypt_license_data(const std::string& data) {
    std::vector<uint8_t> data_vec(data.begin(), data.end());
    std::vector<uint8_t> encrypted = CryptoUtils::aes_encrypt(data_vec, m_encryption_key, "iv12345678901234");
    return CryptoUtils::base64_encode(encrypted);
}

std::string LicenseFile::decrypt_license_data(const std::string& encrypted_data) {
    std::vector<uint8_t> encrypted = CryptoUtils::base64_decode(encrypted_data);
    std::vector<uint8_t> decrypted = CryptoUtils::aes_decrypt(encrypted, m_encryption_key, "iv12345678901234");
    return std::string(decrypted.begin(), decrypted.end());
}

bool LicenseFile::verify_hmac(const std::string& data, const std::string& signature) {
    std::string calculated_hmac = calculate_hmac(data);
    return calculated_hmac == signature;
}

std::string LicenseFile::calculate_hmac(const std::string& data) {
    return CryptoUtils::hmac_sha256(m_hmac_key, data);
}

bool LicenseFile::write_to_file(const std::string& data) {
    try {
        std::ofstream file(m_license_path, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        file.write(data.c_str(), data.length());
        file.close();
        
        // Dosya izinlerini kısıtla (sadece admin yazabilir)
        // Windows'ta dosya izinleri için ACL kullanın
        
        return true;
    } catch (const std::exception& e) {
        return false;
    }
}

std::string LicenseFile::read_from_file() {
    try {
        std::ifstream file(m_license_path, std::ios::binary);
        if (!file.is_open()) {
            return "";
        }
        
        std::stringstream buffer;
        buffer << file.rdbuf();
        file.close();
        
        return buffer.str();
    } catch (const std::exception& e) {
        return "";
    }
}

// AntiTamper implementation
AntiTamper::AntiTamper() : m_initialized(false) {
    m_global_atom_name = "YourApp_License_Protection_" + CryptoUtils::generate_random_string(16);
}

AntiTamper::~AntiTamper() {
    if (m_global_atom) {
        GlobalDeleteAtom(m_global_atom);
    }
}

bool AntiTamper::initialize() {
    if (m_initialized) {
        return true;
    }
    
    // Global atom oluştur
    if (!create_global_atom()) {
        return false;
    }
    
    m_initialized = true;
    return true;
}

bool AntiTamper::check_integrity() {
    if (!m_initialized) {
        return false;
    }
    
    // Tüm korumaları kontrol et
    if (!check_global_atom()) {
        return false;
    }
    
    if (is_running_in_vm()) {
        return false;
    }
    
    if (!verify_import_table()) {
        return false;
    }
    
    if (detect_process_hollowing()) {
        return false;
    }
    
    return true;
}

bool AntiTamper::create_global_atom() {
    m_global_atom = GlobalAddAtomA(m_global_atom_name.c_str());
    return m_global_atom != 0;
}

bool AntiTamper::check_global_atom() {
    ATOM atom = GlobalFindAtomA(m_global_atom_name.c_str());
    return atom == m_global_atom;
}

bool AntiTamper::is_running_in_vm() {
    // Basit VM detection
    // Production'da daha gelişmiş teknikler kullanın
    
    // VMware detection
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\ControlSet001\\Services\\VMTools", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    
    // VirtualBox detection
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\ControlSet001\\Services\\VBoxService", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    
    return false;
}

bool AntiTamper::verify_import_table() {
    // Basit import table verification
    // Production'da daha gelişmiş teknikler kullanın
    return true; // Placeholder
}

bool AntiTamper::detect_process_hollowing() {
    // Basit process hollowing detection
    // Production'da daha gelişmiş teknikler kullanın
    return false; // Placeholder
}

} // namespace LicenseManager
