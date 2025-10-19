#pragma once

#include <string>
#include <chrono>
#include <memory>

namespace LicenseManager {
    // Lisans bilgileri
    struct LicenseInfo {
        std::string session_token;
        std::chrono::system_clock::time_point issued_at;
        std::chrono::system_clock::time_point expires_at;
        std::string server_time;
        std::vector<std::string> allowed_files;
        bool is_valid;
    };
    
    // Lisans dosyası yönetimi
    class LicenseFile {
    public:
        LicenseFile();
        ~LicenseFile();
        
        // Lisans dosyası işlemleri
        bool save_license(const LicenseInfo& license_info);
        bool load_license(LicenseInfo& license_info);
        bool delete_license();
        bool exists() const;
        
        // Lisans doğrulama
        bool validate_license();
        bool is_license_expired() const;
        bool is_license_tampered() const;
        
        // Dosya yolu
        std::string get_license_path() const;
        
    private:
        // Dosya şifreleme/çözme
        std::string encrypt_license_data(const std::string& data);
        std::string decrypt_license_data(const std::string& encrypted_data);
        
        // HMAC doğrulama
        bool verify_hmac(const std::string& data, const std::string& signature);
        std::string calculate_hmac(const std::string& data);
        
        // Dosya işlemleri
        bool write_to_file(const std::string& data);
        std::string read_from_file();
        
        std::string m_license_path;
        std::string m_encryption_key;
        std::string m_hmac_key;
    };
    
    // Anti-tamper koruması
    class AntiTamper {
    public:
        AntiTamper();
        ~AntiTamper();
        
        // Korumaları başlat
        bool initialize();
        
        // Korumaları kontrol et
        bool check_integrity();
        
        // Global atom koruması
        bool create_global_atom();
        bool check_global_atom();
        
        // VM detection
        bool is_running_in_vm();
        
        // Import table verification
        bool verify_import_table();
        
        // Process hollowing detection
        bool detect_process_hollowing();
        
    private:
        std::string m_global_atom_name;
        HANDLE m_global_atom;
        bool m_initialized;
    };
}
