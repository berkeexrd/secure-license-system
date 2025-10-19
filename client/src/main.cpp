#include "../include/socket_client.h"
#include "../include/hwid_utils.h"
#include "../include/crypto_utils.h"
#include "../include/json_utils.h"
#include "../include/license_manager.h"
#include <iostream>
#include <string>
#include <thread>
#include <chrono>
#include <conio.h>

using namespace SocketClient;
using namespace HWIDUtils;
using namespace CryptoUtils;
using namespace JsonUtils;
using namespace LicenseManager;

class LicenseClient {
private:
    std::unique_ptr<TLSClient> m_client;
    std::unique_ptr<LicenseFile> m_license_file;
    std::unique_ptr<AntiTamper> m_anti_tamper;
    std::string m_username;
    std::string m_password;
    std::string m_hwid;
    bool m_running;
    
public:
    LicenseClient() : m_running(false) {
        m_client = std::make_unique<TLSClient>();
        m_license_file = std::make_unique<LicenseFile>();
        m_anti_tamper = std::make_unique<AntiTamper>();
        
        // HWID hesapla
        m_hwid = calculate_hwid();
        std::cout << "Donanım Kimliği: " << m_hwid << std::endl;
    }
    
    ~LicenseClient() {
        if (m_running) {
            stop();
        }
    }
    
    bool initialize() {
        std::cout << "Lisans istemcisi başlatılıyor..." << std::endl;
        
        // Anti-tamper korumasını başlat
        if (!m_anti_tamper->initialize()) {
            std::cout << "HATA: Anti-tamper koruması başlatılamadı!" << std::endl;
            return false;
        }
        
        // Korumaları kontrol et
        if (!m_anti_tamper->check_integrity()) {
            std::cout << "HATA: Güvenlik ihlali tespit edildi!" << std::endl;
            return false;
        }
        
        // Lisans dosyasını kontrol et
        if (m_license_file->exists()) {
            if (m_license_file->is_license_tampered()) {
                std::cout << "HATA: Lisans dosyası değiştirilmiş!" << std::endl;
                return false;
            }
            
            if (m_license_file->is_license_expired()) {
                std::cout << "UYARI: Lisans süresi dolmuş, yeniden doğrulama gerekli." << std::endl;
            } else if (m_license_file->validate_license()) {
                std::cout << "Yerel lisans geçerli, sunucuya bağlanılıyor..." << std::endl;
            }
        }
        
        return true;
    }
    
    bool connect_to_server(const std::string& host, int port) {
        std::cout << "Sunucuya bağlanılıyor: " << host << ":" << port << std::endl;
        
        // Callback'leri ayarla
        m_client->set_message_callback([this](const Message& msg) {
            handle_message(msg);
        });
        
        m_client->set_state_callback([this](ClientState state) {
            handle_state_change(state);
        });
        
        m_client->set_error_callback([this](const std::string& error) {
            std::cout << "HATA: " << error << std::endl;
        });
        
        if (!m_client->connect(host, port)) {
            std::cout << "HATA: Sunucuya bağlanılamadı!" << std::endl;
            return false;
        }
        
        return true;
    }
    
    bool authenticate(const std::string& username, const std::string& password) {
        m_username = username;
        m_password = password;
        
        std::cout << "Kimlik doğrulama yapılıyor..." << std::endl;
        
        // Parolayı hash'le
        std::string password_hash = sha256(password);
        
        // Kimlik doğrulama isteği gönder
        std::string nonce = generate_nonce();
        std::string auth_request = create_auth_request(username, password_hash, m_hwid, "1.0.0", nonce);
        
        Message msg;
        msg.type = MessageType::AUTH_REQUEST;
        msg.payload = auth_request;
        msg.timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        msg.nonce = generate_nonce();
        
        if (!m_client->send_message(msg)) {
            std::cout << "HATA: Kimlik doğrulama isteği gönderilemedi!" << std::endl;
            return false;
        }
        
        // Yanıt bekle (basit implementation)
        std::this_thread::sleep_for(std::chrono::seconds(5));
        
        return m_client->get_state() == ClientState::AUTHENTICATED;
    }
    
    void start() {
        m_running = true;
        std::cout << "İstemci çalışıyor... (Çıkmak için 'q' tuşuna basın)" << std::endl;
        
        // Heartbeat başlat
        m_client->start_heartbeat(30);
        
        // Ana döngü
        while (m_running) {
            // Anti-tamper kontrolü
            if (!m_anti_tamper->check_integrity()) {
                std::cout << "HATA: Güvenlik ihlali tespit edildi, uygulama kapatılıyor!" << std::endl;
                break;
            }
            
            // Klavye girişi kontrol et
            if (_kbhit()) {
                char key = _getch();
                if (key == 'q' || key == 'Q') {
                    break;
                } else if (key == 'd' || key == 'D') {
                    request_download();
                } else if (key == 's' || key == 'S') {
                    show_status();
                } else if (key == 'h' || key == 'H') {
                    show_help();
                }
            }
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    
    void stop() {
        m_running = false;
        
        if (m_client->is_connected()) {
            // Logout gönder
            std::string session_token = m_client->get_session_token();
            if (!session_token.empty()) {
                std::string logout_request = create_logout(session_token);
                Message msg;
                msg.type = MessageType::LOGOUT;
                msg.payload = logout_request;
                msg.timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                msg.nonce = generate_nonce();
                
                m_client->send_message(msg);
            }
            
            m_client->disconnect();
        }
        
        std::cout << "İstemci durduruldu." << std::endl;
    }
    
private:
    void handle_message(const Message& msg) {
        switch (msg.type) {
            case MessageType::AUTH_RESPONSE: {
                bool success;
                std::string session_token;
                std::vector<std::string> allowed_files;
                std::string error_reason;
                
                if (parse_auth_response(msg.payload, success, session_token, allowed_files, error_reason)) {
                    if (success) {
                        std::cout << "Kimlik doğrulama başarılı!" << std::endl;
                        std::cout << "Session Token: " << session_token.substr(0, 20) << "..." << std::endl;
                        std::cout << "İzin verilen dosyalar: " << allowed_files.size() << " adet" << std::endl;
                        
                        // Lisans bilgilerini kaydet
                        save_license_info(session_token, allowed_files);
                    } else {
                        std::cout << "Kimlik doğrulama başarısız: " << error_reason << std::endl;
                    }
                }
                break;
            }
            
            case MessageType::DOWNLOAD_CHUNK: {
                std::cout << "Dosya parçası alındı..." << std::endl;
                break;
            }
            
            case MessageType::DOWNLOAD_COMPLETE: {
                std::cout << "Dosya indirme tamamlandı!" << std::endl;
                break;
            }
            
            case MessageType::HEARTBEAT_RESPONSE: {
                // Heartbeat yanıtı alındı
                break;
            }
            
            case MessageType::ERROR: {
                std::cout << "Sunucu hatası alındı." << std::endl;
                break;
            }
            
            default:
                break;
        }
    }
    
    void handle_state_change(ClientState state) {
        switch (state) {
            case ClientState::CONNECTED:
                std::cout << "Sunucuya bağlandı." << std::endl;
                break;
            case ClientState::AUTHENTICATED:
                std::cout << "Kimlik doğrulandı." << std::endl;
                break;
            case ClientState::DISCONNECTED:
                std::cout << "Sunucu bağlantısı kesildi." << std::endl;
                break;
            case ClientState::ERROR_STATE:
                std::cout << "Hata durumu." << std::endl;
                break;
            default:
                break;
        }
    }
    
    void request_download() {
        std::string session_token = m_client->get_session_token();
        if (session_token.empty()) {
            std::cout << "HATA: Önce kimlik doğrulaması yapın!" << std::endl;
            return;
        }
        
        std::cout << "İndirilecek dosya ID'sini girin: ";
        std::string fileid;
        std::getline(std::cin, fileid);
        
        if (fileid.empty()) {
            return;
        }
        
        std::string download_request = create_download_request(session_token, fileid);
        Message msg;
        msg.type = MessageType::DOWNLOAD_REQUEST;
        msg.payload = download_request;
        msg.timestamp = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        msg.nonce = generate_nonce();
        
        if (m_client->send_message(msg)) {
            std::cout << "İndirme isteği gönderildi: " << fileid << std::endl;
        } else {
            std::cout << "HATA: İndirme isteği gönderilemedi!" << std::endl;
        }
    }
    
    void show_status() {
        std::cout << "\n=== İstemci Durumu ===" << std::endl;
        std::cout << "Bağlantı: " << (m_client->is_connected() ? "Aktif" : "Pasif") << std::endl;
        std::cout << "Durum: " << static_cast<int>(m_client->get_state()) << std::endl;
        std::cout << "HWID: " << m_hwid.substr(0, 16) << "..." << std::endl;
        
        if (m_license_file->exists()) {
            std::cout << "Lisans: " << (m_license_file->validate_license() ? "Geçerli" : "Geçersiz") << std::endl;
        } else {
            std::cout << "Lisans: Yok" << std::endl;
        }
        
        std::cout << "=====================\n" << std::endl;
    }
    
    void show_help() {
        std::cout << "\n=== Komutlar ===" << std::endl;
        std::cout << "q - Çıkış" << std::endl;
        std::cout << "d - Dosya indir" << std::endl;
        std::cout << "s - Durum göster" << std::endl;
        std::cout << "h - Bu yardım" << std::endl;
        std::cout << "================\n" << std::endl;
    }
    
    void save_license_info(const std::string& session_token, const std::vector<std::string>& allowed_files) {
        LicenseInfo info;
        info.session_token = session_token;
        info.issued_at = std::chrono::system_clock::now();
        info.expires_at = info.issued_at + std::chrono::seconds(300); // 5 dakika
        info.server_time = std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
            info.issued_at.time_since_epoch()).count());
        info.allowed_files = allowed_files;
        info.is_valid = true;
        
        if (m_license_file->save_license(info)) {
            std::cout << "Lisans bilgileri kaydedildi." << std::endl;
        } else {
            std::cout << "UYARI: Lisans bilgileri kaydedilemedi!" << std::endl;
        }
    }
};

int main() {
    std::cout << "=== Güvenli Yazılım Lisanslama İstemcisi ===" << std::endl;
    std::cout << "Versiyon: 1.0.0" << std::endl;
    std::cout << "===========================================" << std::endl;
    
    LicenseClient client;
    
    // İstemciyi başlat
    if (!client.initialize()) {
        std::cout << "HATA: İstemci başlatılamadı!" << std::endl;
        return 1;
    }
    
    // Sunucuya bağlan
    if (!client.connect_to_server("localhost", 8443)) {
        std::cout << "HATA: Sunucuya bağlanılamadı!" << std::endl;
        return 1;
    }
    
    // Kullanıcı bilgilerini al
    std::string username, password;
    std::cout << "Kullanıcı adı: ";
    std::getline(std::cin, username);
    std::cout << "Parola: ";
    std::getline(std::cin, password);
    
    // Kimlik doğrulama
    if (!client.authenticate(username, password)) {
        std::cout << "HATA: Kimlik doğrulama başarısız!" << std::endl;
        return 1;
    }
    
    // Ana döngüyü başlat
    client.start();
    
    // Temizlik
    client.stop();
    
    return 0;
}
