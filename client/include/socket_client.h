#pragma once

#include <string>
#include <functional>
#include <memory>
#include <thread>
#include <atomic>
#include <queue>
#include <mutex>

// Forward declarations
struct SSL_CTX;
struct SSL;
struct sockaddr_in;

namespace SocketClient {
    // Mesaj tipleri
    enum class MessageType {
        AUTH_REQUEST,
        AUTH_RESPONSE,
        DOWNLOAD_REQUEST,
        DOWNLOAD_CHUNK,
        DOWNLOAD_COMPLETE,
        HEARTBEAT,
        HEARTBEAT_RESPONSE,
        LOGOUT,
        ERROR
    };
    
    // Mesaj yapısı
    struct Message {
        MessageType type;
        std::string payload;
        uint64_t timestamp;
        std::string nonce;
    };
    
    // İstemci durumu
    enum class ClientState {
        DISCONNECTED,
        CONNECTING,
        CONNECTED,
        AUTHENTICATING,
        AUTHENTICATED,
        DOWNLOADING,
        ERROR_STATE
    };
    
    // Callback fonksiyon tipleri
    using MessageCallback = std::function<void(const Message&)>;
    using StateCallback = std::function<void(ClientState)>;
    using ErrorCallback = std::function<void(const std::string&)>;
    
    class TLSClient {
    public:
        TLSClient();
        ~TLSClient();
        
        // Bağlantı yönetimi
        bool connect(const std::string& host, int port);
        void disconnect();
        bool is_connected() const;
        
        // Mesaj gönderme/alma
        bool send_message(const Message& message);
        void set_message_callback(MessageCallback callback);
        void set_state_callback(StateCallback callback);
        void set_error_callback(ErrorCallback callback);
        
        // Kimlik doğrulama
        bool authenticate(const std::string& username, const std::string& password);
        
        // Dosya indirme
        bool request_download(const std::string& fileid);
        void set_download_callback(std::function<void(const std::string&, const std::vector<uint8_t>&)> callback);
        
        // Heartbeat
        void start_heartbeat(int interval_seconds = 30);
        void stop_heartbeat();
        
        // Durum bilgisi
        ClientState get_state() const;
        std::string get_session_token() const;
        std::vector<std::string> get_allowed_files() const;
        
    private:
        // SSL/TLS yönetimi
        bool init_ssl();
        void cleanup_ssl();
        bool create_ssl_connection();
        
        // Socket yönetimi
        bool create_socket();
        void close_socket();
        
        // Mesaj işleme
        void message_loop();
        bool parse_message(const std::string& json_data, Message& message);
        std::string serialize_message(const Message& message);
        
        // Thread yönetimi
        void start_message_thread();
        void stop_message_thread();
        
        // Heartbeat yönetimi
        void heartbeat_loop();
        
        // Üye değişkenler
        std::string m_host;
        int m_port;
        int m_socket_fd;
        SSL_CTX* m_ssl_ctx;
        SSL* m_ssl;
        
        std::atomic<ClientState> m_state;
        std::string m_session_token;
        std::vector<std::string> m_allowed_files;
        
        // Threading
        std::unique_ptr<std::thread> m_message_thread;
        std::unique_ptr<std::thread> m_heartbeat_thread;
        std::atomic<bool> m_running;
        std::atomic<bool> m_heartbeat_running;
        
        // Callbacks
        MessageCallback m_message_callback;
        StateCallback m_state_callback;
        ErrorCallback m_error_callback;
        std::function<void(const std::string&, const std::vector<uint8_t>&)> m_download_callback;
        
        // Thread safety
        mutable std::mutex m_mutex;
        std::queue<Message> m_message_queue;
    };
}
