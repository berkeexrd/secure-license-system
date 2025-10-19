#include "../include/json_utils.h"
#include "../include/crypto_utils.h"
#include <sstream>
#include <iomanip>
#include <ctime>
#include <chrono>

namespace JsonUtils {

std::string get_current_timestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()) % 1000;
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    ss << '.' << std::setfill('0') << std::setw(3) << ms.count();
    
    return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()).count());
}

std::string generate_nonce() {
    return CryptoUtils::generate_nonce();
}

std::string escape_string(const std::string& str) {
    std::string result;
    result.reserve(str.length() + 10);
    
    for (char c : str) {
        switch (c) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (c < 32) {
                    result += "\\u";
                    result += std::to_string(static_cast<int>(c));
                } else {
                    result += c;
                }
                break;
        }
    }
    
    return result;
}

std::string unescape_string(const std::string& str) {
    std::string result;
    result.reserve(str.length());
    
    for (size_t i = 0; i < str.length(); i++) {
        if (str[i] == '\\' && i + 1 < str.length()) {
            switch (str[i + 1]) {
                case '"': result += '"'; i++; break;
                case '\\': result += '\\'; i++; break;
                case 'b': result += '\b'; i++; break;
                case 'f': result += '\f'; i++; break;
                case 'n': result += '\n'; i++; break;
                case 'r': result += '\r'; i++; break;
                case 't': result += '\t'; i++; break;
                default: result += str[i]; break;
            }
        } else {
            result += str[i];
        }
    }
    
    return result;
}

std::string create_auth_request(const std::string& username, const std::string& password_hash, 
                               const std::string& hwid, const std::string& client_version, 
                               const std::string& nonce) {
    std::stringstream ss;
    ss << "{"
       << "\"type\":\"AUTH_REQUEST\","
       << "\"payload\":{"
       << "\"username\":\"" << escape_string(username) << "\","
       << "\"password_hash\":\"" << escape_string(password_hash) << "\","
       << "\"hwid\":\"" << escape_string(hwid) << "\","
       << "\"client_version\":\"" << escape_string(client_version) << "\","
       << "\"nonce\":\"" << escape_string(nonce) << "\""
       << "},"
       << "\"timestamp\":" << get_current_timestamp() << ","
       << "\"nonce\":\"" << escape_string(generate_nonce()) << "\""
       << "}";
    
    return ss.str();
}

std::string create_download_request(const std::string& session_token, const std::string& fileid, 
                                   int chunk_size) {
    std::stringstream ss;
    ss << "{"
       << "\"type\":\"DOWNLOAD_REQUEST\","
       << "\"payload\":{"
       << "\"session_token\":\"" << escape_string(session_token) << "\","
       << "\"fileid\":\"" << escape_string(fileid) << "\","
       << "\"chunk_size\":" << chunk_size
       << "},"
       << "\"timestamp\":" << get_current_timestamp() << ","
       << "\"nonce\":\"" << escape_string(generate_nonce()) << "\""
       << "}";
    
    return ss.str();
}

std::string create_heartbeat(const std::string& session_token) {
    std::stringstream ss;
    ss << "{"
       << "\"type\":\"HEARTBEAT\","
       << "\"payload\":{"
       << "\"session_token\":\"" << escape_string(session_token) << "\""
       << "},"
       << "\"timestamp\":" << get_current_timestamp() << ","
       << "\"nonce\":\"" << escape_string(generate_nonce()) << "\""
       << "}";
    
    return ss.str();
}

std::string create_logout(const std::string& session_token) {
    std::stringstream ss;
    ss << "{"
       << "\"type\":\"LOGOUT\","
       << "\"payload\":{"
       << "\"session_token\":\"" << escape_string(session_token) << "\""
       << "},"
       << "\"timestamp\":" << get_current_timestamp() << ","
       << "\"nonce\":\"" << escape_string(generate_nonce()) << "\""
       << "}";
    
    return ss.str();
}

// Basit JSON parse fonksiyonları (production'da proper JSON library kullanın)
bool parse_auth_response(const std::string& json_str, bool& success, std::string& session_token, 
                        std::vector<std::string>& allowed_files, std::string& error_reason) {
    // Basit string parsing - production'da proper JSON parser kullanın
    size_t status_pos = json_str.find("\"status\":");
    if (status_pos == std::string::npos) return false;
    
    size_t status_start = json_str.find("\"", status_pos + 9) + 1;
    size_t status_end = json_str.find("\"", status_start);
    std::string status = json_str.substr(status_start, status_end - status_start);
    
    success = (status == "ok");
    
    if (success) {
        // Session token parse et
        size_t token_pos = json_str.find("\"session_token\":");
        if (token_pos != std::string::npos) {
            size_t token_start = json_str.find("\"", token_pos + 16) + 1;
            size_t token_end = json_str.find("\"", token_start);
            session_token = json_str.substr(token_start, token_end - token_start);
        }
        
        // Allowed files parse et (basit implementation)
        // Production'da proper JSON array parsing yapın
    } else {
        // Error reason parse et
        size_t reason_pos = json_str.find("\"reason\":");
        if (reason_pos != std::string::npos) {
            size_t reason_start = json_str.find("\"", reason_pos + 9) + 1;
            size_t reason_end = json_str.find("\"", reason_start);
            error_reason = json_str.substr(reason_start, reason_end - reason_start);
        }
    }
    
    return true;
}

bool parse_download_chunk(const std::string& json_str, std::string& fileid, int& chunk_index, 
                         int& total_chunks, std::string& data, std::string& checksum) {
    // Basit parsing implementation
    // Production'da proper JSON parser kullanın
    return false; // Placeholder
}

bool parse_download_complete(const std::string& json_str, std::string& fileid, 
                            std::string& file_checksum, size_t& file_size) {
    // Basit parsing implementation
    // Production'da proper JSON parser kullanın
    return false; // Placeholder
}

bool parse_heartbeat_response(const std::string& json_str, bool& success, uint64_t& server_time) {
    // Basit parsing implementation
    // Production'da proper JSON parser kullanın
    return false; // Placeholder
}

bool parse_error(const std::string& json_str, std::string& error_code, std::string& message, 
                std::string& details) {
    // Basit parsing implementation
    // Production'da proper JSON parser kullanın
    return false; // Placeholder
}

} // namespace JsonUtils
