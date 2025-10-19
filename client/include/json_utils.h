#pragma once

#include <string>
#include <vector>
#include <map>
#include <any>

namespace JsonUtils {
    // JSON parse etme
    bool parse_json(const std::string& json_str, std::map<std::string, std::any>& result);
    
    // JSON oluşturma
    std::string create_json(const std::map<std::string, std::any>& data);
    
    // Mesaj oluşturma yardımcıları
    std::string create_auth_request(const std::string& username, const std::string& password_hash, 
                                   const std::string& hwid, const std::string& client_version, 
                                   const std::string& nonce);
    
    std::string create_download_request(const std::string& session_token, const std::string& fileid, 
                                       int chunk_size = 8192);
    
    std::string create_heartbeat(const std::string& session_token);
    
    std::string create_logout(const std::string& session_token);
    
    // Mesaj parse etme yardımcıları
    bool parse_auth_response(const std::string& json_str, bool& success, std::string& session_token, 
                            std::vector<std::string>& allowed_files, std::string& error_reason);
    
    bool parse_download_chunk(const std::string& json_str, std::string& fileid, int& chunk_index, 
                             int& total_chunks, std::string& data, std::string& checksum);
    
    bool parse_download_complete(const std::string& json_str, std::string& fileid, 
                                std::string& file_checksum, size_t& file_size);
    
    bool parse_heartbeat_response(const std::string& json_str, bool& success, uint64_t& server_time);
    
    bool parse_error(const std::string& json_str, std::string& error_code, std::string& message, 
                    std::string& details);
    
    // Yardımcı fonksiyonlar
    std::string escape_string(const std::string& str);
    std::string unescape_string(const std::string& str);
    std::string get_current_timestamp();
    std::string generate_nonce();
}
