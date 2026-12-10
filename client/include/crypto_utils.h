#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace sls {

class SecureBuffer {
public:
    SecureBuffer() = default;
    explicit SecureBuffer(size_t size) : data_(size, 0) {}
    explicit SecureBuffer(std::vector<uint8_t> data) : data_(std::move(data)) {}

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept : data_(std::move(other.data_)) {}
    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            clear();
            data_ = std::move(other.data_);
        }
        return *this;
    }

    ~SecureBuffer() { clear(); }

    void clear() noexcept {
        if (!data_.empty()) {
            OPENSSL_cleanse(data_.data(), data_.size());
            data_.clear();
        }
    }

    uint8_t* data() noexcept { return data_.data(); }
    const uint8_t* data() const noexcept { return data_.data(); }
    size_t size() const noexcept { return data_.size(); }
    bool empty() const noexcept { return data_.empty(); }
    void resize(size_t n) { data_.resize(n, 0); }

    std::vector<uint8_t>& raw() noexcept { return data_; }
    const std::vector<uint8_t>& raw() const noexcept { return data_; }

private:
    std::vector<uint8_t> data_;
};

class SecureString {
public:
    SecureString() = default;
    explicit SecureString(std::string value) : value_(std::move(value)) {}

    SecureString(const SecureString&) = delete;
    SecureString& operator=(const SecureString&) = delete;

    SecureString(SecureString&& other) noexcept : value_(std::move(other.value_)) {}
    SecureString& operator=(SecureString&& other) noexcept {
        if (this != &other) {
            clear();
            value_ = std::move(other.value_);
        }
        return *this;
    }

    ~SecureString() { clear(); }

    void clear() noexcept {
        if (!value_.empty()) {
            OPENSSL_cleanse(&value_[0], value_.size());
            value_.clear();
        }
    }

    const std::string& str() const noexcept { return value_; }
    std::string& mutableStr() noexcept { return value_; }
    bool empty() const noexcept { return value_.empty(); }
    size_t size() const noexcept { return value_.size(); }

private:
    std::string value_;
};

class Sha256Hasher {
public:
    Sha256Hasher();
    ~Sha256Hasher();

    Sha256Hasher(const Sha256Hasher&) = delete;
    Sha256Hasher& operator=(const Sha256Hasher&) = delete;

    bool update(const uint8_t* data, size_t len);
    bool update(const std::string& data);
    bool finalize(std::array<uint8_t, 32>& out);
    std::optional<std::string> finalizeHex();

private:
    EVP_MD_CTX* ctx_ = nullptr;
    bool ok_ = false;
    bool finalized_ = false;
};

struct AesGcmResult {
    std::vector<uint8_t> ciphertext;
    std::array<uint8_t, 12> iv{};
    std::array<uint8_t, 16> tag{};
};

struct Ed25519KeyPair {
    std::array<uint8_t, 32> publicKey{};
    SecureBuffer privateKey; // 32-byte raw seed
    std::string kid;
};

struct X25519KeyPair {
    std::array<uint8_t, 32> publicKey{};
    SecureBuffer privateKey; // 32-byte raw scalar
    std::string publicKeyB64Url;
};

struct ParsedLicenseKey {
    bool valid = false;
    std::string canonicalKey;
    std::string prefix;
    std::string body;
    std::string check;
    std::string keyPrefix;
    std::string keyLast4;
    std::string reason;
};

class Ed25519KeyRing {
public:
    // Loads public key(s) from a file path or inline string:
    // PEM SPKI, 64-hex, 43-char base64url, 44-char standard base64, or JWKS JSON.
    // Automatically skips JWKS keys with status == "revoked" and verifies RFC 7638 kid.
    bool loadFromSource(const std::string& pathOrInline, std::string& errorOut);

    // Directly adds a 32-byte raw Ed25519 public key indexed by its RFC 7638 kid.
    std::string addRawKey(const std::array<uint8_t, 32>& pub32);

    std::optional<std::array<uint8_t, 32>> resolve(const std::string& kid) const;
    size_t size() const noexcept { return keys_.size(); }
    bool empty() const noexcept { return keys_.empty(); }
    std::vector<std::string> kids() const;

private:
    bool loadFromStringContent(const std::string& content, std::string& errorOut);
    std::map<std::string, std::array<uint8_t, 32>> keys_;
};

// CSPRNG & constant-time utilities
std::optional<std::vector<uint8_t>> randomBytes(size_t len);
std::optional<std::string> randomBase64Url(size_t rawLen);
bool constantTimeEqual(const uint8_t* a, size_t aLen, const uint8_t* b, size_t bLen);
bool constantTimeEqual(const std::string& a, const std::string& b);

// Encodings (strict canonical round-trip validation)
std::string hexEncode(const uint8_t* data, size_t len);
std::string hexEncode(const std::vector<uint8_t>& data);
std::optional<std::vector<uint8_t>> hexDecodeStrict(const std::string& hex);

std::string base64Encode(const uint8_t* data, size_t len);
std::string base64Encode(const std::vector<uint8_t>& data);
std::optional<std::vector<uint8_t>> base64DecodeStrict(const std::string& b64);

std::string base64UrlEncode(const uint8_t* data, size_t len);
std::string base64UrlEncode(const std::vector<uint8_t>& data);
std::optional<std::vector<uint8_t>> base64UrlDecodeStrict(const std::string& b64url);

// Hashing & KDFs
std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);
std::array<uint8_t, 32> sha256(const std::string& data);
std::string sha256Hex(const uint8_t* data, size_t len);
std::string sha256Hex(const std::string& data);
std::string sha256Base64(const uint8_t* data, size_t len);
std::string sha256Base64Url(const uint8_t* data, size_t len);

std::optional<std::array<uint8_t, 32>> hmacSha256(
    const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen);
std::optional<std::string> hmacSha256Hex(const std::string& key, const std::string& data);

std::optional<SecureBuffer> pbkdf2HmacSha256(
    const uint8_t* password, size_t passwordLen,
    const uint8_t* salt, size_t saltLen,
    int iterations, size_t outLen);

std::optional<SecureBuffer> hkdfSha256(
    const uint8_t* ikm, size_t ikmLen,
    const uint8_t* salt, size_t saltLen,
    const uint8_t* info, size_t infoLen,
    size_t outLen);

// Ed25519 (RFC 8032 strict canonical S < L + RFC 7638 kid)
bool isCanonicalEd25519Signature(const uint8_t* sig, size_t sigLen);
std::string computeEd25519Kid(const std::array<uint8_t, 32>& rawPub32);
std::optional<Ed25519KeyPair> ed25519GenerateKeyPair();
std::optional<std::array<uint8_t, 64>> ed25519Sign(
    const uint8_t* msg, size_t msgLen, const uint8_t* rawPriv32);
bool ed25519Verify(
    const uint8_t* msg, size_t msgLen,
    const uint8_t* sig, size_t sigLen,
    const std::array<uint8_t, 32>& rawPub32);

// X25519 ECDH + Protocol v2 session key derivation
std::optional<X25519KeyPair> x25519GenerateKeyPair();
std::optional<SecureBuffer> x25519DeriveSharedSecret(
    const uint8_t* rawPriv32, const uint8_t* peerPub32);
std::optional<SecureBuffer> deriveV2SessionKey(
    const uint8_t* sharedSecret32,
    const uint8_t* serverNonceRaw, size_t serverNonceLen,
    const uint8_t* clientNonceRaw, size_t clientNonceLen);

// AES-256-GCM AEAD (96-bit IV, 128-bit tag)
std::optional<AesGcmResult> aes256GcmEncrypt(
    const uint8_t* plaintext, size_t plaintextLen,
    const uint8_t* key32,
    const uint8_t* iv12, // if nullptr, generates random 12-byte IV
    const uint8_t* aad, size_t aadLen);

std::optional<std::vector<uint8_t>> aes256GcmDecrypt(
    const uint8_t* ciphertext, size_t ciphertextLen,
    const uint8_t* key32,
    const uint8_t* iv12,
    const uint8_t* tag16,
    const uint8_t* aad, size_t aadLen);

// Crockford Base32 MOD-1021 license key parser & validator
std::string computeLicenseKeyCheck(const std::string& upperPrefix, const std::string& body25);
ParsedLicenseKey parseAndValidateLicenseKey(const std::string& input);

// Strict UTC ISO-8601 timestamp parser (`YYYY-MM-DDTHH:MM:SS[.fff]Z` -> epoch ms)
std::optional<int64_t> parseIso8601UtcToEpochMs(const std::string& iso) noexcept;

} // namespace sls
