#include "crypto_utils.h"
#include "json_utils.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fstream>
#include <sstream>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace sls {

namespace {

// Ed25519 subgroup order L in little-endian:
// L = 2^252 + 27742317777372353535851937790883648493
constexpr uint8_t kEd25519OrderL_LE[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

constexpr char kB64Table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr char kB64UrlTable[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr char kCrockfordAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
constexpr char kUnifiedAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZILOU";

std::string trimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        start++;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        end--;
    }
    return s.substr(start, end - start);
}

int decodeB64Char(char c, bool urlSafe) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (urlSafe) {
        if (c == '-') return 62;
        if (c == '_') return 63;
    } else {
        if (c == '+') return 62;
        if (c == '/') return 63;
    }
    return -1;
}

std::string encodeBase64Common(const uint8_t* data, size_t len, bool urlSafe, bool pad) {
    const char* table = urlSafe ? kB64UrlTable : kB64Table;
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back(table[(v >> 6) & 0x3F]);
        out.push_back(table[v & 0x3F]);
        i += 3;
    }
    const size_t rem = len - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        if (pad) {
            out.push_back('=');
            out.push_back('=');
        }
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(table[(v >> 18) & 0x3F]);
        out.push_back(table[(v >> 12) & 0x3F]);
        out.push_back(table[(v >> 6) & 0x3F]);
        if (pad) {
            out.push_back('=');
        }
    }
    return out;
}

std::optional<std::array<uint8_t, 32>> decodeEd25519PemPublicKey(const std::string& pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) {
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) {
        ERR_clear_error();
        return std::nullopt;
    }

    std::optional<std::array<uint8_t, 32>> result;
    if (EVP_PKEY_id(pkey) == EVP_PKEY_ED25519) {
        std::array<uint8_t, 32> raw{};
        size_t rawLen = raw.size();
        if (EVP_PKEY_get_raw_public_key(pkey, raw.data(), &rawLen) == 1 && rawLen == 32) {
            result = raw;
        }
    }
    EVP_PKEY_free(pkey);
    if (!result) {
        ERR_clear_error();
    }
    return result;
}

} // namespace

// ---------------------------------------------------------------------------
// Sha256Hasher
// ---------------------------------------------------------------------------

Sha256Hasher::Sha256Hasher() {
    ctx_ = EVP_MD_CTX_new();
    if (ctx_ && EVP_DigestInit_ex(ctx_, EVP_sha256(), nullptr) == 1) {
        ok_ = true;
    } else {
        ERR_clear_error();
    }
}

Sha256Hasher::~Sha256Hasher() {
    if (ctx_) {
        EVP_MD_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

bool Sha256Hasher::update(const uint8_t* data, size_t len) {
    if (!ok_ || finalized_ || !ctx_) return false;
    if (len == 0) return true;
    if (!data) return false;
    if (EVP_DigestUpdate(ctx_, data, len) != 1) {
        ERR_clear_error();
        ok_ = false;
        return false;
    }
    return true;
}

bool Sha256Hasher::update(const std::string& data) {
    return update(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

bool Sha256Hasher::finalize(std::array<uint8_t, 32>& out) {
    if (!ok_ || finalized_ || !ctx_) return false;
    unsigned int outLen = 0;
    if (EVP_DigestFinal_ex(ctx_, out.data(), &outLen) != 1 || outLen != 32) {
        ERR_clear_error();
        ok_ = false;
        return false;
    }
    finalized_ = true;
    return true;
}

std::optional<std::string> Sha256Hasher::finalizeHex() {
    std::array<uint8_t, 32> digest{};
    if (!finalize(digest)) return std::nullopt;
    return hexEncode(digest.data(), digest.size());
}

// ---------------------------------------------------------------------------
// CSPRNG & Constant-Time Helpers
// ---------------------------------------------------------------------------

std::optional<std::vector<uint8_t>> randomBytes(size_t len) {
    std::vector<uint8_t> out(len);
    if (len == 0) return out;
    if (RAND_bytes(out.data(), static_cast<int>(len)) != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> randomBase64Url(size_t rawLen) {
    auto bytes = randomBytes(rawLen);
    if (!bytes) return std::nullopt;
    return base64UrlEncode(*bytes);
}

bool constantTimeEqual(const uint8_t* a, size_t aLen, const uint8_t* b, size_t bLen) {
    if (aLen != bLen) return false;
    if (aLen == 0) return true;
    if (!a || !b) return false;
    return CRYPTO_memcmp(a, b, aLen) == 0;
}

bool constantTimeEqual(const std::string& a, const std::string& b) {
    return constantTimeEqual(
        reinterpret_cast<const uint8_t*>(a.data()), a.size(),
        reinterpret_cast<const uint8_t*>(b.data()), b.size());
}

// ---------------------------------------------------------------------------
// Strict Hex / Base64 / Base64Url Encodings
// ---------------------------------------------------------------------------

std::string hexEncode(const uint8_t* data, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0F]);
        out.push_back(kHex[data[i] & 0x0F]);
    }
    return out;
}

std::string hexEncode(const std::vector<uint8_t>& data) {
    return hexEncode(data.data(), data.size());
}

std::optional<std::vector<uint8_t>> hexDecodeStrict(const std::string& hex) {
    if (hex.size() % 2 != 0) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]);
        int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string base64Encode(const uint8_t* data, size_t len) {
    return encodeBase64Common(data, len, false, true);
}

std::string base64Encode(const std::vector<uint8_t>& data) {
    return base64Encode(data.data(), data.size());
}

std::optional<std::vector<uint8_t>> base64DecodeStrict(const std::string& b64) {
    if (b64.empty()) return std::vector<uint8_t>{};
    if (b64.size() % 4 != 0) return std::nullopt;

    size_t padCount = 0;
    if (b64[b64.size() - 1] == '=') padCount++;
    if (b64[b64.size() - 2] == '=') padCount++;

    std::vector<uint8_t> out;
    out.reserve((b64.size() / 4) * 3 - padCount);

    for (size_t i = 0; i < b64.size(); i += 4) {
        const bool isLast = (i + 4 == b64.size());
        int v0 = decodeB64Char(b64[i], false);
        int v1 = decodeB64Char(b64[i + 1], false);
        if (v0 < 0 || v1 < 0) return std::nullopt;

        if (isLast && padCount == 2) {
            if (b64[i + 2] != '=' || b64[i + 3] != '=') return std::nullopt;
            if ((v1 & 0x0F) != 0) return std::nullopt; // non-canonical trailing bits
            out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
        } else if (isLast && padCount == 1) {
            int v2 = decodeB64Char(b64[i + 2], false);
            if (v2 < 0 || b64[i + 3] != '=') return std::nullopt;
            if ((v2 & 0x03) != 0) return std::nullopt; // non-canonical trailing bits
            out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
            out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
        } else {
            int v2 = decodeB64Char(b64[i + 2], false);
            int v3 = decodeB64Char(b64[i + 3], false);
            if (v2 < 0 || v3 < 0) return std::nullopt;
            out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
            out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
            out.push_back(static_cast<uint8_t>(((v2 & 0x03) << 6) | v3));
        }
    }
    return out;
}

std::string base64UrlEncode(const uint8_t* data, size_t len) {
    return encodeBase64Common(data, len, true, false);
}

std::string base64UrlEncode(const std::vector<uint8_t>& data) {
    return base64UrlEncode(data.data(), data.size());
}

std::optional<std::vector<uint8_t>> base64UrlDecodeStrict(const std::string& b64url) {
    if (b64url.empty()) return std::vector<uint8_t>{};
    const size_t rem = b64url.size() % 4;
    if (rem == 1) return std::nullopt;

    std::vector<uint8_t> out;
    out.reserve((b64url.size() * 3) / 4);

    size_t i = 0;
    while (i + 4 <= b64url.size()) {
        int v0 = decodeB64Char(b64url[i], true);
        int v1 = decodeB64Char(b64url[i + 1], true);
        int v2 = decodeB64Char(b64url[i + 2], true);
        int v3 = decodeB64Char(b64url[i + 3], true);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
        out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
        out.push_back(static_cast<uint8_t>(((v2 & 0x03) << 6) | v3));
        i += 4;
    }

    if (rem == 2) {
        int v0 = decodeB64Char(b64url[i], true);
        int v1 = decodeB64Char(b64url[i + 1], true);
        if (v0 < 0 || v1 < 0 || (v1 & 0x0F) != 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
    } else if (rem == 3) {
        int v0 = decodeB64Char(b64url[i], true);
        int v1 = decodeB64Char(b64url[i + 1], true);
        int v2 = decodeB64Char(b64url[i + 2], true);
        if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 & 0x03) != 0) return std::nullopt;
        out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
        out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
    }

    return out;
}

// ---------------------------------------------------------------------------
// Hashing & KDFs
// ---------------------------------------------------------------------------

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    std::array<uint8_t, 32> out{};
    Sha256Hasher h;
    h.update(data, len);
    h.finalize(out);
    return out;
}

std::array<uint8_t, 32> sha256(const std::string& data) {
    return sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::string sha256Hex(const uint8_t* data, size_t len) {
    auto d = sha256(data, len);
    return hexEncode(d.data(), d.size());
}

std::string sha256Hex(const std::string& data) {
    return sha256Hex(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::string sha256Base64(const uint8_t* data, size_t len) {
    auto d = sha256(data, len);
    return base64Encode(d.data(), d.size());
}

std::string sha256Base64Url(const uint8_t* data, size_t len) {
    auto d = sha256(data, len);
    return base64UrlEncode(d.data(), d.size());
}

std::optional<std::array<uint8_t, 32>> hmacSha256(
    const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen) {
    std::array<uint8_t, 32> out{};
    unsigned int outLen = 0;
    uint8_t dummy = 0;
    const uint8_t* safeKey = key ? key : &dummy;
    const uint8_t* safeData = data ? data : &dummy;
    if (!HMAC(EVP_sha256(), safeKey, static_cast<int>(keyLen), safeData, dataLen, out.data(), &outLen) ||
        outLen != 32) {
        ERR_clear_error();
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> hmacSha256Hex(const std::string& key, const std::string& data) {
    auto mac = hmacSha256(
        reinterpret_cast<const uint8_t*>(key.data()), key.size(),
        reinterpret_cast<const uint8_t*>(data.data()), data.size());
    if (!mac) return std::nullopt;
    return hexEncode(mac->data(), mac->size());
}

std::optional<SecureBuffer> pbkdf2HmacSha256(
    const uint8_t* password, size_t passwordLen,
    const uint8_t* salt, size_t saltLen,
    int iterations, size_t outLen) {
    if (iterations <= 0 || outLen == 0) return std::nullopt;
    SecureBuffer out(outLen);
    uint8_t dummy = 0;
    const char* pwPtr = password ? reinterpret_cast<const char*>(password) : reinterpret_cast<const char*>(&dummy);
    const uint8_t* saltPtr = salt ? salt : &dummy;
    if (PKCS5_PBKDF2_HMAC(
            pwPtr, static_cast<int>(passwordLen),
            saltPtr, static_cast<int>(saltLen),
            iterations, EVP_sha256(),
            static_cast<int>(outLen), out.data()) != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    return out;
}

std::optional<SecureBuffer> hkdfSha256(
    const uint8_t* ikm, size_t ikmLen,
    const uint8_t* salt, size_t saltLen,
    const uint8_t* info, size_t infoLen,
    size_t outLen) {
    if (!ikm || ikmLen == 0 || outLen == 0) return std::nullopt;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) {
        ERR_clear_error();
        return std::nullopt;
    }

    SecureBuffer out(outLen);
    size_t derivedLen = outLen;
    bool ok = false;

    do {
        if (EVP_PKEY_derive_init(pctx) <= 0) break;
        if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) break;
        if (salt && saltLen > 0) {
            if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, static_cast<int>(saltLen)) <= 0) break;
        }
        if (EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, static_cast<int>(ikmLen)) <= 0) break;
        if (info && infoLen > 0) {
            if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, static_cast<int>(infoLen)) <= 0) break;
        }
        if (EVP_PKEY_derive(pctx, out.data(), &derivedLen) <= 0 || derivedLen != outLen) break;
        ok = true;
    } while (false);

    EVP_PKEY_CTX_free(pctx);
    if (!ok) {
        ERR_clear_error();
        return std::nullopt;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Ed25519
// ---------------------------------------------------------------------------

bool isCanonicalEd25519Signature(const uint8_t* sig, size_t sigLen) {
    if (!sig || sigLen != 64) return false;
    // Compare little-endian S = sig[32..63] strictly < L
    for (int i = 31; i >= 0; --i) {
        const uint8_t sByte = sig[32 + i];
        const uint8_t lByte = kEd25519OrderL_LE[i];
        if (sByte < lByte) return true;
        if (sByte > lByte) return false;
    }
    return false; // S == L is non-canonical
}

std::string computeEd25519Kid(const std::array<uint8_t, 32>& rawPub32) {
    const std::string x = base64UrlEncode(rawPub32.data(), rawPub32.size());
    const std::string thumbprintInput = "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + x + "\"}";
    return sha256Base64Url(
        reinterpret_cast<const uint8_t*>(thumbprintInput.data()), thumbprintInput.size());
}

std::optional<Ed25519KeyPair> ed25519GenerateKeyPair() {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!pctx) {
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_PKEY_CTX_free(pctx);

    Ed25519KeyPair kp;
    kp.privateKey.resize(32);
    size_t pubLen = 32;
    size_t privLen = 32;
    bool ok = (EVP_PKEY_get_raw_public_key(pkey, kp.publicKey.data(), &pubLen) == 1 && pubLen == 32 &&
               EVP_PKEY_get_raw_private_key(pkey, kp.privateKey.data(), &privLen) == 1 && privLen == 32);
    EVP_PKEY_free(pkey);
    if (!ok) {
        ERR_clear_error();
        return std::nullopt;
    }
    kp.kid = computeEd25519Kid(kp.publicKey);
    return kp;
}

std::optional<std::array<uint8_t, 64>> ed25519Sign(
    const uint8_t* msg, size_t msgLen, const uint8_t* rawPriv32) {
    if (!rawPriv32) return std::nullopt;
    EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, rawPriv32, 32);
    if (!pkey) {
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
    if (!mdCtx) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return std::nullopt;
    }

    std::array<uint8_t, 64> sig{};
    size_t sigLen = sig.size();
    uint8_t dummy = 0;
    const uint8_t* safeMsg = msg ? msg : &dummy;
    bool ok = (EVP_DigestSignInit(mdCtx, nullptr, nullptr, nullptr, pkey) == 1 &&
               EVP_DigestSign(mdCtx, sig.data(), &sigLen, safeMsg, msgLen) == 1 &&
               sigLen == 64);

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);
    if (!ok) {
        ERR_clear_error();
        return std::nullopt;
    }
    return sig;
}

bool ed25519Verify(
    const uint8_t* msg, size_t msgLen,
    const uint8_t* sig, size_t sigLen,
    const std::array<uint8_t, 32>& rawPub32) {
    if (!isCanonicalEd25519Signature(sig, sigLen)) {
        return false;
    }
    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, rawPub32.data(), 32);
    if (!pkey) {
        ERR_clear_error();
        return false;
    }
    EVP_MD_CTX* mdCtx = EVP_MD_CTX_new();
    if (!mdCtx) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return false;
    }

    uint8_t dummy = 0;
    const uint8_t* safeMsg = msg ? msg : &dummy;
    bool ok = (EVP_DigestVerifyInit(mdCtx, nullptr, nullptr, nullptr, pkey) == 1 &&
               EVP_DigestVerify(mdCtx, sig, sigLen, safeMsg, msgLen) == 1);

    EVP_MD_CTX_free(mdCtx);
    EVP_PKEY_free(pkey);
    if (!ok) {
        ERR_clear_error();
    }
    return ok;
}

// ---------------------------------------------------------------------------
// Ed25519KeyRing
// ---------------------------------------------------------------------------

std::string Ed25519KeyRing::addRawKey(const std::array<uint8_t, 32>& pub32) {
    const std::string kid = computeEd25519Kid(pub32);
    keys_[kid] = pub32;
    return kid;
}

std::optional<std::array<uint8_t, 32>> Ed25519KeyRing::resolve(const std::string& kid) const {
    auto it = keys_.find(kid);
    if (it == keys_.end()) return std::nullopt;
    return it->second;
}

std::vector<std::string> Ed25519KeyRing::kids() const {
    std::vector<std::string> out;
    out.reserve(keys_.size());
    for (const auto& kv : keys_) out.push_back(kv.first);
    return out;
}

bool Ed25519KeyRing::loadFromSource(const std::string& pathOrInline, std::string& errorOut) {
    const std::string trimmed = trimAscii(pathOrInline);
    if (trimmed.empty()) {
        errorOut = "Empty Ed25519 public key source";
        return false;
    }

    // Check if it looks like an existing file first
    if (trimmed.find('\n') == std::string::npos && trimmed.front() != '{') {
        std::ifstream ifs(trimmed, std::ios::binary);
        if (ifs.good()) {
            std::ostringstream oss;
            oss << ifs.rdbuf();
            return loadFromStringContent(oss.str(), errorOut);
        }
    }

    return loadFromStringContent(trimmed, errorOut);
}

bool Ed25519KeyRing::loadFromStringContent(const std::string& content, std::string& errorOut) {
    const std::string trimmed = trimAscii(content);
    if (trimmed.empty()) {
        errorOut = "Public key content is empty";
        return false;
    }

    // 1. PEM SPKI public key
    if (trimmed.find("-----BEGIN PUBLIC KEY-----") != std::string::npos) {
        auto raw = decodeEd25519PemPublicKey(trimmed);
        if (!raw) {
            errorOut = "Failed to parse Ed25519 PEM public key";
            return false;
        }
        addRawKey(*raw);
        return true;
    }

    // 2. JWKS JSON document: { "keys": [ ... ] }
    if (trimmed.front() == '{') {
        auto parsed = parseJsonStrict(trimmed);
        if (!parsed.ok || !parsed.value.isObject()) {
            errorOut = "Invalid JWKS JSON: " + parsed.error;
            return false;
        }
        const JsonValue* keysNode = parsed.value.get("keys");
        if (!keysNode || !keysNode->isArray()) {
            errorOut = "JWKS JSON missing 'keys' array";
            return false;
        }
        const int64_t nowEpochMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        size_t loaded = 0;
        for (const auto& entry : keysNode->arrayVal) {
            if (!entry.isObject()) continue;
            auto status = entry.getString("status");
            if (status && *status == "revoked") {
                continue; // Always skip revoked keys!
            }
            if (status && *status == "retiring") {
                const JsonValue* expNode = entry.get("expires_at");
                if (expNode && !expNode->isNull()) {
                    if (!expNode->isString()) {
                        continue; // Skip malformed retiring expires_at
                    }
                    auto expMs = parseIso8601UtcToEpochMs(expNode->stringVal);
                    if (!expMs || *expMs <= nowEpochMs) {
                        continue; // Skip expired or unparseable retiring keys
                    }
                }
            }
            auto kty = entry.getString("kty");
            auto crv = entry.getString("crv");
            auto x = entry.getString("x");
            if (!kty || *kty != "OKP" || !crv || *crv != "Ed25519" || !x) {
                continue;
            }
            auto decoded = base64UrlDecodeStrict(*x);
            if (!decoded || decoded->size() != 32) {
                errorOut = "Invalid JWK 'x' Ed25519 public key encoding";
                return false;
            }
            std::array<uint8_t, 32> raw{};
            std::memcpy(raw.data(), decoded->data(), 32);
            const std::string computedKid = computeEd25519Kid(raw);
            auto kidField = entry.getString("kid");
            if (kidField && *kidField != computedKid) {
                errorOut = "JWK kid does not match RFC 7638 thumbprint";
                return false;
            }
            keys_[computedKid] = raw;
            loaded++;
        }
        if (loaded == 0) {
            errorOut = "JWKS document contained no active/retiring Ed25519 keys";
            return false;
        }
        return true;
    }

    // 3. 64-char hex
    if (trimmed.size() == 64) {
        auto rawVec = hexDecodeStrict(trimmed);
        if (rawVec && rawVec->size() == 32) {
            std::array<uint8_t, 32> raw{};
            std::memcpy(raw.data(), rawVec->data(), 32);
            addRawKey(raw);
            return true;
        }
    }

    // 4. 43-char canonical base64url (or optional '=' padded base64url)
    {
        std::string noPad = trimmed;
        while (!noPad.empty() && noPad.back() == '=') noPad.pop_back();
        if (noPad.size() == 43) {
            auto rawVec = base64UrlDecodeStrict(noPad);
            if (rawVec && rawVec->size() == 32) {
                std::array<uint8_t, 32> raw{};
                std::memcpy(raw.data(), rawVec->data(), 32);
                addRawKey(raw);
                return true;
            }
        }
    }

    // 5. 44-char standard base64
    if (trimmed.size() == 44) {
        auto rawVec = base64DecodeStrict(trimmed);
        if (rawVec && rawVec->size() == 32) {
            std::array<uint8_t, 32> raw{};
            std::memcpy(raw.data(), rawVec->data(), 32);
            addRawKey(raw);
            return true;
        }
    }

    errorOut = "Unsupported Ed25519 public key format (expected PEM, JWKS JSON, 64-hex, 43-b64url, or 44-b64)";
    return false;
}

// ---------------------------------------------------------------------------
// X25519 & Protocol v2 Session Key
// ---------------------------------------------------------------------------

std::optional<X25519KeyPair> x25519GenerateKeyPair() {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!pctx) {
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_PKEY_CTX_free(pctx);

    X25519KeyPair kp;
    kp.privateKey.resize(32);
    size_t pubLen = 32;
    size_t privLen = 32;
    bool ok = (EVP_PKEY_get_raw_public_key(pkey, kp.publicKey.data(), &pubLen) == 1 && pubLen == 32 &&
               EVP_PKEY_get_raw_private_key(pkey, kp.privateKey.data(), &privLen) == 1 && privLen == 32);
    EVP_PKEY_free(pkey);
    if (!ok) {
        ERR_clear_error();
        return std::nullopt;
    }
    kp.publicKeyB64Url = base64UrlEncode(kp.publicKey.data(), kp.publicKey.size());
    return kp;
}

std::optional<SecureBuffer> x25519DeriveSharedSecret(
    const uint8_t* rawPriv32, const uint8_t* peerPub32) {
    if (!rawPriv32 || !peerPub32) return std::nullopt;
    EVP_PKEY* privKey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, rawPriv32, 32);
    if (!privKey) {
        ERR_clear_error();
        return std::nullopt;
    }
    EVP_PKEY* peerKey = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peerPub32, 32);
    if (!peerKey) {
        EVP_PKEY_free(privKey);
        ERR_clear_error();
        return std::nullopt;
    }

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(privKey, nullptr);
    SecureBuffer shared(32);
    size_t outLen = 32;
    bool ok = false;

    if (ctx) {
        if (EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, peerKey) == 1 &&
            EVP_PKEY_derive(ctx, shared.data(), &outLen) == 1 &&
            outLen == 32) {
            ok = true;
        }
        EVP_PKEY_CTX_free(ctx);
    }

    EVP_PKEY_free(peerKey);
    EVP_PKEY_free(privKey);

    if (!ok) {
        ERR_clear_error();
        return std::nullopt;
    }

    // Constant-time all-zero shared secret rejection (RFC 7748 low-order points)
    uint8_t acc = 0;
    for (size_t i = 0; i < shared.size(); ++i) {
        acc |= shared.data()[i];
    }
    if (acc == 0) {
        shared.clear();
        return std::nullopt;
    }
    return shared;
}

std::optional<SecureBuffer> deriveV2SessionKey(
    const uint8_t* sharedSecret32,
    const uint8_t* serverNonceRaw, size_t serverNonceLen,
    const uint8_t* clientNonceRaw, size_t clientNonceLen) {
    if (!sharedSecret32 || !serverNonceRaw || serverNonceLen < 16 ||
        !clientNonceRaw || clientNonceLen < 16) {
        return std::nullopt;
    }
    std::vector<uint8_t> salt;
    salt.reserve(serverNonceLen + clientNonceLen);
    salt.insert(salt.end(), serverNonceRaw, serverNonceRaw + serverNonceLen);
    salt.insert(salt.end(), clientNonceRaw, clientNonceRaw + clientNonceLen);

    static constexpr char kInfo[] = "sls-v2-session";
    auto key = hkdfSha256(
        sharedSecret32, 32,
        salt.data(), salt.size(),
        reinterpret_cast<const uint8_t*>(kInfo), sizeof(kInfo) - 1,
        32);
    OPENSSL_cleanse(salt.data(), salt.size());
    return key;
}

// ---------------------------------------------------------------------------
// AES-256-GCM
// ---------------------------------------------------------------------------

std::optional<AesGcmResult> aes256GcmEncrypt(
    const uint8_t* plaintext, size_t plaintextLen,
    const uint8_t* key32,
    const uint8_t* iv12,
    const uint8_t* aad, size_t aadLen) {
    if (!key32) return std::nullopt;
    AesGcmResult res;
    if (iv12) {
        std::memcpy(res.iv.data(), iv12, 12);
    } else {
        auto r = randomBytes(12);
        if (!r) return std::nullopt;
        std::memcpy(res.iv.data(), r->data(), 12);
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        ERR_clear_error();
        return std::nullopt;
    }

    bool ok = false;
    res.ciphertext.resize(plaintextLen);
    int outLen = 0;
    int finalLen = 0;
    uint8_t dummy = 0;

    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key32, res.iv.data()) != 1) break;
        if (aad && aadLen > 0) {
            int aadOut = 0;
            if (EVP_EncryptUpdate(ctx, nullptr, &aadOut, aad, static_cast<int>(aadLen)) != 1) break;
        }
        if (plaintextLen > 0) {
            const uint8_t* pt = plaintext ? plaintext : &dummy;
            if (EVP_EncryptUpdate(ctx, res.ciphertext.data(), &outLen, pt, static_cast<int>(plaintextLen)) != 1) break;
        }
        if (EVP_EncryptFinal_ex(ctx, res.ciphertext.data() + outLen, &finalLen) != 1) break;
        res.ciphertext.resize(static_cast<size_t>(outLen + finalLen));
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, res.tag.data()) != 1) break;
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        ERR_clear_error();
        return std::nullopt;
    }
    return res;
}

std::optional<std::vector<uint8_t>> aes256GcmDecrypt(
    const uint8_t* ciphertext, size_t ciphertextLen,
    const uint8_t* key32,
    const uint8_t* iv12,
    const uint8_t* tag16,
    const uint8_t* aad, size_t aadLen) {
    if (!key32 || !iv12 || !tag16) return std::nullopt;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        ERR_clear_error();
        return std::nullopt;
    }

    std::vector<uint8_t> plaintext(ciphertextLen);
    int outLen = 0;
    int finalLen = 0;
    uint8_t dummy = 0;
    bool ok = false;

    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key32, iv12) != 1) break;
        if (aad && aadLen > 0) {
            int aadOut = 0;
            if (EVP_DecryptUpdate(ctx, nullptr, &aadOut, aad, static_cast<int>(aadLen)) != 1) break;
        }
        if (ciphertextLen > 0) {
            const uint8_t* ct = ciphertext ? ciphertext : &dummy;
            if (EVP_DecryptUpdate(ctx, plaintext.data(), &outLen, ct, static_cast<int>(ciphertextLen)) != 1) break;
        }
        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_TAG, 16,
                const_cast<uint8_t*>(tag16)) != 1) {
            break;
        }
        if (EVP_DecryptFinal_ex(ctx, plaintext.data() + outLen, &finalLen) != 1) break;
        plaintext.resize(static_cast<size_t>(outLen + finalLen));
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        if (!plaintext.empty()) {
            OPENSSL_cleanse(plaintext.data(), plaintext.size());
        }
        ERR_clear_error();
        return std::nullopt;
    }
    return plaintext;
}

// ---------------------------------------------------------------------------
// Crockford Base32 MOD-1021 License Key Normalizer
// ---------------------------------------------------------------------------

std::string computeLicenseKeyCheck(const std::string& upperPrefix, const std::string& body25) {
    constexpr int kModPrime = 1021;
    constexpr int kPolyBase = 37;
    int acc = 1;
    const std::string combined = upperPrefix + body25;
    for (char c : combined) {
        const char* p = std::strchr(kUnifiedAlphabet, c);
        if (!p) return "";
        const int val = static_cast<int>(p - kUnifiedAlphabet);
        acc = (acc * kPolyBase + val) % kModPrime;
    }
    acc = (acc * kPolyBase) % kModPrime;
    std::string out(2, '0');
    out[0] = kCrockfordAlphabet[(acc >> 5) & 31];
    out[1] = kCrockfordAlphabet[acc & 31];
    return out;
}

ParsedLicenseKey parseAndValidateLicenseKey(const std::string& input) {
    ParsedLicenseKey res;
    std::string compact;
    compact.reserve(input.size());
    for (unsigned char uc : input) {
        if (std::isspace(uc) || uc == '-') continue;
        compact.push_back(static_cast<char>(std::toupper(uc)));
    }

    if (compact.size() < 29 || compact.size() > 33) {
        res.reason = "INVALID_LENGTH";
        return res;
    }

    const size_t prefixLen = compact.size() - 27;
    const std::string prefix = compact.substr(0, prefixLen);
    if (prefix.size() < 2 || prefix.size() > 6) {
        res.reason = "INVALID_PREFIX";
        return res;
    }
    for (unsigned char uc : prefix) {
        if (!((uc >= 'A' && uc <= 'Z') || (uc >= '0' && uc <= '9'))) {
            res.reason = "INVALID_PREFIX";
            return res;
        }
    }

    // Normalize I/L -> 1 and O -> 0 strictly on the 27-char suffix, never on prefix!
    const std::string rawSuffix = compact.substr(prefixLen);
    std::string normSuffix;
    normSuffix.reserve(27);
    for (char ch : rawSuffix) {
        if (ch == 'I' || ch == 'L') ch = '1';
        else if (ch == 'O') ch = '0';
        if (!std::strchr(kCrockfordAlphabet, ch)) {
            res.reason = "INVALID_CHARACTER";
            return res;
        }
        normSuffix.push_back(ch);
    }

    const std::string body = normSuffix.substr(0, 25);
    const std::string check = normSuffix.substr(25, 2);
    const std::string expectedCheck = computeLicenseKeyCheck(prefix, body);
    if (expectedCheck.size() != 2 || check != expectedCheck) {
        res.reason = "INVALID_CHECKSUM";
        return res;
    }

    res.valid = true;
    res.prefix = prefix;
    res.body = body;
    res.check = check;
    res.canonicalKey = prefix + "-" +
                       body.substr(0, 5) + "-" +
                       body.substr(5, 5) + "-" +
                       body.substr(10, 5) + "-" +
                       body.substr(15, 5) + "-" +
                       body.substr(20, 5) + "-" +
                       check;
    res.keyPrefix = prefix + "-" + body.substr(0, 5);
    res.keyLast4 = body.substr(23, 2) + check;
    return res;
}

namespace {

bool isLeapYearUtc(int year) noexcept {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

unsigned daysInMonthUtc(int year, unsigned month) noexcept {
    switch (month) {
        case 2: return isLeapYearUtc(year) ? 29u : 28u;
        case 4:
        case 6:
        case 9:
        case 11: return 30u;
        default: return 31u;
    }
}

int64_t daysFromCivilUtc(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2u) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2u ? static_cast<unsigned>(-3) : 9u)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool parseFixedDigitsUtc(const std::string& s, size_t offset, size_t count, int& out) noexcept {
    if (offset + count > s.size()) return false;
    int val = 0;
    for (size_t i = 0; i < count; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[offset + i]);
        if (c < '0' || c > '9') return false;
        val = val * 10 + static_cast<int>(c - '0');
    }
    out = val;
    return true;
}

} // namespace

std::optional<int64_t> parseIso8601UtcToEpochMs(const std::string& iso) noexcept {
    // Minimum: "YYYY-MM-DDTHH:MM:SSZ" (20 chars)
    if (iso.size() < 20) return std::nullopt;
    if (iso[4] != '-' || iso[7] != '-' || iso[10] != 'T' || iso[13] != ':' || iso[16] != ':') {
        return std::nullopt;
    }

    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!parseFixedDigitsUtc(iso, 0, 4, year) ||
        !parseFixedDigitsUtc(iso, 5, 2, month) ||
        !parseFixedDigitsUtc(iso, 8, 2, day) ||
        !parseFixedDigitsUtc(iso, 11, 2, hour) ||
        !parseFixedDigitsUtc(iso, 14, 2, minute) ||
        !parseFixedDigitsUtc(iso, 17, 2, second)) {
        return std::nullopt;
    }

    if (month < 1 || month > 12 ||
        day < 1 || static_cast<unsigned>(day) > daysInMonthUtc(year, static_cast<unsigned>(month)) ||
        hour < 0 || hour > 23 ||
        minute < 0 || minute > 59 ||
        second < 0 || second > 59) {
        return std::nullopt;
    }

    size_t pos = 19;
    int64_t millis = 0;
    if (pos < iso.size() && iso[pos] == '.') {
        ++pos;
        size_t fracStart = pos;
        int msScale = 100;
        while (pos < iso.size() && iso[pos] >= '0' && iso[pos] <= '9') {
            if (msScale > 0) {
                millis += static_cast<int64_t>(iso[pos] - '0') * msScale;
                msScale /= 10;
            }
            ++pos;
        }
        const size_t fracDigits = pos - fracStart;
        if (fracDigits == 0 || fracDigits > 9) {
            return std::nullopt;
        }
    }

    if (pos + 1 != iso.size() || iso[pos] != 'Z') {
        return std::nullopt;
    }

    const int64_t days = daysFromCivilUtc(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    const int64_t epochSec =
        days * 86400LL +
        static_cast<int64_t>(hour) * 3600LL +
        static_cast<int64_t>(minute) * 60LL +
        static_cast<int64_t>(second);
    return epochSec * 1000LL + millis;
}

} // namespace sls
