#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "crypto_utils.h"
#include "hwid_utils.h"
#include "json_utils.h"

namespace sls {

enum class ExitCode : int {
    Ok = 0,
    GenericError = 1,
    UsageError = 2,
    TlsError = 3,
    PinMismatch = 4,
    SignatureInvalid = 5,
    AuthFailed = 6,
    SessionRevoked = 7,
    ChecksumMismatch = 8,
    ProtocolError = 9,
    ClockRollback = 10
};

struct TlsConnectOptions {
    std::string host = "127.0.0.1";
    uint16_t port = 8443;
    std::string caCertPath;        // Optional custom CA or pinned self-signed cert PEM path
    std::string pinSpkiSha256Hex;  // Optional 64-hex SHA-256 of peer SPKI DER
    int connectTimeoutMs = 10000;
    int ioTimeoutMs = 15000;
    int64_t clockSkewMs = 300000;
    bool tls13Only = false;
};

struct AuthRequestOptions {
    std::string product;
    std::optional<std::string> licenseKey;
    std::optional<std::string> username;
    std::optional<std::string> password; // Sent verbatim over TLS (NEVER pre-hashed or trimmed)
    std::string fingerprint;
    bool attachLocalComponents = false;  // True ONLY when --hwid was NOT explicitly overridden
    std::vector<HwidComponent> components;
    std::optional<std::string> clientVersion;
    std::optional<std::string> binarySha256;
    std::optional<std::string> machineName;
    std::optional<std::string> platform;
    std::optional<std::string> osInfo;
    std::optional<int64_t> cores;
    std::optional<int64_t> memoryBytes;
    std::optional<int64_t> diskBytes;
    bool isVm = false;
};

struct ServerFrame {
    std::string type;
    int64_t serverTime = 0;
    std::string nonce;
    std::string kid;
    JsonValue payload;
};

struct AuthResult {
    bool ok = false;
    ExitCode exitCode = ExitCode::GenericError;
    std::string code;
    std::string message;
    std::string leaseId;
    std::string leaseToken;
    std::string licenseId;
    std::string productId;
    std::string machineId;
    std::string expiresAt;
    int64_t heartbeatIntervalSeconds = 120;
    int64_t leaseTtlSeconds = 600;
    std::vector<std::string> entitlements;
    JsonValue variables;
    int64_t epoch = 0;
    bool sessionEncrypted = false;
};

struct VariableResult {
    bool ok = false;
    ExitCode exitCode = ExitCode::GenericError;
    std::string code;
    std::string message;
    bool encrypted = false;
    bool found = false;
    std::string key;
    JsonValue value;
    JsonValue variables;
};

struct DownloadResult {
    bool ok = false;
    ExitCode exitCode = ExitCode::GenericError;
    std::string code;
    std::string message;
    std::string fileid;
    std::string filename;
    std::string sha256;
    uint64_t totalBytes = 0;
    uint64_t totalChunks = 0;
    std::string outputPath;
};

struct HeartbeatResult {
    bool ok = false;
    ExitCode exitCode = ExitCode::GenericError;
    std::string code;
    std::string message;
    std::string expiresAt;
    bool resurrected = false;
    int64_t epoch = 0;
    JsonValue variables;
};

struct OfflineBorrowResult {
    bool ok = false;
    ExitCode exitCode = ExitCode::GenericError;
    std::string code;
    std::string message;
    std::string leaseId;
    std::string expiresAt;
    std::string borrowCertPem;
};

struct SimpleActionResult {
    bool ok = false;
    ExitCode exitCode = ExitCode::GenericError;
    std::string code;
    std::string message;
    JsonValue payload;
};

using RevocationCallback = std::function<void(const std::string& code, const std::string& reason)>;

class TlsSocketClient {
public:
    static constexpr uint32_t kMaxOutgoingFrameBytes = 65536;  // 64 KiB
    static constexpr uint32_t kMaxIncomingFrameBytes = 524288; // 512 KiB

    explicit TlsSocketClient(Ed25519KeyRing keyRing);
    ~TlsSocketClient();

    TlsSocketClient(const TlsSocketClient&) = delete;
    TlsSocketClient& operator=(const TlsSocketClient&) = delete;

    void setRevocationCallback(RevocationCallback cb);

    // Connects over TLS 1.3/1.2 (AEAD-only), enforces SPKI pin & CA verification,
    // and receives & Ed25519-verifies SERVER_HELLO.
    SimpleActionResult connect(const TlsConnectOptions& opts);

    // Performs X25519 + HKDF-SHA256 key exchange and authenticates via Protocol v2 AUTH_REQUEST.
    AuthResult authenticate(const AuthRequestOptions& opts);

    // Sends HEARTBEAT and verifies signed HEARTBEAT_RESPONSE.
    HeartbeatResult heartbeat(bool rotateToken = false, const std::string& clientVersion = "");

    // Fetches runtime variable(s) (optionally encrypted via session key).
    VariableResult getVariable(const std::string& key, bool encrypt = true);

    // Streams an encrypted vault artifact in O(1) RAM to `<outputPath>.tmp`,
    // decrypts each chunk with AES-256-GCM + AAD, verifies SHA-256 against both
    // DOWNLOAD_META and DOWNLOAD_COMPLETE, and atomically renames to `outputPath`.
    DownloadResult downloadFile(
        const std::string& fileid,
        const std::string& outputPath,
        uint32_t requestedChunkSize = 65536);

    // Requests an offline floating borrow lease certificate.
    OfflineBorrowResult borrowOfflineLease(
        int64_t durationSeconds,
        const std::string& alg = "base64+ed25519",
        const std::string& licenseKey = "",
        const std::string& fingerprint = "");

    // Deactivates current machine seat and closes session.
    SimpleActionResult deactivate(const std::string& reason = "");

    // Gracefully logs out and releases lease.
    SimpleActionResult logout();

    // Monitors the live TLS socket for `durationSeconds`, sending heartbeats if due
    // and reacting immediately (<50ms) to any pushed SESSION_REVOKED frame.
    SimpleActionResult waitAndMonitor(double durationSeconds);

    void close() noexcept;

    bool isConnected() const noexcept;
    bool isRevoked() const noexcept { return revoked_; }
    const std::string& revokedCode() const noexcept { return revokedCode_; }
    const std::string& revokedReason() const noexcept { return revokedReason_; }
    const std::string& negotiatedTlsProtocol() const noexcept { return negotiatedProtocol_; }
    const std::string& peerSpkiSha256Hex() const noexcept { return peerSpkiSha256Hex_; }

private:
    struct Impl;
    Impl* impl_ = nullptr;

    Ed25519KeyRing keyRing_;
    TlsConnectOptions opts_;
    RevocationCallback revocationCb_;

    std::vector<uint8_t> serverNonceRaw_;
    std::string serverNonceB64Url_;
    std::array<uint8_t, 32> serverX25519Pub_{};
    SecureBuffer sessionKey_;
    bool hasSessionKey_ = false;

    uint64_t seq_ = 0;
    int64_t lastSeenServerTimeMs_ = 0;
    std::string productId_;
    std::string leaseId_;
    int64_t heartbeatIntervalSec_ = 120;

    bool authenticated_ = false;
    bool revoked_ = false;
    std::string revokedCode_;
    std::string revokedReason_;
    std::string negotiatedProtocol_;
    std::string peerSpkiSha256Hex_;

    ExitCode sendClientFrame(
        const std::string& type,
        const JsonValue& payload,
        std::string& outNonceB64Url,
        std::vector<uint8_t>* outNonceRaw,
        uint64_t* outSeq,
        std::string& errOut,
        const std::string* preGeneratedNonceB64Url = nullptr);

    ExitCode receiveVerifiedServerFrame(
        const std::string& expectedNonce,
        bool allowServerHelloNonce,
        int timeoutMs,
        ServerFrame& outFrame,
        std::string& errOut);

    bool waitReadable(int timeoutMs, bool& timedOut, std::string& errOut);
    bool readExact(uint8_t* dst, size_t len, int timeoutMs, bool& timedOut, std::string& errOut);
    bool writeAll(const uint8_t* src, size_t len, int timeoutMs, std::string& errOut);
};

// Pure helper for testing SPKI SHA-256 hex format validation
bool isValidSha256Hex(const std::string& hex);

} // namespace sls
