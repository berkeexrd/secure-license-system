#include "socket_client.h"
#include "license_manager.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <memory>
#include <sstream>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketFd = SOCKET;
constexpr SocketFd kInvalidSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
using SocketFd = int;
constexpr SocketFd kInvalidSocket = -1;
#endif

namespace sls {

namespace {

constexpr const char* kAeadTls12Ciphers =
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "!aNULL:!eNULL:!CBC:!RC4:!3DES:!MD5:!SHA1";

constexpr const char* kAeadTls13Ciphersuites =
    "TLS_AES_256_GCM_SHA384:"
    "TLS_CHACHA20_POLY1305_SHA256:"
    "TLS_AES_128_GCM_SHA256";

#ifdef _WIN32
struct WinsockInit {
    WinsockInit() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WinsockInit() { WSACleanup(); }
};
void ensureSocketsInitialized() {
    static WinsockInit init;
    (void)init;
}
void closeRawSocket(SocketFd fd) {
    if (fd != kInvalidSocket) closesocket(fd);
}
bool setNonBlocking(SocketFd fd, bool nb) {
    u_long mode = nb ? 1 : 0;
    return ioctlsocket(fd, FIONBIO, &mode) == 0;
}
#else
void ensureSocketsInitialized() {}
void closeRawSocket(SocketFd fd) {
    if (fd != kInvalidSocket) ::close(fd);
}
bool setNonBlocking(SocketFd fd, bool nb) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    if (nb) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) == 0;
}
#endif

bool isIpLiteral(const std::string& host) {
    struct in_addr addr4{};
    struct in6_addr addr6{};
    if (inet_pton(AF_INET, host.c_str(), &addr4) == 1) return true;
    if (inet_pton(AF_INET6, host.c_str(), &addr6) == 1) return true;
    return false;
}

std::string getOpenSslErrorString() {
    unsigned long err = ERR_get_error();
    if (err == 0) return "TLS error";
    char buf[256] = {};
    ERR_error_string_n(err, buf, sizeof(buf));
    while (ERR_get_error() != 0) {
        // Drain all remaining queued errors so zero stale errors linger
    }
    return std::string(buf);
}

std::optional<std::array<uint8_t, 32>> computeCertSpkiSha256(X509* cert) {
    if (!cert) return std::nullopt;
    X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert);
    if (!pubkey) return std::nullopt;
    int len = i2d_X509_PUBKEY(pubkey, nullptr);
    if (len <= 0) {
        ERR_clear_error();
        return std::nullopt;
    }
    std::vector<uint8_t> der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    if (i2d_X509_PUBKEY(pubkey, &p) != len) {
        ERR_clear_error();
        return std::nullopt;
    }
    return sha256(der.data(), der.size());
}

using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;

void cleanseString(std::string& s) noexcept {
    if (!s.empty()) {
        OPENSSL_cleanse(&s[0], s.size());
    }
}

void cleanseJsonValue(JsonValue& val) noexcept {
    switch (val.type) {
        case JsonValue::Type::String:
            cleanseString(val.stringVal);
            val.stringVal.clear();
            break;
        case JsonValue::Type::Array:
            for (auto& elem : val.arrayVal) {
                cleanseJsonValue(elem);
            }
            val.arrayVal.clear();
            break;
        case JsonValue::Type::Object:
            for (auto& kv : val.objectVal) {
                cleanseJsonValue(kv.second);
            }
            val.objectVal.clear();
            break;
        default:
            break;
    }
}

bool certsEqualDer(X509* a, X509* b) {
    if (!a || !b) return false;
    int lenA = i2d_X509(a, nullptr);
    int lenB = i2d_X509(b, nullptr);
    if (lenA <= 0 || lenB <= 0 || lenA != lenB) {
        ERR_clear_error();
        return false;
    }
    std::vector<uint8_t> derA(static_cast<size_t>(lenA));
    std::vector<uint8_t> derB(static_cast<size_t>(lenB));
    unsigned char* pA = derA.data();
    unsigned char* pB = derB.data();
    if (i2d_X509(a, &pA) != lenA || i2d_X509(b, &pB) != lenB) {
        ERR_clear_error();
        return false;
    }
    return CRYPTO_memcmp(derA.data(), derB.data(), derA.size()) == 0;
}

std::vector<X509Ptr> loadPemCertificatesFromFile(const std::string& path) {
    std::vector<X509Ptr> certs;
    BIO* bio = BIO_new_file(path.c_str(), "rb");
    if (!bio) {
        ERR_clear_error();
        return certs;
    }
    while (true) {
        X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        if (!cert) break;
        certs.emplace_back(cert, &X509_free);
    }
    ERR_clear_error();
    BIO_free(bio);
    return certs;
}

bool checkCertValidityAndHost(X509* cert, const std::string& host, std::string& errOut) {
    if (!cert) {
        errOut = "Missing peer certificate";
        return false;
    }
    if (X509_cmp_current_time(X509_get0_notBefore(cert)) >= 0) {
        errOut = "Peer certificate is not yet valid";
        return false;
    }
    if (X509_cmp_current_time(X509_get0_notAfter(cert)) <= 0) {
        errOut = "Peer certificate has expired";
        return false;
    }
    int hostMatch = 0;
    if (isIpLiteral(host)) {
        hostMatch = X509_check_ip_asc(cert, host.c_str(), 0);
    } else {
        hostMatch = X509_check_host(cert, host.c_str(), host.size(), 0, nullptr);
    }
    if (hostMatch != 1) {
        errOut = "Peer certificate hostname/SAN mismatch for '" + host + "'";
        return false;
    }
    return true;
}

struct CertVerifyContext {
    std::string host;
    bool hasPin = false;
    std::array<uint8_t, 32> expectedPin{};
    bool hasCustomCa = false;
    std::vector<X509Ptr> customCaCerts;

    bool pinMismatch = false;
    std::string observedSpkiHex;
    std::string verifyError;

    CertVerifyContext() = default;
    ~CertVerifyContext() = default;
    CertVerifyContext(const CertVerifyContext&) = delete;
    CertVerifyContext& operator=(const CertVerifyContext&) = delete;
    CertVerifyContext(CertVerifyContext&&) noexcept = default;
    CertVerifyContext& operator=(CertVerifyContext&&) noexcept = default;

    void reset() noexcept {
        host.clear();
        hasPin = false;
        expectedPin.fill(0);
        hasCustomCa = false;
        customCaCerts.clear();
        pinMismatch = false;
        observedSpkiHex.clear();
        verifyError.clear();
    }
};

int tlsCertVerifyCallback(X509_STORE_CTX* storeCtx, void* arg) {
    auto* vctx = static_cast<CertVerifyContext*>(arg);
    if (!vctx || !storeCtx) return 0;

    X509* peerLeaf = X509_STORE_CTX_get0_cert(storeCtx);
    if (!peerLeaf) {
        vctx->verifyError = "Server did not present an X.509 certificate";
        return 0;
    }

    auto spkiHash = computeCertSpkiSha256(peerLeaf);
    if (!spkiHash) {
        vctx->verifyError = "Failed to extract peer certificate SPKI";
        return 0;
    }
    vctx->observedSpkiHex = hexEncode(spkiHash->data(), spkiHash->size());

    // 1. Always check SPKI pin FIRST when configured so pin mismatch yields ExitCode::PinMismatch (4)
    if (vctx->hasPin) {
        if (!constantTimeEqual(spkiHash->data(), 32, vctx->expectedPin.data(), 32)) {
            vctx->pinMismatch = true;
            vctx->verifyError = "TLS SPKI SHA-256 pin mismatch";
            return 0;
        }
    }

    // 2. If custom CA/cert file provided, attempt standard chain verification first;
    //    if peer leaf is a self-signed CA:FALSE cert matching the provided file byte-for-byte
    //    (e.g. scripts/generate-certs.mjs), explicitly verify self-signature + validity + SAN/host!
    if (vctx->hasCustomCa) {
        if (X509_verify_cert(storeCtx) == 1) {
            return 1;
        }
        // Check exact DER byte equality against certificates loaded from --ca path (no SHA-1 X509_cmp)
        for (const X509Ptr& trusted : vctx->customCaCerts) {
            if (trusted && certsEqualDer(peerLeaf, trusted.get())) {
                EVP_PKEY* selfKey = X509_get0_pubkey(peerLeaf);
                if (!selfKey || X509_verify(peerLeaf, selfKey) != 1) {
                    ERR_clear_error();
                    vctx->verifyError = "Self-signed peer certificate signature invalid";
                    return 0;
                }
                if (!checkCertValidityAndHost(peerLeaf, vctx->host, vctx->verifyError)) {
                    ERR_clear_error();
                    return 0;
                }
                ERR_clear_error();
                return 1;
            }
        }
        int err = X509_STORE_CTX_get_error(storeCtx);
        vctx->verifyError = std::string("TLS certificate verification failed: ") +
                            X509_verify_cert_error_string(err);
        return 0;
    }

    // 3. If --pin-spki was provided without --ca: pin already matched; still enforce validity & SAN/host
    if (vctx->hasPin) {
        if (!checkCertValidityAndHost(peerLeaf, vctx->host, vctx->verifyError)) {
            return 0;
        }
        return 1;
    }

    // 4. Default strict system CA chain + hostname/IP verification
    if (X509_verify_cert(storeCtx) == 1) {
        return 1;
    }
    int err = X509_STORE_CTX_get_error(storeCtx);
    vctx->verifyError = std::string("TLS certificate verification failed: ") +
                        X509_verify_cert_error_string(err);
    return 0;
}

bool waitSocketEvent(SocketFd fd, bool wantRead, bool wantWrite, int timeoutMs, bool& timedOut) {
    timedOut = false;
#ifdef _WIN32
    fd_set rfds;
    fd_set wfds;
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    if (wantRead) FD_SET(fd, &rfds);
    if (wantWrite) FD_SET(fd, &wfds);
    struct timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    int r = select(0, wantRead ? &rfds : nullptr, wantWrite ? &wfds : nullptr, nullptr, &tv);
    if (r == 0) {
        timedOut = true;
        return false;
    }
    return r > 0;
#else
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = 0;
    if (wantRead) pfd.events |= POLLIN;
    if (wantWrite) pfd.events |= POLLOUT;
    while (true) {
        int r = ::poll(&pfd, 1, timeoutMs);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) {
            timedOut = true;
            return false;
        }
        return r > 0;
    }
#endif
}

SocketFd connectTcpWithTimeout(
    const std::string& host, uint16_t port, int timeoutMs, std::string& errOut) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* resList = nullptr;
    const std::string portStr = std::to_string(port);
    int gai = getaddrinfo(host.c_str(), portStr.c_str(), &hints, &resList);
    if (gai != 0 || !resList) {
        errOut = std::string("DNS resolution failed for ") + host + ": " + gai_strerror(gai);
        return kInvalidSocket;
    }

    SocketFd connectedFd = kInvalidSocket;
    for (struct addrinfo* ai = resList; ai != nullptr; ai = ai->ai_next) {
        SocketFd fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == kInvalidSocket) continue;

        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
        setNonBlocking(fd, true);

        int rc = ::connect(fd, ai->ai_addr, static_cast<socklen_t>(ai->ai_addrlen));
        if (rc == 0) {
            connectedFd = fd;
            break;
        }

#ifdef _WIN32
        int werr = WSAGetLastError();
        bool inProgress = (werr == WSAEWOULDBLOCK || werr == WSAEINPROGRESS);
#else
        bool inProgress = (errno == EINPROGRESS);
#endif
        if (inProgress) {
            bool timedOut = false;
            if (waitSocketEvent(fd, false, true, timeoutMs, timedOut)) {
                int soErr = 0;
                socklen_t soLen = sizeof(soErr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 &&
                    soErr == 0) {
                    connectedFd = fd;
                    break;
                }
            }
        }
        closeRawSocket(fd);
    }

    freeaddrinfo(resList);
    if (connectedFd == kInvalidSocket) {
        errOut = "Failed to establish TCP connection to " + host + ":" + portStr;
    }
    return connectedFd;
}

} // namespace

bool isValidSha256Hex(const std::string& hex) {
    if (hex.size() != 64) return false;
    for (char c : hex) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

struct TlsSocketClient::Impl {
    SocketFd fd = kInvalidSocket;
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    CertVerifyContext verifyCtx;
};

TlsSocketClient::TlsSocketClient(Ed25519KeyRing keyRing)
    : impl_(new Impl()), keyRing_(std::move(keyRing)) {
    ensureSocketsInitialized();
}

TlsSocketClient::~TlsSocketClient() {
    close();
    delete impl_;
    impl_ = nullptr;
}

void TlsSocketClient::setRevocationCallback(RevocationCallback cb) {
    revocationCb_ = std::move(cb);
}

bool TlsSocketClient::isConnected() const noexcept {
    return impl_ && impl_->ssl != nullptr && impl_->fd != kInvalidSocket;
}

void TlsSocketClient::close() noexcept {
    sessionKey_.clear();
    hasSessionKey_ = false;
    authenticated_ = false;
    if (!impl_) return;
    if (impl_->ssl) {
        ERR_clear_error();
        SSL_shutdown(impl_->ssl);
        ERR_clear_error();
        SSL_free(impl_->ssl);
        impl_->ssl = nullptr;
    }
    if (impl_->ctx) {
        SSL_CTX_free(impl_->ctx);
        impl_->ctx = nullptr;
    }
    if (impl_->fd != kInvalidSocket) {
        closeRawSocket(impl_->fd);
        impl_->fd = kInvalidSocket;
    }
    impl_->verifyCtx.reset();
}

SimpleActionResult TlsSocketClient::connect(const TlsConnectOptions& opts) {
    SimpleActionResult res;
    close();
    opts_ = opts;
    seq_ = 0;
    lastSeenServerTimeMs_ = 0;
    revoked_ = false;
    revokedCode_.clear();
    revokedReason_.clear();
    negotiatedProtocol_.clear();
    peerSpkiSha256Hex_.clear();

    if (keyRing_.empty()) {
        res.exitCode = ExitCode::UsageError;
        res.code = "NO_PUBLIC_KEY";
        res.message = "At least one Ed25519 public key is required";
        return res;
    }

    impl_->verifyCtx.reset();
    impl_->verifyCtx.host = opts.host;

    if (!opts.pinSpkiSha256Hex.empty()) {
        if (!isValidSha256Hex(opts.pinSpkiSha256Hex)) {
            res.exitCode = ExitCode::UsageError;
            res.code = "INVALID_PIN";
            res.message = "--pin-spki must be a 64-character SHA-256 hex digest";
            return res;
        }
        auto pinBytes = hexDecodeStrict(opts.pinSpkiSha256Hex);
        if (!pinBytes || pinBytes->size() != 32) {
            res.exitCode = ExitCode::UsageError;
            res.code = "INVALID_PIN";
            res.message = "Failed to decode --pin-spki hex digest";
            return res;
        }
        impl_->verifyCtx.hasPin = true;
        std::memcpy(impl_->verifyCtx.expectedPin.data(), pinBytes->data(), 32);
    }

    impl_->ctx = SSL_CTX_new(TLS_client_method());
    if (!impl_->ctx) {
        res.exitCode = ExitCode::TlsError;
        res.code = "TLS_INIT_FAILED";
        res.message = getOpenSslErrorString();
        return res;
    }

    SSL_CTX_set_min_proto_version(impl_->ctx, opts.tls13Only ? TLS1_3_VERSION : TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(impl_->ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(impl_->ctx, SSL_OP_NO_COMPRESSION);
    if (SSL_CTX_set_cipher_list(impl_->ctx, kAeadTls12Ciphers) != 1 ||
        SSL_CTX_set_ciphersuites(impl_->ctx, kAeadTls13Ciphersuites) != 1) {
        ERR_clear_error();
        res.exitCode = ExitCode::TlsError;
        res.code = "TLS_CIPHER_ERROR";
        res.message = "Failed to configure AEAD-only TLS cipher suites";
        close();
        return res;
    }

    if (!opts.caCertPath.empty()) {
        if (SSL_CTX_load_verify_locations(impl_->ctx, opts.caCertPath.c_str(), nullptr) != 1) {
            ERR_clear_error();
            res.exitCode = ExitCode::TlsError;
            res.code = "CA_LOAD_FAILED";
            res.message = "Failed to load CA certificate file: " + opts.caCertPath;
            close();
            return res;
        }
        impl_->verifyCtx.hasCustomCa = true;
        impl_->verifyCtx.customCaCerts = loadPemCertificatesFromFile(opts.caCertPath);
    } else if (!impl_->verifyCtx.hasPin) {
        if (SSL_CTX_set_default_verify_paths(impl_->ctx) != 1) {
            ERR_clear_error();
        }
    }

    SSL_CTX_set_verify(impl_->ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_cert_verify_callback(impl_->ctx, tlsCertVerifyCallback, &impl_->verifyCtx);

    std::string tcpErr;
    impl_->fd = connectTcpWithTimeout(opts.host, opts.port, opts.connectTimeoutMs, tcpErr);
    if (impl_->fd == kInvalidSocket) {
        res.exitCode = ExitCode::TlsError;
        res.code = "TCP_CONNECT_FAILED";
        res.message = tcpErr;
        close();
        return res;
    }

    impl_->ssl = SSL_new(impl_->ctx);
    if (!impl_->ssl) {
        res.exitCode = ExitCode::TlsError;
        res.code = "TLS_NEW_FAILED";
        res.message = getOpenSslErrorString();
        close();
        return res;
    }

    // Strict SNI: DNS hostnames ONLY, never IP literals (RFC 6066)
    if (!isIpLiteral(opts.host)) {
        SSL_set_tlsext_host_name(impl_->ssl, opts.host.c_str());
    }

    // Configure X509_VERIFY_PARAM hostname/IP check + partial chain (fail-closed)
    X509_VERIFY_PARAM* param = SSL_get0_param(impl_->ssl);
    if (!param || X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN) != 1) {
        ERR_clear_error();
        res.exitCode = ExitCode::TlsError;
        res.code = "TLS_VERIFY_PARAM_FAILED";
        res.message = "Failed to configure TLS certificate verification parameters";
        close();
        return res;
    }
    const int hostParamOk = isIpLiteral(opts.host)
        ? X509_VERIFY_PARAM_set1_ip_asc(param, opts.host.c_str())
        : X509_VERIFY_PARAM_set1_host(param, opts.host.c_str(), opts.host.size());
    if (hostParamOk != 1) {
        ERR_clear_error();
        res.exitCode = ExitCode::TlsError;
        res.code = "TLS_VERIFY_PARAM_FAILED";
        res.message = "Failed to set TLS peer hostname/IP verification target for '" + opts.host + "'";
        close();
        return res;
    }

    SSL_set_fd(impl_->ssl, static_cast<int>(impl_->fd));

    // Non-blocking TLS handshake with timeout
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(opts.connectTimeoutMs);
    while (true) {
        ERR_clear_error();
        int rc = SSL_connect(impl_->ssl);
        if (rc == 1) break;
        int sslErr = SSL_get_error(impl_->ssl, rc);
        if (sslErr == SSL_ERROR_WANT_READ || sslErr == SSL_ERROR_WANT_WRITE) {
            int remMs = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count());
            if (remMs <= 0) {
                ERR_clear_error();
                res.exitCode = ExitCode::TlsError;
                res.code = "TLS_HANDSHAKE_TIMEOUT";
                res.message = "TLS handshake timed out";
                if (impl_ && impl_->ssl) {
                    SSL_set_quiet_shutdown(impl_->ssl, 1);
                }
                close();
                return res;
            }
            bool timedOut = false;
            waitSocketEvent(
                impl_->fd, sslErr == SSL_ERROR_WANT_READ, sslErr == SSL_ERROR_WANT_WRITE,
                remMs, timedOut);
            continue;
        }
        if (impl_->verifyCtx.pinMismatch) {
            res.exitCode = ExitCode::PinMismatch;
            res.code = "PIN_MISMATCH";
            res.message = impl_->verifyCtx.verifyError;
        } else {
            res.exitCode = ExitCode::TlsError;
            res.code = "TLS_HANDSHAKE_FAILED";
            res.message = !impl_->verifyCtx.verifyError.empty()
                ? impl_->verifyCtx.verifyError
                : getOpenSslErrorString();
        }
        ERR_clear_error();
        if (impl_ && impl_->ssl) {
            SSL_set_quiet_shutdown(impl_->ssl, 1);
        }
        close();
        return res;
    }

    const char* proto = SSL_get_version(impl_->ssl);
    negotiatedProtocol_ = proto ? proto : "";
    peerSpkiSha256Hex_ = impl_->verifyCtx.observedSpkiHex;

    // Immediately read & Ed25519-verify SERVER_HELLO
    ServerFrame hello;
    std::string helloErr;
    ExitCode ec = receiveVerifiedServerFrame("", true, opts.ioTimeoutMs, hello, helloErr);
    if (ec != ExitCode::Ok) {
        res.exitCode = ec;
        res.code = (ec == ExitCode::SignatureInvalid) ? "SIGNATURE_INVALID"
                 : (ec == ExitCode::ClockRollback) ? "CLOCK_ROLLBACK"
                 : "PROTOCOL_ERROR";
        res.message = helloErr;
        close();
        return res;
    }

    if (hello.type != "SERVER_HELLO") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected SERVER_HELLO, got " + hello.type;
        close();
        return res;
    }

    auto protoVer = hello.payload.getInt64("protocol_version");
    auto sNonce = hello.payload.getString("server_nonce");
    auto sX25519 = hello.payload.getString("server_x25519_pub");
    if (!protoVer || *protoVer != 2 || !sNonce || !sX25519) {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "INVALID_SERVER_HELLO";
        res.message = "Malformed SERVER_HELLO payload";
        close();
        return res;
    }

    if (!constantTimeEqual(*sNonce, hello.nonce)) {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "NONCE_MISMATCH";
        res.message = "SERVER_HELLO frame nonce does not match payload server_nonce";
        close();
        return res;
    }

    auto sNonceRaw = base64UrlDecodeStrict(*sNonce);
    auto sX25519Raw = base64UrlDecodeStrict(*sX25519);
    if (!sNonceRaw || sNonceRaw->size() < 16 || sNonceRaw->size() > 64 ||
        !sX25519Raw || sX25519Raw->size() != 32) {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "INVALID_SERVER_HELLO";
        res.message = "Invalid SERVER_HELLO nonce or X25519 public key encoding";
        close();
        return res;
    }

    // Reject all-zero & RFC 7748 low-order server_x25519_pub immediately on connect()
    // before any caller can transmit AUTH_REQUEST credentials!
    auto probeKp = x25519GenerateKeyPair();
    if (!probeKp) {
        res.exitCode = ExitCode::GenericError;
        res.code = "KEYGEN_FAILED";
        res.message = "Failed to validate server X25519 public key";
        close();
        return res;
    }
    auto probeShared = x25519DeriveSharedSecret(probeKp->privateKey.data(), sX25519Raw->data());
    probeKp->privateKey.clear();
    if (!probeShared) {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "WEAK_SHARED_SECRET";
        res.message = "X25519 rejected low-order or all-zero server public key";
        close();
        return res;
    }
    probeShared->clear();

    serverNonceRaw_ = *sNonceRaw;
    serverNonceB64Url_ = *sNonce;
    std::memcpy(serverX25519Pub_.data(), sX25519Raw->data(), 32);

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "CONNECTED";
    res.message = "Connected and verified SERVER_HELLO";
    res.payload = hello.payload;
    return res;
}

bool TlsSocketClient::waitReadable(int timeoutMs, bool& timedOut, std::string& errOut) {
    timedOut = false;
    if (!isConnected()) {
        errOut = "Not connected";
        return false;
    }
    if (SSL_pending(impl_->ssl) > 0) {
        return true;
    }
    if (!waitSocketEvent(impl_->fd, true, false, timeoutMs, timedOut)) {
        if (!timedOut) errOut = "Socket poll error";
        return false;
    }
    return true;
}

bool TlsSocketClient::readExact(
    uint8_t* dst, size_t len, int timeoutMs, bool& timedOut, std::string& errOut) {
    timedOut = false;
    if (!isConnected()) {
        errOut = "Socket is not connected";
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    size_t offset = 0;
    while (offset < len) {
        ERR_clear_error();
        int n = SSL_read(impl_->ssl, dst + offset, static_cast<int>(len - offset));
        if (n > 0) {
            offset += static_cast<size_t>(n);
            continue;
        }
        int sslErr = SSL_get_error(impl_->ssl, n);
        if (sslErr == SSL_ERROR_WANT_READ || sslErr == SSL_ERROR_WANT_WRITE) {
            int remMs = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count());
            if (remMs <= 0) {
                ERR_clear_error();
                timedOut = true;
                errOut = "TLS read timed out";
                if (impl_ && impl_->ssl) {
                    SSL_set_quiet_shutdown(impl_->ssl, 1);
                }
                close();
                return false;
            }
            bool pollTo = false;
            if (!waitSocketEvent(
                    impl_->fd, sslErr == SSL_ERROR_WANT_READ, sslErr == SSL_ERROR_WANT_WRITE,
                    remMs, pollTo) && !pollTo) {
                ERR_clear_error();
                errOut = "TLS read poll failed";
                if (impl_ && impl_->ssl) {
                    SSL_set_quiet_shutdown(impl_->ssl, 1);
                }
                close();
                return false;
            }
            continue;
        }
        if (sslErr == SSL_ERROR_ZERO_RETURN || n == 0) {
            ERR_clear_error();
            errOut = "TLS connection closed by peer";
        } else {
            errOut = "TLS read failed: " + getOpenSslErrorString();
        }
        if (impl_ && impl_->ssl) {
            SSL_set_quiet_shutdown(impl_->ssl, 1);
        }
        close();
        return false;
    }
    return true;
}

bool TlsSocketClient::writeAll(
    const uint8_t* src, size_t len, int timeoutMs, std::string& errOut) {
    if (!isConnected()) {
        errOut = "Socket is not connected";
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    size_t offset = 0;
    while (offset < len) {
        ERR_clear_error();
        int n = SSL_write(impl_->ssl, src + offset, static_cast<int>(len - offset));
        if (n > 0) {
            offset += static_cast<size_t>(n);
            continue;
        }
        int sslErr = SSL_get_error(impl_->ssl, n);
        if (sslErr == SSL_ERROR_WANT_READ || sslErr == SSL_ERROR_WANT_WRITE) {
            int remMs = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count());
            if (remMs <= 0) {
                ERR_clear_error();
                errOut = "TLS write timed out";
                if (impl_ && impl_->ssl) {
                    SSL_set_quiet_shutdown(impl_->ssl, 1);
                }
                close();
                return false;
            }
            bool pollTo = false;
            if (!waitSocketEvent(
                    impl_->fd, sslErr == SSL_ERROR_WANT_READ, sslErr == SSL_ERROR_WANT_WRITE,
                    remMs, pollTo) && !pollTo) {
                ERR_clear_error();
                errOut = "TLS write poll failed";
                if (impl_ && impl_->ssl) {
                    SSL_set_quiet_shutdown(impl_->ssl, 1);
                }
                close();
                return false;
            }
            continue;
        }
        if (sslErr == SSL_ERROR_ZERO_RETURN || n == 0) {
            ERR_clear_error();
            errOut = "TLS connection closed by peer";
        } else {
            errOut = "TLS write failed: " + getOpenSslErrorString();
        }
        if (impl_ && impl_->ssl) {
            SSL_set_quiet_shutdown(impl_->ssl, 1);
        }
        close();
        return false;
    }
    return true;
}

ExitCode TlsSocketClient::sendClientFrame(
    const std::string& type,
    const JsonValue& payload,
    std::string& outNonceB64Url,
    std::vector<uint8_t>* outNonceRaw,
    uint64_t* outSeq,
    std::string& errOut,
    const std::string* preGeneratedNonceB64Url) {
    if (preGeneratedNonceB64Url != nullptr && !preGeneratedNonceB64Url->empty()) {
        outNonceB64Url = *preGeneratedNonceB64Url;
    } else {
        auto nonceRaw = randomBytes(32);
        if (!nonceRaw) {
            errOut = "CSPRNG failure generating frame nonce";
            return ExitCode::GenericError;
        }
        outNonceB64Url = base64UrlEncode(*nonceRaw);
        if (outNonceRaw) *outNonceRaw = *nonceRaw;
        OPENSSL_cleanse(nonceRaw->data(), nonceRaw->size());
    }

    seq_++;
    if (outSeq) *outSeq = seq_;

    JsonValue frame = JsonValue::makeObject();
    std::optional<std::string> jsonOpt;
    std::vector<uint8_t> wire;
    struct FrameCleanseGuard {
        JsonValue& frameRef;
        std::optional<std::string>& jsonRef;
        std::vector<uint8_t>& wireRef;
        ~FrameCleanseGuard() {
            cleanseJsonValue(frameRef);
            if (jsonRef.has_value()) {
                cleanseString(*jsonRef);
                jsonRef->clear();
            }
            if (!wireRef.empty()) {
                OPENSSL_cleanse(wireRef.data(), wireRef.size());
                wireRef.clear();
            }
        }
    } cleanseGuard{frame, jsonOpt, wire};

    frame.set("type", JsonValue::makeString(type));
    frame.set("seq", JsonValue::makeInt(static_cast<int64_t>(seq_)));
    frame.set("timestamp", JsonValue::makeInt(currentWallTimeMs()));
    frame.set("nonce", JsonValue::makeString(outNonceB64Url));
    frame.set("payload", payload.isObject() ? payload : JsonValue::makeObject());

    jsonOpt = serializeCanonicalJson(frame, &errOut);
    if (!jsonOpt) {
        return ExitCode::ProtocolError;
    }
    if (jsonOpt->empty() || jsonOpt->size() > kMaxOutgoingFrameBytes) {
        errOut = "Outgoing Protocol v2 frame exceeds 64 KiB cap";
        return ExitCode::ProtocolError;
    }

    const uint32_t bodyLen = static_cast<uint32_t>(jsonOpt->size());
    wire.resize(4 + bodyLen);
    wire[0] = static_cast<uint8_t>((bodyLen >> 24) & 0xFF);
    wire[1] = static_cast<uint8_t>((bodyLen >> 16) & 0xFF);
    wire[2] = static_cast<uint8_t>((bodyLen >> 8) & 0xFF);
    wire[3] = static_cast<uint8_t>(bodyLen & 0xFF);
    std::memcpy(wire.data() + 4, jsonOpt->data(), bodyLen);

    if (!writeAll(wire.data(), wire.size(), opts_.ioTimeoutMs, errOut)) {
        return ExitCode::TlsError;
    }
    return ExitCode::Ok;
}

ExitCode TlsSocketClient::receiveVerifiedServerFrame(
    const std::string& expectedNonce,
    bool allowServerHelloNonce,
    int timeoutMs,
    ServerFrame& outFrame,
    std::string& errOut) {
    uint8_t lenBuf[4] = {};
    bool timedOut = false;
    if (!readExact(lenBuf, 4, timeoutMs, timedOut, errOut)) {
        return timedOut ? ExitCode::ProtocolError : ExitCode::TlsError;
    }

    const uint32_t frameLen =
        (static_cast<uint32_t>(lenBuf[0]) << 24) |
        (static_cast<uint32_t>(lenBuf[1]) << 16) |
        (static_cast<uint32_t>(lenBuf[2]) << 8) |
        static_cast<uint32_t>(lenBuf[3]);

    if (frameLen == 0 || frameLen > kMaxIncomingFrameBytes) {
        errOut = "Invalid server frame length: " + std::to_string(frameLen);
        close();
        return ExitCode::ProtocolError;
    }

    std::string body(frameLen, '\0');
    if (!readExact(reinterpret_cast<uint8_t*>(&body[0]), frameLen, timeoutMs, timedOut, errOut)) {
        return timedOut ? ExitCode::ProtocolError : ExitCode::TlsError;
    }

    JsonParseOptions jopts;
    jopts.maxBytes = kMaxIncomingFrameBytes;
    jopts.maxDepth = 64;
    auto parsed = parseJsonStrict(body, jopts);
    if (!parsed.ok || !parsed.value.isObject()) {
        errOut = "Malformed JSON server frame: " + parsed.error;
        close();
        return ExitCode::ProtocolError;
    }

    const JsonValue& root = parsed.value;
    auto typeOpt = root.getString("type");
    auto serverTimeOpt = root.getInt64("server_time");
    auto nonceOpt = root.getString("nonce");
    auto kidOpt = root.getString("kid");
    auto sigOpt = root.getString("signature");
    const JsonValue* payloadPtr = root.get("payload");

    if (!typeOpt || !serverTimeOpt || !nonceOpt || !kidOpt || !sigOpt ||
        !payloadPtr || !payloadPtr->isObject()) {
        errOut = "Server frame missing required signed envelope fields";
        close();
        return ExitCode::ProtocolError;
    }

    // 1. Strict 64-byte base64 + RFC 8032 canonical S < L + Ed25519 verify
    auto sigBytes = base64DecodeStrict(*sigOpt);
    if (!sigBytes || sigBytes->size() != 64 ||
        !isCanonicalEd25519Signature(sigBytes->data(), sigBytes->size())) {
        errOut = "Malformed or non-canonical Ed25519 frame signature";
        close();
        return ExitCode::SignatureInvalid;
    }

    auto pubKey = keyRing_.resolve(*kidOpt);
    if (!pubKey) {
        errOut = "Unknown Ed25519 signing kid: " + *kidOpt;
        close();
        return ExitCode::SignatureInvalid;
    }

    JsonValue unsignedObj = JsonValue::makeObject();
    unsignedObj.set("type", JsonValue::makeString(*typeOpt));
    unsignedObj.set("server_time", JsonValue::makeInt(*serverTimeOpt));
    unsignedObj.set("nonce", JsonValue::makeString(*nonceOpt));
    unsignedObj.set("kid", JsonValue::makeString(*kidOpt));
    unsignedObj.set("payload", *payloadPtr);

    auto canonical = serializeCanonicalJson(unsignedObj, &errOut);
    if (!canonical) {
        close();
        return ExitCode::ProtocolError;
    }

    if (!ed25519Verify(
            reinterpret_cast<const uint8_t*>(canonical->data()), canonical->size(),
            sigBytes->data(), sigBytes->size(),
            *pubKey)) {
        errOut = "Ed25519 signature verification failed for server frame '" + *typeOpt + "'";
        close();
        return ExitCode::SignatureInvalid;
    }

    // 2. Clock skew & monotonic server_time rollback guard (overflow-free 64-bit bounds)
    const int64_t localNow = currentWallTimeMs();
    const int64_t skew = std::max<int64_t>(0, opts_.clockSkewMs);
    const int64_t minAllowed = (localNow > std::numeric_limits<int64_t>::min() + skew)
        ? (localNow - skew) : std::numeric_limits<int64_t>::min();
    const int64_t maxAllowed = (localNow < std::numeric_limits<int64_t>::max() - skew)
        ? (localNow + skew) : std::numeric_limits<int64_t>::max();
    if (*serverTimeOpt <= 0 || *serverTimeOpt < minAllowed || *serverTimeOpt > maxAllowed) {
        errOut = "Server frame timestamp outside clock skew window";
        close();
        return ExitCode::ClockRollback;
    }
    if (lastSeenServerTimeMs_ > 0 && *serverTimeOpt < lastSeenServerTimeMs_) {
        errOut = "Server timestamp moved backwards (rollback detected)";
        close();
        return ExitCode::ClockRollback;
    }
    lastSeenServerTimeMs_ = *serverTimeOpt;

    outFrame.type = *typeOpt;
    outFrame.serverTime = *serverTimeOpt;
    outFrame.nonce = *nonceOpt;
    outFrame.kid = *kidOpt;
    outFrame.payload = *payloadPtr;

    // 3. Async SESSION_REVOKED carries a server-generated nonce, not the client's nonce
    if (outFrame.type == "SESSION_REVOKED") {
        revoked_ = true;
        revokedCode_ = outFrame.payload.getString("code").value_or("SESSION_REVOKED");
        revokedReason_ = outFrame.payload.getString("reason").value_or("Session revoked by server");
        errOut = revokedReason_;
        // Tear down socket & cleanse sessionKey_ (noexcept, preserves revoked* & revocationCb_)
        // BEFORE snapshotting/invoking user callback so throwing or re-entrant callbacks
        // (including self-unregistering setRevocationCallback(nullptr)) can never leave a revoked
        // session open, key unzeroed, or trigger use-after-free on revocationCb_.
        close();
        const std::string cbCode = revokedCode_;
        const std::string cbReason = revokedReason_;
        const RevocationCallback cb = revocationCb_;
        if (cb) {
            cb(cbCode, cbReason);
        }
        return ExitCode::SessionRevoked;
    }

    // 4. Nonce verification for request-response frames
    if (!allowServerHelloNonce && !expectedNonce.empty()) {
        if (!constantTimeEqual(outFrame.nonce, expectedNonce)) {
            errOut = "Server frame nonce mismatch";
            close();
            return ExitCode::ProtocolError;
        }
    }

    return ExitCode::Ok;
}

AuthResult TlsSocketClient::authenticate(const AuthRequestOptions& opts) {
    AuthResult res;
    if (!isConnected()) {
        res.exitCode = ExitCode::TlsError;
        res.code = "NOT_CONNECTED";
        res.message = "TLS socket is not connected";
        return res;
    }

    const bool hasKeyCred = opts.licenseKey && !opts.licenseKey->empty();
    const bool hasUserCred = opts.username && opts.password;
    if (!hasKeyCred && !hasUserCred) {
        res.exitCode = ExitCode::UsageError;
        res.code = "MISSING_CREDENTIALS";
        res.message = "Either license_key or username+password is required";
        return res;
    }

    auto clientX25519 = x25519GenerateKeyPair();
    if (!clientX25519) {
        res.exitCode = ExitCode::GenericError;
        res.code = "KEYGEN_FAILED";
        res.message = "Failed to generate ephemeral X25519 key pair";
        return res;
    }

    // Derive X25519 shared secret & HKDF-SHA256 session key STRICTLY BEFORE transmitting AUTH_REQUEST
    // so plaintext credentials are NEVER written to the socket if server_x25519_pub is low-order!
    auto shared = x25519DeriveSharedSecret(clientX25519->privateKey.data(), serverX25519Pub_.data());
    clientX25519->privateKey.clear();
    if (!shared) {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "WEAK_SHARED_SECRET";
        res.message = "X25519 rejected low-order server public key";
        close();
        return res;
    }

    auto reqNonceRawOpt = randomBytes(32);
    if (!reqNonceRawOpt) {
        shared->clear();
        res.exitCode = ExitCode::GenericError;
        res.code = "CSPRNG_FAILED";
        res.message = "CSPRNG failure generating AUTH_REQUEST nonce";
        close();
        return res;
    }
    const std::string reqNoncePre = base64UrlEncode(*reqNonceRawOpt);

    auto derivedKey = deriveV2SessionKey(
        shared->data(),
        serverNonceRaw_.data(), serverNonceRaw_.size(),
        reqNonceRawOpt->data(), reqNonceRawOpt->size());
    shared->clear();
    OPENSSL_cleanse(reqNonceRawOpt->data(), reqNonceRawOpt->size());
    if (!derivedKey) {
        res.exitCode = ExitCode::GenericError;
        res.code = "HKDF_FAILED";
        res.message = "HKDF-SHA256 session key derivation failed";
        close();
        return res;
    }

    JsonValue payload = JsonValue::makeObject();
    struct PayloadCleanseGuard {
        JsonValue& ref;
        ~PayloadCleanseGuard() { cleanseJsonValue(ref); }
    } payloadGuard{payload};

    payload.set("product", JsonValue::makeString(opts.product));
    payload.set("fingerprint", JsonValue::makeString(opts.fingerprint));
    payload.set("client_x25519_pub", JsonValue::makeString(clientX25519->publicKeyB64Url));

    if (hasKeyCred) {
        payload.set("license_key", JsonValue::makeString(*opts.licenseKey));
    } else {
        payload.set("username", JsonValue::makeString(*opts.username));
        // Verbatim plaintext password over TLS 1.3 (never pre-hashed or trimmed!)
        payload.set("password", JsonValue::makeString(*opts.password));
    }

    if (opts.clientVersion && !opts.clientVersion->empty()) {
        payload.set("client_version", JsonValue::makeString(*opts.clientVersion));
    }
    if (opts.binarySha256 && !opts.binarySha256->empty()) {
        payload.set("binary_sha256", JsonValue::makeString(*opts.binarySha256));
    }
    payload.set("is_vm", JsonValue::makeBool(opts.isVm));
    if (opts.machineName && !opts.machineName->empty()) {
        payload.set("machine_name", JsonValue::makeString(*opts.machineName));
    }
    if (opts.platform && !opts.platform->empty()) {
        payload.set("platform", JsonValue::makeString(*opts.platform));
    }
    if (opts.osInfo && !opts.osInfo->empty()) {
        payload.set("os_info", JsonValue::makeString(*opts.osInfo));
    }
    if (opts.cores.has_value()) {
        payload.set("cores", JsonValue::makeInt(*opts.cores));
    }
    if (opts.memoryBytes.has_value()) {
        payload.set("memory_bytes", JsonValue::makeInt(*opts.memoryBytes));
    }
    if (opts.diskBytes.has_value()) {
        payload.set("disk_bytes", JsonValue::makeInt(*opts.diskBytes));
    }

    // Attach local hardware components ONLY when --hwid was NOT explicitly overridden
    if (opts.attachLocalComponents && !opts.components.empty()) {
        std::vector<JsonValue> arr;
        arr.reserve(opts.components.size());
        for (const auto& c : opts.components) {
            JsonValue item = JsonValue::makeObject();
            item.set("type", JsonValue::makeString(c.type));
            item.set("value", JsonValue::makeString(c.value));
            arr.push_back(std::move(item));
        }
        payload.set("components", JsonValue::makeArray(std::move(arr)));
    }

    std::string reqNonce;
    std::string err;
    ExitCode sendEc = sendClientFrame(
        "AUTH_REQUEST", payload, reqNonce, nullptr, nullptr, err, &reqNoncePre);
    // Immediately scrub plaintext credentials from transient payload heap memory
    cleanseJsonValue(payload);
    if (sendEc != ExitCode::Ok) {
        derivedKey->clear();
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    ServerFrame resp;
    ExitCode recvEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, resp, err);
    if (recvEc != ExitCode::Ok) {
        derivedKey->clear();
        res.exitCode = recvEc;
        res.code = (recvEc == ExitCode::SessionRevoked) ? revokedCode_
                 : (recvEc == ExitCode::SignatureInvalid) ? "SIGNATURE_INVALID"
                 : (recvEc == ExitCode::ClockRollback) ? "CLOCK_ROLLBACK"
                 : "PROTOCOL_ERROR";
        res.message = err;
        return res;
    }

    if (resp.type == "ERROR") {
        derivedKey->clear();
        res.exitCode = ExitCode::AuthFailed;
        res.code = resp.payload.getString("code").value_or("AUTH_ERROR");
        res.message = resp.payload.getString("message").value_or("Authentication error");
        return res;
    }

    if (resp.type != "AUTH_RESPONSE") {
        derivedKey->clear();
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected AUTH_RESPONSE, got " + resp.type;
        close();
        return res;
    }

    bool valid = resp.payload.getBool("valid").value_or(false);
    res.code = resp.payload.getString("code").value_or(valid ? "VALID" : "AUTH_FAILED");
    res.message = resp.payload.getString("message").value_or("");

    if (!valid) {
        derivedKey->clear();
        res.exitCode = (res.code == "CHECKSUM_MISMATCH") ? ExitCode::ChecksumMismatch : ExitCode::AuthFailed;
        return res;
    }

    sessionKey_ = std::move(*derivedKey);
    hasSessionKey_ = true;
    authenticated_ = true;

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.leaseId = resp.payload.getString("lease_id").value_or("");
    res.leaseToken = resp.payload.getString("lease_token").value_or("");
    res.licenseId = resp.payload.getString("license_id").value_or("");
    res.productId = resp.payload.getString("product_id").value_or("");
    res.machineId = resp.payload.getString("machine_id").value_or("");
    res.expiresAt = resp.payload.getString("expires_at").value_or("");
    res.heartbeatIntervalSeconds = resp.payload.getInt64("heartbeat_interval_seconds").value_or(120);
    res.leaseTtlSeconds = resp.payload.getInt64("lease_ttl_seconds").value_or(600);
    res.epoch = resp.payload.getInt64("epoch").value_or(0);
    res.sessionEncrypted = resp.payload.getBool("session_encrypted").value_or(false);
    if (const JsonValue* ent = resp.payload.get("entitlements"); ent && ent->isArray()) {
        for (const auto& item : ent->arrayVal) {
            if (item.isString()) res.entitlements.push_back(item.stringVal);
        }
    }
    if (const JsonValue* vars = resp.payload.get("variables"); vars) {
        res.variables = *vars;
    } else {
        res.variables = JsonValue::makeObject();
    }

    productId_ = res.productId;
    leaseId_ = res.leaseId;
    heartbeatIntervalSec_ = std::max<int64_t>(5, res.heartbeatIntervalSeconds);
    return res;
}

HeartbeatResult TlsSocketClient::heartbeat(bool rotateToken, const std::string& clientVersion) {
    HeartbeatResult res;
    if (!authenticated_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Session is not authenticated";
        return res;
    }

    JsonValue payload = JsonValue::makeObject();
    payload.set("rotate_token", JsonValue::makeBool(rotateToken));
    if (!clientVersion.empty()) {
        payload.set("client_version", JsonValue::makeString(clientVersion));
    }

    std::string reqNonce;
    std::string err;
    ExitCode sendEc = sendClientFrame("HEARTBEAT", payload, reqNonce, nullptr, nullptr, err);
    if (sendEc != ExitCode::Ok) {
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    ServerFrame resp;
    ExitCode recvEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, resp, err);
    if (recvEc != ExitCode::Ok) {
        res.exitCode = recvEc;
        res.code = (recvEc == ExitCode::SessionRevoked) ? revokedCode_ : "HEARTBEAT_ERROR";
        res.message = err;
        return res;
    }

    if (resp.type == "ERROR") {
        res.exitCode = ExitCode::AuthFailed;
        res.code = resp.payload.getString("code").value_or("HEARTBEAT_ERROR");
        res.message = resp.payload.getString("message").value_or("Heartbeat failed");
        return res;
    }

    if (resp.type != "HEARTBEAT_RESPONSE") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected HEARTBEAT_RESPONSE, got " + resp.type;
        close();
        return res;
    }

    bool valid = resp.payload.getBool("valid").value_or(false);
    res.code = resp.payload.getString("code").value_or(valid ? "VALID" : "HEARTBEAT_FAILED");
    res.message = resp.payload.getString("message").value_or("");
    if (!valid) {
        res.exitCode = ExitCode::SessionRevoked;
        revoked_ = true;
        revokedCode_ = res.code;
        revokedReason_ = res.message.empty() ? "Session revoked by server" : res.message;
        if (res.message.empty()) {
            res.message = revokedReason_;
        }
        close();
        const std::string cbCode = revokedCode_;
        const std::string cbReason = revokedReason_;
        const RevocationCallback cb = revocationCb_;
        if (cb) {
            cb(cbCode, cbReason);
        }
        return res;
    }

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.expiresAt = resp.payload.getString("expires_at").value_or("");
    res.resurrected = resp.payload.getBool("resurrected").value_or(false);
    res.epoch = resp.payload.getInt64("epoch").value_or(0);
    if (const JsonValue* vars = resp.payload.get("variables"); vars) {
        res.variables = *vars;
    } else {
        res.variables = JsonValue::makeObject();
    }
    return res;
}

VariableResult TlsSocketClient::getVariable(const std::string& key, bool encrypt) {
    VariableResult res;
    res.key = key;
    if (!authenticated_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Session is not authenticated";
        return res;
    }

    JsonValue payload = JsonValue::makeObject();
    if (!key.empty()) {
        payload.set("key", JsonValue::makeString(key));
    }
    const bool useEncrypt = encrypt && hasSessionKey_;
    payload.set("encrypt", JsonValue::makeBool(useEncrypt));

    std::string reqNonce;
    uint64_t reqSeq = 0;
    std::string err;
    ExitCode sendEc = sendClientFrame("GET_VARIABLE", payload, reqNonce, nullptr, &reqSeq, err);
    if (sendEc != ExitCode::Ok) {
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    ServerFrame resp;
    ExitCode recvEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, resp, err);
    if (recvEc != ExitCode::Ok) {
        res.exitCode = recvEc;
        res.code = (recvEc == ExitCode::SessionRevoked) ? revokedCode_ : "VARIABLE_ERROR";
        res.message = err;
        return res;
    }

    if (resp.type == "ERROR") {
        res.exitCode = ExitCode::AuthFailed;
        res.code = resp.payload.getString("code").value_or("VARIABLE_ERROR");
        res.message = resp.payload.getString("message").value_or("Variable request failed");
        return res;
    }

    if (resp.type != "VARIABLE_RESPONSE") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected VARIABLE_RESPONSE, got " + resp.type;
        close();
        return res;
    }

    const bool isEncrypted = resp.payload.getBool("encrypted").value_or(false);
    res.encrypted = isEncrypted;
    if (isEncrypted) {
        if (!hasSessionKey_) {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "MISSING_SESSION_KEY";
            res.message = "Received encrypted variable payload without active session key";
            close();
            return res;
        }
        auto aadOpt = resp.payload.getString("aad");
        auto ivOpt = resp.payload.getString("iv");
        auto tagOpt = resp.payload.getString("auth_tag");
        auto ctOpt = resp.payload.getString("ciphertext");
        const std::string expectedAad =
            "tls-var:" + productId_ + ":" + leaseId_ + ":" + std::to_string(reqSeq);
        if (!aadOpt || !ivOpt || !tagOpt || !ctOpt || !constantTimeEqual(*aadOpt, expectedAad)) {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "AAD_MISMATCH";
            res.message = "Encrypted variable payload AAD mismatch or missing fields";
            close();
            return res;
        }
        auto iv = base64DecodeStrict(*ivOpt);
        auto tag = base64DecodeStrict(*tagOpt);
        auto ct = base64DecodeStrict(*ctOpt);
        if (!iv || iv->size() != 12 || !tag || tag->size() != 16 || !ct) {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "MALFORMED_CIPHERTEXT";
            res.message = "Malformed AES-256-GCM fields in VARIABLE_RESPONSE";
            close();
            return res;
        }
        auto pt = aes256GcmDecrypt(
            ct->data(), ct->size(),
            sessionKey_.data(),
            iv->data(),
            tag->data(),
            reinterpret_cast<const uint8_t*>(expectedAad.data()), expectedAad.size());
        if (!pt) {
            res.exitCode = ExitCode::SignatureInvalid;
            res.code = "DECRYPTION_FAILED";
            res.message = "AES-256-GCM authentication failed decrypting VARIABLE_RESPONSE";
            close();
            return res;
        }
        std::string ptStr(reinterpret_cast<const char*>(pt->data()), pt->size());
        auto parsedVars = parseJsonStrict(ptStr);
        if (!parsedVars.ok || !parsedVars.value.isObject()) {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "INVALID_VARIABLE_JSON";
            res.message = "Decrypted variable JSON was invalid";
            close();
            return res;
        }
        res.variables = std::move(parsedVars.value);
        if (!key.empty()) {
            const JsonValue* foundVal = res.variables.get(key);
            res.found = (foundVal != nullptr);
            res.value = foundVal ? *foundVal : JsonValue::makeNull();
        }
    } else {
        if (const JsonValue* vars = resp.payload.get("variables"); vars && vars->isObject()) {
            res.variables = *vars;
        } else {
            res.variables = JsonValue::makeObject();
        }
        res.found = resp.payload.getBool("found").value_or(!key.empty() && res.variables.get(key) != nullptr);
        if (const JsonValue* val = resp.payload.get("value"); val) {
            res.value = *val;
        } else if (!key.empty() && res.variables.get(key) != nullptr) {
            res.value = *res.variables.get(key);
        } else {
            res.value = JsonValue::makeNull();
        }
    }

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "VALID";
    res.message = "Variable retrieved";
    return res;
}

DownloadResult TlsSocketClient::downloadFile(
    const std::string& fileid,
    const std::string& outputPath,
    uint32_t requestedChunkSize) {
    DownloadResult res;
    res.fileid = fileid;
    res.outputPath = outputPath;

    if (!authenticated_ || !hasSessionKey_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Authenticated X25519 session is required for file download";
        return res;
    }

    JsonValue payload = JsonValue::makeObject();
    payload.set("fileid", JsonValue::makeString(fileid));
    payload.set("chunk_size", JsonValue::makeInt(static_cast<int64_t>(requestedChunkSize)));

    std::string reqNonce;
    std::string err;
    ExitCode sendEc = sendClientFrame("DOWNLOAD_REQUEST", payload, reqNonce, nullptr, nullptr, err);
    if (sendEc != ExitCode::Ok) {
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    // 1. Expect signed DOWNLOAD_META (or ERROR / SESSION_REVOKED)
    ServerFrame metaFrame;
    ExitCode metaEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, metaFrame, err);
    if (metaEc != ExitCode::Ok) {
        res.exitCode = metaEc;
        res.code = (metaEc == ExitCode::SessionRevoked) ? revokedCode_ : "DOWNLOAD_ERROR";
        res.message = err;
        return res;
    }
    if (metaFrame.type == "ERROR") {
        res.exitCode = ExitCode::AuthFailed;
        res.code = metaFrame.payload.getString("code").value_or("DOWNLOAD_DENIED");
        res.message = metaFrame.payload.getString("message").value_or("Download denied");
        return res;
    }
    if (metaFrame.type != "DOWNLOAD_META") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected DOWNLOAD_META, got " + metaFrame.type;
        close();
        return res;
    }

    auto metaFileId = metaFrame.payload.getString("fileid");
    auto metaFilename = metaFrame.payload.getString("filename");
    auto metaSha256 = metaFrame.payload.getString("sha256");
    auto metaFileSize = metaFrame.payload.getInt64("file_size");
    auto metaTotalChunks = metaFrame.payload.getInt64("total_chunks");
    if (!metaFileId || *metaFileId != fileid || !metaSha256 ||
        !metaFileSize || *metaFileSize < 0 || !metaTotalChunks || *metaTotalChunks < 0) {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "MALFORMED_META";
        res.message = "Invalid DOWNLOAD_META payload";
        close();
        return res;
    }
    res.filename = metaFilename.value_or(fileid);
    const uint64_t expectedSize = static_cast<uint64_t>(*metaFileSize);
    const uint64_t expectedChunks = static_cast<uint64_t>(*metaTotalChunks);

    // 2. Open `<outputPath>.tmp` under an RAII scope guard so ANY error or throwing
    //    RevocationCallback mid-download unconditionally closes and unlinks partial plaintext.
    struct TmpFileGuard {
        std::string path;
        std::ofstream ofs;
        bool active = false;

        explicit TmpFileGuard(std::string p)
            : path(std::move(p)), ofs(path, std::ios::binary | std::ios::trunc), active(ofs.is_open()) {}

        ~TmpFileGuard() noexcept {
            if (active) {
                if (ofs.is_open()) {
                    ofs.close();
                }
                std::remove(path.c_str());
            }
        }

        TmpFileGuard(const TmpFileGuard&) = delete;
        TmpFileGuard& operator=(const TmpFileGuard&) = delete;

        void disarm() noexcept { active = false; }
    };

    TmpFileGuard tmpGuard(outputPath + ".tmp");
    if (!tmpGuard.ofs.is_open() || !tmpGuard.ofs.good()) {
        res.exitCode = ExitCode::GenericError;
        res.code = "IO_ERROR";
        res.message = "Failed to open temporary output file: " + tmpGuard.path;
        close();
        return res;
    }

    Sha256Hasher hasher;
    uint64_t receivedBytes = 0;

    // 3. Receive & decrypt `expectedChunks` sequential chunks (0-byte files have expectedChunks == 0)
    for (uint64_t idx = 0; idx < expectedChunks; ++idx) {
        ServerFrame chunkFrame;
        ExitCode chunkEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, chunkFrame, err);
        if (chunkEc != ExitCode::Ok) {
            res.exitCode = chunkEc;
            res.code = (chunkEc == ExitCode::SessionRevoked) ? revokedCode_ : "DOWNLOAD_INTERRUPTED";
            res.message = err;
            close();
            return res;
        }
        if (chunkFrame.type == "ERROR") {
            res.exitCode = ExitCode::ProtocolError;
            res.code = chunkFrame.payload.getString("code").value_or("DOWNLOAD_FAILED");
            res.message = chunkFrame.payload.getString("message").value_or("Transfer failed");
            close();
            return res;
        }
        if (chunkFrame.type != "DOWNLOAD_CHUNK") {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "UNEXPECTED_FRAME";
            res.message = "Expected DOWNLOAD_CHUNK, got " + chunkFrame.type;
            close();
            return res;
        }

        auto cFileId = chunkFrame.payload.getString("fileid");
        auto cIndex = chunkFrame.payload.getInt64("chunk_index");
        auto cTotal = chunkFrame.payload.getInt64("total_chunks");
        auto ivB64 = chunkFrame.payload.getString("iv");
        auto tagB64 = chunkFrame.payload.getString("auth_tag");
        auto ctB64 = chunkFrame.payload.getString("ciphertext");

        if (!cFileId || *cFileId != fileid ||
            !cIndex || static_cast<uint64_t>(*cIndex) != idx ||
            !cTotal || static_cast<uint64_t>(*cTotal) != expectedChunks ||
            !ivB64 || !tagB64 || !ctB64) {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "MALFORMED_CHUNK";
            res.message = "Out-of-order or malformed DOWNLOAD_CHUNK at index " + std::to_string(idx);
            close();
            return res;
        }

        auto iv = base64DecodeStrict(*ivB64);
        auto tag = base64DecodeStrict(*tagB64);
        auto ct = base64DecodeStrict(*ctB64);
        if (!iv || iv->size() != 12 || !tag || tag->size() != 16 || !ct) {
            res.exitCode = ExitCode::ProtocolError;
            res.code = "MALFORMED_CHUNK";
            res.message = "Invalid base64 GCM parameters in DOWNLOAD_CHUNK";
            close();
            return res;
        }

        const std::string aad = fileid + "|" + std::to_string(idx) + "|" + std::to_string(expectedChunks);
        auto pt = aes256GcmDecrypt(
            ct->data(), ct->size(),
            sessionKey_.data(),
            iv->data(),
            tag->data(),
            reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
        if (!pt) {
            res.exitCode = ExitCode::ChecksumMismatch;
            res.code = "CHUNK_AUTH_FAILED";
            res.message = "AES-256-GCM tag verification failed on chunk " + std::to_string(idx);
            close();
            return res;
        }

        if (!pt->empty()) {
            hasher.update(pt->data(), pt->size());
            tmpGuard.ofs.write(reinterpret_cast<const char*>(pt->data()), static_cast<std::streamsize>(pt->size()));
            if (!tmpGuard.ofs.good()) {
                res.exitCode = ExitCode::GenericError;
                res.code = "IO_ERROR";
                res.message = "Failed writing decrypted chunk to temporary file";
                close();
                return res;
            }
            receivedBytes += pt->size();
        }
    }

    // 4. Expect signed DOWNLOAD_COMPLETE
    ServerFrame compFrame;
    ExitCode compEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, compFrame, err);
    if (compEc != ExitCode::Ok) {
        res.exitCode = compEc;
        res.code = (compEc == ExitCode::SessionRevoked) ? revokedCode_ : "DOWNLOAD_INCOMPLETE";
        res.message = err;
        close();
        return res;
    }
    if (compFrame.type != "DOWNLOAD_COMPLETE") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected DOWNLOAD_COMPLETE, got " + compFrame.type;
        close();
        return res;
    }

    auto compFileId = compFrame.payload.getString("fileid");
    auto compSha256 = compFrame.payload.getString("sha256");
    auto compTotalBytes = compFrame.payload.getInt64("total_bytes");
    auto compTotalChunks = compFrame.payload.getInt64("total_chunks");
    auto actualSha256 = hasher.finalizeHex();

    if (!compFileId || *compFileId != fileid || !compSha256 || !actualSha256 ||
        !compTotalBytes || static_cast<uint64_t>(*compTotalBytes) != receivedBytes ||
        receivedBytes != expectedSize ||
        !compTotalChunks || static_cast<uint64_t>(*compTotalChunks) != expectedChunks ||
        !constantTimeEqual(*actualSha256, *metaSha256) ||
        !constantTimeEqual(*actualSha256, *compSha256)) {
        res.exitCode = ExitCode::ChecksumMismatch;
        res.code = "CHECKSUM_MISMATCH";
        res.message = "Downloaded file SHA-256 or byte count failed verification";
        close();
        return res;
    }

    tmpGuard.ofs.flush();
    tmpGuard.ofs.close();
    if (!tmpGuard.ofs) {
        res.exitCode = ExitCode::GenericError;
        res.code = "IO_ERROR";
        res.message = "Failed flushing temporary output file";
        close();
        return res;
    }

#ifdef _WIN32
    std::remove(outputPath.c_str());
#endif
    if (std::rename(tmpGuard.path.c_str(), outputPath.c_str()) != 0) {
        res.exitCode = ExitCode::GenericError;
        res.code = "IO_ERROR";
        res.message = "Failed to atomically rename downloaded file into place";
        close();
        return res;
    }
    tmpGuard.disarm();

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "VALID";
    res.message = "File downloaded and verified";
    res.sha256 = *actualSha256;
    res.totalBytes = receivedBytes;
    res.totalChunks = expectedChunks;
    return res;
}

OfflineBorrowResult TlsSocketClient::borrowOfflineLease(
    int64_t durationSeconds,
    const std::string& alg,
    const std::string& licenseKey,
    const std::string& fingerprint) {
    OfflineBorrowResult res;
    if (!authenticated_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Session is not authenticated";
        return res;
    }

    JsonValue payload = JsonValue::makeObject();
    payload.set("duration_seconds", JsonValue::makeInt(durationSeconds));
    if (!alg.empty()) payload.set("alg", JsonValue::makeString(alg));
    if (!licenseKey.empty()) payload.set("license_key", JsonValue::makeString(licenseKey));
    if (!fingerprint.empty()) payload.set("fingerprint", JsonValue::makeString(fingerprint));

    std::string reqNonce;
    std::string err;
    ExitCode sendEc = sendClientFrame("OFFLINE_LEASE_REQUEST", payload, reqNonce, nullptr, nullptr, err);
    if (sendEc != ExitCode::Ok) {
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    ServerFrame resp;
    ExitCode recvEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, resp, err);
    if (recvEc != ExitCode::Ok) {
        res.exitCode = recvEc;
        res.code = (recvEc == ExitCode::SessionRevoked) ? revokedCode_ : "BORROW_ERROR";
        res.message = err;
        return res;
    }

    if (resp.type == "ERROR") {
        res.exitCode = ExitCode::AuthFailed;
        res.code = resp.payload.getString("code").value_or("BORROW_DENIED");
        res.message = resp.payload.getString("message").value_or("Offline borrow denied");
        return res;
    }
    if (resp.type != "OFFLINE_LEASE_RESPONSE") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected OFFLINE_LEASE_RESPONSE, got " + resp.type;
        close();
        return res;
    }

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "VALID";
    res.message = "Offline borrow lease issued";
    res.leaseId = resp.payload.getString("lease_id").value_or("");
    res.expiresAt = resp.payload.getString("expires_at").value_or("");
    res.borrowCertPem = resp.payload.getString("borrow_cert_pem").value_or("");
    return res;
}

SimpleActionResult TlsSocketClient::deactivate(const std::string& reason) {
    SimpleActionResult res;
    if (!authenticated_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Session is not authenticated";
        return res;
    }

    JsonValue payload = JsonValue::makeObject();
    if (!reason.empty()) payload.set("reason", JsonValue::makeString(reason));

    std::string reqNonce;
    std::string err;
    ExitCode sendEc = sendClientFrame("DEACTIVATE", payload, reqNonce, nullptr, nullptr, err);
    if (sendEc != ExitCode::Ok) {
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    ServerFrame resp;
    ExitCode recvEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, resp, err);
    if (recvEc != ExitCode::Ok) {
        res.exitCode = recvEc;
        res.code = (recvEc == ExitCode::SessionRevoked) ? revokedCode_ : "DEACTIVATE_ERROR";
        res.message = err;
        return res;
    }
    if (resp.type == "ERROR") {
        res.exitCode = ExitCode::AuthFailed;
        res.code = resp.payload.getString("code").value_or("DEACTIVATE_DENIED");
        res.message = resp.payload.getString("message").value_or("Deactivation denied");
        return res;
    }
    if (resp.type != "DEACTIVATE_RESPONSE") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected DEACTIVATE_RESPONSE, got " + resp.type;
        close();
        return res;
    }

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "VALID";
    res.message = "Machine deactivated";
    res.payload = resp.payload;
    close();
    return res;
}

SimpleActionResult TlsSocketClient::logout() {
    SimpleActionResult res;
    if (!authenticated_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Session is not authenticated";
        return res;
    }

    std::string reqNonce;
    std::string err;
    ExitCode sendEc = sendClientFrame(
        "LOGOUT", JsonValue::makeObject(), reqNonce, nullptr, nullptr, err);
    if (sendEc != ExitCode::Ok) {
        res.exitCode = sendEc;
        res.code = "SEND_FAILED";
        res.message = err;
        return res;
    }

    ServerFrame resp;
    ExitCode recvEc = receiveVerifiedServerFrame(reqNonce, false, opts_.ioTimeoutMs, resp, err);
    if (recvEc != ExitCode::Ok) {
        res.exitCode = recvEc;
        res.code = (recvEc == ExitCode::SessionRevoked) ? revokedCode_ : "LOGOUT_ERROR";
        res.message = err;
        return res;
    }
    if (resp.type == "ERROR") {
        res.exitCode = ExitCode::AuthFailed;
        res.code = resp.payload.getString("code").value_or("LOGOUT_ERROR");
        res.message = resp.payload.getString("message").value_or("Logout failed");
        return res;
    }
    if (resp.type != "LOGOUT_RESPONSE") {
        res.exitCode = ExitCode::ProtocolError;
        res.code = "UNEXPECTED_FRAME";
        res.message = "Expected LOGOUT_RESPONSE, got " + resp.type;
        close();
        return res;
    }

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "VALID";
    res.message = "Logged out cleanly";
    res.payload = resp.payload;
    close();
    return res;
}

SimpleActionResult TlsSocketClient::waitAndMonitor(double durationSeconds) {
    SimpleActionResult res;
    if (!std::isfinite(durationSeconds) || durationSeconds < 0.0 || durationSeconds > 31536000.0) {
        res.exitCode = ExitCode::UsageError;
        res.code = "USAGE_ERROR";
        res.message = "Invalid monitoring duration (must be finite and between 0 and 31536000 seconds)";
        return res;
    }
    if (!authenticated_) {
        res.exitCode = ExitCode::AuthFailed;
        res.code = "UNAUTHORIZED";
        res.message = "Session is not authenticated";
        return res;
    }

    using clock = std::chrono::steady_clock;
    const auto start = clock::now();
    const auto totalMs = std::chrono::milliseconds(
        static_cast<int64_t>(durationSeconds * 1000.0));
    const auto deadline = start + totalMs;
    auto nextHeartbeat = start + std::chrono::seconds(std::max<int64_t>(5, heartbeatIntervalSec_));

    while (clock::now() < deadline) {
        if (!isConnected()) {
            res.exitCode = revoked_ ? ExitCode::SessionRevoked : ExitCode::TlsError;
            res.code = revoked_ ? revokedCode_ : "DISCONNECTED";
            res.message = revoked_ ? revokedReason_ : "Connection closed while monitoring";
            return res;
        }

        const auto now = clock::now();
        if (now >= nextHeartbeat) {
            auto hb = heartbeat(false);
            if (!hb.ok) {
                res.exitCode = hb.exitCode;
                res.code = hb.code;
                res.message = hb.message;
                return res;
            }
            nextHeartbeat = clock::now() + std::chrono::seconds(std::max<int64_t>(5, heartbeatIntervalSec_));
            continue;
        }

        const int64_t remMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int sliceMs = static_cast<int>(std::min<int64_t>(50, std::max<int64_t>(1, remMs)));

        bool timedOut = false;
        std::string err;
        if (waitReadable(sliceMs, timedOut, err)) {
            if (SSL_pending(impl_->ssl) == 0) {
                uint8_t peekByte = 0;
                ERR_clear_error();
                int peekRc = SSL_peek(impl_->ssl, &peekByte, 1);
                if (peekRc <= 0) {
                    int sslErr = SSL_get_error(impl_->ssl, peekRc);
                    if (sslErr == SSL_ERROR_WANT_READ || sslErr == SSL_ERROR_WANT_WRITE) {
                        // OpenSSL transparently processed an RFC 8446 TLS 1.3 post-handshake
                        // control record (KeyUpdate / NewSessionTicket) or partial TLS record
                        // with zero application bytes available yet.
                        if (sslErr == SSL_ERROR_WANT_WRITE) {
                            bool wto = false;
                            waitSocketEvent(impl_->fd, false, true, sliceMs, wto);
                        }
                        continue;
                    }
                    res.exitCode = ExitCode::TlsError;
                    res.code = "CONNECTION_CLOSED";
                    if (sslErr == SSL_ERROR_ZERO_RETURN || peekRc == 0) {
                        ERR_clear_error();
                        res.message = "TLS connection closed by peer";
                    } else {
                        res.message = "TLS read failed: " + getOpenSslErrorString();
                    }
                    SSL_set_quiet_shutdown(impl_->ssl, 1);
                    close();
                    return res;
                }
            }
            ServerFrame frame;
            ExitCode ec = receiveVerifiedServerFrame("", true, 2000, frame, err);
            if (ec == ExitCode::SessionRevoked) {
                res.exitCode = ExitCode::SessionRevoked;
                res.code = revokedCode_;
                res.message = revokedReason_;
                res.payload = frame.payload;
                return res;
            }
            if (ec != ExitCode::Ok) {
                res.exitCode = ec;
                res.code = (ec == ExitCode::SignatureInvalid) ? "SIGNATURE_INVALID" : "CONNECTION_CLOSED";
                res.message = err;
                close();
                return res;
            }
        } else if (!timedOut) {
            res.exitCode = ExitCode::TlsError;
            res.code = "POLL_ERROR";
            res.message = err;
            if (impl_ && impl_->ssl) {
                SSL_set_quiet_shutdown(impl_->ssl, 1);
            }
            close();
            return res;
        }
    }

    res.ok = true;
    res.exitCode = ExitCode::Ok;
    res.code = "VALID";
    res.message = "Heartbeat monitoring window completed cleanly";
    return res;
}

} // namespace sls
