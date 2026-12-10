// Secure License System — Enterprise C++17 Online Loader Example
//
// Demonstrates the full end-to-end server-side enforcement workflow:
//   1. Cross-platform hardware fingerprinting (HWID + components)
//   2. TLS 1.3 + SPKI SHA-256 certificate pinning + Ed25519 SERVER_HELLO verification
//   3. Online authentication via X25519 ECDH + HKDF-SHA256 session key derivation
//   4. AES-256-GCM encrypted server-held runtime variable retrieval
//   5. Entitlement-gated, AEAD-streamed File Vault payload download + SHA-256 verification
//   6. Real-time persistent session monitoring with instant (<50ms) server-side revocation handling
//   7. Clean lease release on exit (no offline login or local trust)

#include "crypto_utils.h"
#include "hwid_utils.h"
#include "json_utils.h"
#include "socket_client.h"

#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

std::atomic<bool> gInterrupted{false};

void handleSignal(int) {
    gInterrupted.store(true);
}

struct LoaderConfig {
    std::string host = "127.0.0.1";
    uint16_t port = 8443;
    std::string product;
    std::string licenseKey;
    std::string pubkeySource;
    std::string caCertPath;
    std::string spkiPinHex;
    std::string clientVersion = "2.0.0";
    std::string binarySha256;
    std::string fetchVarKey;
    std::string downloadFileId;
    std::string downloadOutPath;
    double monitorSeconds = 0.0;
    bool tls13Only = true;
    bool jsonOutput = false;
};

void printUsage(const char* argv0) {
    std::cout
        << "SLS Enterprise C++17 Online Loader v2.0.0\n\n"
        << "Usage:\n"
        << "  " << argv0 << " --host <host> --port <port> --product <slug> --key <license_key>\n"
        << "                 --pubkey <jwks_file|pem|hex|b64url>\n"
        << "                 [--ca <ca.pem>] [--pin-spki <64-hex>]\n"
        << "                 [--version <semver>] [--binary-sha256 <64-hex>]\n"
        << "                 [--var <key>] [--download <fileid> --out <path>]\n"
        << "                 [--monitor <seconds>] [--allow-tls12] [--json]\n";
}

bool parsePort(const std::string& s, uint16_t& out) {
    int64_t val = 0;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), val);
    if (r.ec != std::errc() || r.ptr != s.data() + s.size() || val < 1 || val > 65535) {
        return false;
    }
    out = static_cast<uint16_t>(val);
    return true;
}

bool parseDouble(const std::string& s, double& out) {
    char* end = nullptr;
    const double val = std::strtod(s.c_str(), &end);
    if (!end || *end != '\0' || val < 0.0 || val > 86400.0) {
        return false;
    }
    out = val;
    return true;
}

bool parseArgs(int argc, char** argv, LoaderConfig& cfg) {
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto nextVal = [&](std::string& dst) -> bool {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };

        if (arg == "-h" || arg == "--help") {
            printUsage(argv[0]);
            std::exit(0);
        } else if (arg == "--host") {
            if (!nextVal(cfg.host)) return false;
        } else if (arg == "--port") {
            std::string p;
            if (!nextVal(p) || !parsePort(p, cfg.port)) return false;
        } else if (arg == "--product" || arg == "--app") {
            if (!nextVal(cfg.product)) return false;
        } else if (arg == "--key") {
            if (!nextVal(cfg.licenseKey)) return false;
        } else if (arg == "--pubkey") {
            if (!nextVal(cfg.pubkeySource)) return false;
        } else if (arg == "--ca") {
            if (!nextVal(cfg.caCertPath)) return false;
        } else if (arg == "--pin-spki") {
            if (!nextVal(cfg.spkiPinHex)) return false;
        } else if (arg == "--version") {
            if (!nextVal(cfg.clientVersion)) return false;
        } else if (arg == "--binary-sha256") {
            if (!nextVal(cfg.binarySha256)) return false;
        } else if (arg == "--var") {
            if (!nextVal(cfg.fetchVarKey)) return false;
        } else if (arg == "--download") {
            if (!nextVal(cfg.downloadFileId)) return false;
        } else if (arg == "--out") {
            if (!nextVal(cfg.downloadOutPath)) return false;
        } else if (arg == "--monitor") {
            std::string sec;
            if (!nextVal(sec) || !parseDouble(sec, cfg.monitorSeconds)) return false;
        } else if (arg == "--allow-tls12") {
            cfg.tls13Only = false;
        } else if (arg == "--json") {
            cfg.jsonOutput = true;
        } else {
            std::cerr << "[ERROR] Unknown argument: " << arg << "\n";
            return false;
        }
    }

    if (cfg.product.empty() || cfg.licenseKey.empty() || cfg.pubkeySource.empty()) {
        std::cerr << "[ERROR] --product, --key, and --pubkey are required.\n";
        return false;
    }
    if (!cfg.downloadFileId.empty() && cfg.downloadOutPath.empty()) {
        std::cerr << "[ERROR] --out <path> is required when --download <fileid> is set.\n";
        return false;
    }
    return true;
}

// Simulates launching the protected application payload ONLY after server authorization succeeds.
void runProtectedApplicationBanner(const sls::AuthResult& auth, const sls::HardwareProfile& hw) {
    std::cout << "\n============================================================\n";
    std::cout << "  PROTECTED WORKLOAD AUTHORIZED (ONLINE TLS 1.3 SESSION)\n";
    std::cout << "============================================================\n";
    std::cout << "  License ID   : " << auth.licenseId << "\n";
    std::cout << "  Lease ID     : " << auth.leaseId << "\n";
    std::cout << "  Machine ID   : " << auth.machineId << "\n";
    std::cout << "  HWID         : " << hw.fingerprint.substr(0, 16) << "...\n";
    std::cout << "  Expires At   : " << (auth.expiresAt.empty() ? "perpetual" : auth.expiresAt) << "\n";
    std::cout << "  Heartbeat    : every " << auth.heartbeatIntervalSeconds << "s\n";
    std::cout << "  Session AEAD : " << (auth.sessionEncrypted ? "X25519 + HKDF-SHA256 + AES-256-GCM" : "TLS") << "\n";
    std::cout << "  Entitlements : ";
    if (auth.entitlements.empty()) {
        std::cout << "(none)";
    } else {
        for (size_t i = 0; i < auth.entitlements.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << auth.entitlements[i];
        }
    }
    std::cout << "\n============================================================\n\n";
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    LoaderConfig cfg;
    if (!parseArgs(argc, argv, cfg)) {
        printUsage(argv[0]);
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    // 1. Validate license key syntax locally (Crockford Base32 + MOD-1021 checksum) before dialing
    const auto parsedKey = sls::parseAndValidateLicenseKey(cfg.licenseKey);
    if (!parsedKey.valid) {
        std::cerr << "[FAIL] Invalid license key format: " << parsedKey.reason << "\n";
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    // 2. Load pinned Ed25519 server signing key(s) (prevents MITM/forged server responses)
    sls::Ed25519KeyRing keyRing;
    std::string keyErr;
    if (!keyRing.loadFromSource(cfg.pubkeySource, keyErr)) {
        std::cerr << "[FAIL] Failed to load Ed25519 public key(s): " << keyErr << "\n";
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    // 3. Collect real hardware fingerprint & host attributes
    const sls::HardwareProfile hw = sls::collectHardwareProfile();
    if (!cfg.jsonOutput) {
        std::cout << "[1/5] Hardware profile collected: " << hw.machineName
                  << " (" << hw.platform << ", " << hw.cores << " cores, hwid="
                  << hw.fingerprint.substr(0, 16) << "...)\n";
    }

    // 4. Open TLS 1.3 + SPKI-pinned Protocol v2 session and verify Ed25519 SERVER_HELLO
    sls::TlsSocketClient client(std::move(keyRing));
    client.setRevocationCallback([&](const std::string& code, const std::string& reason) {
        std::cerr << "\n[SECURITY] INSTANT SESSION REVOCATION RECEIVED: "
                  << code << " — " << reason << "\n"
                  << "[SECURITY] Terminating protected workload immediately.\n";
    });

    sls::TlsConnectOptions tlsOpts;
    tlsOpts.host = cfg.host;
    tlsOpts.port = cfg.port;
    tlsOpts.caCertPath = cfg.caCertPath;
    tlsOpts.pinSpkiSha256Hex = cfg.spkiPinHex;
    tlsOpts.tls13Only = cfg.tls13Only;

    const auto connRes = client.connect(tlsOpts);
    if (!connRes.ok) {
        std::cerr << "[FAIL] TLS connect/handshake failed [" << connRes.code << "]: "
                  << connRes.message << "\n";
        return static_cast<int>(connRes.exitCode);
    }
    if (!cfg.jsonOutput) {
        std::cout << "[2/5] Connected via " << client.negotiatedTlsProtocol()
                  << " (peer SPKI=" << client.peerSpkiSha256Hex().substr(0, 16)
                  << "..., SERVER_HELLO Ed25519 verified)\n";
    }

    // 5. Online authentication + X25519 ECDH + HKDF-SHA256 session key establishment
    sls::AuthRequestOptions authOpts;
    authOpts.product = cfg.product;
    authOpts.licenseKey = parsedKey.canonicalKey;
    authOpts.fingerprint = hw.fingerprint;
    authOpts.attachLocalComponents = true;
    authOpts.components = hw.components;
    authOpts.clientVersion = cfg.clientVersion;
    if (!cfg.binarySha256.empty()) {
        authOpts.binarySha256 = cfg.binarySha256;
    }
    authOpts.machineName = hw.machineName;
    authOpts.platform = hw.platform;
    authOpts.osInfo = hw.osInfo;
    authOpts.cores = hw.cores;
    authOpts.memoryBytes = hw.memoryBytes;
    authOpts.diskBytes = hw.diskBytes;
    authOpts.isVm = hw.isVm;

    const auto authRes = client.authenticate(authOpts);
    if (!authRes.ok) {
        std::cerr << "[FAIL] Online authentication rejected [" << authRes.code << "]: "
                  << authRes.message << "\n";
        return static_cast<int>(authRes.exitCode);
    }
    if (!cfg.jsonOutput) {
        std::cout << "[3/5] Authenticated online! Lease=" << authRes.leaseId
                  << " (epoch=" << authRes.epoch << ")\n";
    }

    sls::JsonValue summary = sls::JsonValue::makeObject();
    summary.set("ok", sls::JsonValue::makeBool(true));
    summary.set("tlsProtocol", sls::JsonValue::makeString(client.negotiatedTlsProtocol()));
    summary.set("peerSpkiSha256", sls::JsonValue::makeString(client.peerSpkiSha256Hex()));
    summary.set("licenseId", sls::JsonValue::makeString(authRes.licenseId));
    summary.set("leaseId", sls::JsonValue::makeString(authRes.leaseId));
    summary.set("machineId", sls::JsonValue::makeString(authRes.machineId));
    summary.set("hwid", sls::JsonValue::makeString(hw.fingerprint));
    summary.set("epoch", sls::JsonValue::makeInt(authRes.epoch));
    summary.set("sessionEncrypted", sls::JsonValue::makeBool(authRes.sessionEncrypted));

    // 6. Optional: Fetch AES-256-GCM encrypted server-held secret runtime variable
    if (!cfg.fetchVarKey.empty()) {
        const auto varRes = client.getVariable(cfg.fetchVarKey, true);
        if (!varRes.ok) {
            std::cerr << "[FAIL] Encrypted variable fetch failed [" << varRes.code << "]: "
                      << varRes.message << "\n";
            return static_cast<int>(varRes.exitCode);
        }
        summary.set("variableKey", sls::JsonValue::makeString(cfg.fetchVarKey));
        summary.set("variableEncrypted", sls::JsonValue::makeBool(varRes.encrypted));
        summary.set("variableFound", sls::JsonValue::makeBool(varRes.found));
        summary.set("variableValue", varRes.value);

        if (!cfg.jsonOutput) {
            const auto valJson = sls::serializeCanonicalJson(varRes.value);
            std::cout << "[4/5] Runtime variable '" << cfg.fetchVarKey
                      << "' fetched (AES-256-GCM=" << (varRes.encrypted ? "yes" : "no")
                      << ", found=" << (varRes.found ? "yes" : "no")
                      << ", value=" << valJson.value_or("null") << ")\n";
        }
    } else if (!cfg.jsonOutput) {
        std::cout << "[4/5] No runtime variable requested (skipping --var)\n";
    }

    // 7. Optional: Stream encrypted protected payload from File Vault (AES-256-GCM + SHA-256)
    if (!cfg.downloadFileId.empty()) {
        const auto dlRes = client.downloadFile(cfg.downloadFileId, cfg.downloadOutPath);
        if (!dlRes.ok) {
            std::cerr << "[FAIL] Encrypted payload download failed [" << dlRes.code << "]: "
                      << dlRes.message << "\n";
            return static_cast<int>(dlRes.exitCode);
        }
        sls::JsonValue dlObj = sls::JsonValue::makeObject();
        dlObj.set("fileid", sls::JsonValue::makeString(dlRes.fileid));
        dlObj.set("filename", sls::JsonValue::makeString(dlRes.filename));
        dlObj.set("bytes", sls::JsonValue::makeInt(static_cast<int64_t>(dlRes.totalBytes)));
        dlObj.set("chunks", sls::JsonValue::makeInt(static_cast<int64_t>(dlRes.totalChunks)));
        dlObj.set("sha256", sls::JsonValue::makeString(dlRes.sha256));
        dlObj.set("outputPath", sls::JsonValue::makeString(dlRes.outputPath));
        summary.set("download", std::move(dlObj));

        if (!cfg.jsonOutput) {
            std::cout << "[5/5] Encrypted payload '" << dlRes.filename << "' downloaded ("
                      << dlRes.totalBytes << " bytes, " << dlRes.totalChunks
                      << " AEAD chunks, SHA-256=" << dlRes.sha256.substr(0, 16)
                      << "...) -> " << dlRes.outputPath << "\n";
        }
    } else if (!cfg.jsonOutput) {
        std::cout << "[5/5] No vault payload requested (skipping --download)\n";
    }

    if (!cfg.jsonOutput) {
        runProtectedApplicationBanner(authRes, hw);
    }

    // 8. Verify live heartbeat & optionally monitor persistent TLS socket for instant revocation
    const auto hbRes = client.heartbeat(false, cfg.clientVersion);
    if (!hbRes.ok) {
        std::cerr << "[FAIL] Heartbeat rejected [" << hbRes.code << "]: " << hbRes.message << "\n";
        return static_cast<int>(hbRes.exitCode);
    }
    summary.set("heartbeatOk", sls::JsonValue::makeBool(true));

    if (cfg.monitorSeconds > 0.0 && !gInterrupted.load()) {
        if (!cfg.jsonOutput) {
            std::cout << "[MONITOR] Holding live TLS 1.3 session for " << cfg.monitorSeconds
                      << "s (listening for instant server revocation)...\n" << std::flush;
        }
        const auto monRes = client.waitAndMonitor(cfg.monitorSeconds);
        if (!monRes.ok) {
            if (cfg.jsonOutput) {
                sls::JsonValue errOut = sls::JsonValue::makeObject();
                errOut.set("ok", sls::JsonValue::makeBool(false));
                errOut.set("revoked", sls::JsonValue::makeBool(client.isRevoked()));
                errOut.set("code", sls::JsonValue::makeString(monRes.code));
                errOut.set("message", sls::JsonValue::makeString(monRes.message));
                std::cout << sls::serializeCanonicalJson(errOut).value_or("{}") << "\n";
            }
            return static_cast<int>(monRes.exitCode);
        }
    }

    // 9. Graceful lease release on clean shutdown
    const auto logoutRes = client.logout();
    summary.set("loggedOut", sls::JsonValue::makeBool(logoutRes.ok));

    if (cfg.jsonOutput) {
        std::cout << sls::serializeCanonicalJson(summary).value_or("{}") << "\n";
    } else {
        std::cout << "[DONE] Session closed cleanly (lease released).\n";
    }
    return static_cast<int>(sls::ExitCode::Ok);
}
