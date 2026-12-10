#include "crypto_utils.h"
#include "hwid_utils.h"
#include "json_utils.h"
#include "license_manager.h"
#include "socket_client.h"

#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <csignal>
#include <termios.h>
#include <unistd.h>
#endif

namespace {

constexpr const char* kCliVersion = "2.0.0";
constexpr double kMaxHeartbeatWaitSeconds = 31536000.0; // 365 days

bool hasJsonFlag(const std::vector<std::string>& args) {
    for (const auto& a : args) {
        if (a == "--json") return true;
    }
    return false;
}

bool parseStrictInt64(const std::string& s, int64_t& out) {
    if (s.empty()) return false;
    if (std::isspace(static_cast<unsigned char>(s.front())) ||
        std::isspace(static_cast<unsigned char>(s.back()))) {
        return false;
    }
    if (s.front() == '+') return false;
    int64_t val = 0;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), val);
    if (res.ec != std::errc() || res.ptr != s.data() + s.size()) {
        return false;
    }
    out = val;
    return true;
}

bool parseStrictPort(const std::string& s, uint16_t& out) {
    int64_t val = 0;
    if (!parseStrictInt64(s, val) || val < 1 || val > 65535) {
        return false;
    }
    out = static_cast<uint16_t>(val);
    return true;
}

bool parseStrictHeartbeatWait(const std::string& s, double& out) {
    if (s.empty()) return false;
    if (std::isspace(static_cast<unsigned char>(s.front())) ||
        std::isspace(static_cast<unsigned char>(s.back()))) {
        return false;
    }
    // Reject hex floats and non-decimal sign/prefix tricks
    if (s.front() == '+') return false;
    for (char c : s) {
        if (c == 'x' || c == 'X' || c == 'p' || c == 'P') return false;
    }
    double val = 0.0;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), val);
    if (res.ec != std::errc() || res.ptr != s.data() + s.size()) {
        return false;
    }
    if (!std::isfinite(val) || val < 0.0 || val > kMaxHeartbeatWaitSeconds) {
        return false;
    }
    out = val;
    return true;
}

sls::SecureString readPasswordHidden(const std::string& prompt) {
    std::cerr << prompt << std::flush;
    sls::SecureString secret;
#ifdef _WIN32
    HANDLE hStdin = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool changed = false;
    if (hStdin != INVALID_HANDLE_VALUE && GetConsoleMode(hStdin, &mode)) {
        SetConsoleMode(hStdin, mode & ~ENABLE_ECHO_INPUT);
        changed = true;
    }
    std::getline(std::cin, secret.mutableStr());
    if (changed) {
        SetConsoleMode(hStdin, mode);
    }
    std::cerr << "\n";
#else
    struct termios oldt{};
    bool isTty = (isatty(STDIN_FILENO) == 1);
    if (isTty && tcgetattr(STDIN_FILENO, &oldt) == 0) {
        struct termios newt = oldt;
        newt.c_lflag &= static_cast<tcflag_t>(~ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    std::getline(std::cin, secret.mutableStr());
    if (isTty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        std::cerr << "\n";
    }
#endif
    if (!secret.empty() && secret.str().back() == '\r') {
        secret.mutableStr().pop_back();
    }
    return secret;
}

void printUsage() {
    std::cout
        << "Secure License System C++17 CLI v" << kCliVersion << "\n\n"
        << "Usage:\n"
        << "  license_cli --version\n"
        << "  license_cli hwid [--json]\n"
        << "  license_cli verify-cert --cert <path.lic> --pubkey <path|hex|b64url>\n"
        << "                          [--key <license_key>] [--hwid <fp>]\n"
        << "                          [--domain <auto|license|machine|borrow|refresh>]\n"
        << "                          [--watermark <path>] [--min-epoch <n>]\n"
        << "                          [--last-refresh-seq <n>] [--json]\n"
        << "  license_cli auth --host <h> --port <p> --app <slug>\n"
        << "                   (--key <license_key> | --user <u> [--password-env <ENV>])\n"
        << "                   --pubkey <path|hex|b64url> [--pin-spki <sha256_hex>] [--ca <path>]\n"
        << "                   [--client-version <semver>] [--binary-sha256 <hex>] [--hwid <fp>]\n"
        << "                   [--get-var <key>] [--download <fileid> --out <path>]\n"
        << "                   [--heartbeat-wait <sec>] [--deactivate] [--json]\n"
        << "  license_cli            (interactive mode)\n";
}

void emitJsonOrHumanError(bool jsonMode, sls::ExitCode exitCode, const std::string& code, const std::string& message) {
    if (jsonMode) {
        sls::JsonValue obj = sls::JsonValue::makeObject();
        obj.set("ok", sls::JsonValue::makeBool(false));
        obj.set("exit_code", sls::JsonValue::makeInt(static_cast<int>(exitCode)));
        if (exitCode == sls::ExitCode::SessionRevoked) {
            obj.set("event", sls::JsonValue::makeString("SESSION_REVOKED"));
        }
        obj.set("code", sls::JsonValue::makeString(code));
        obj.set("message", sls::JsonValue::makeString(message));
        std::cout << sls::stringifyJson(obj) << "\n" << std::flush;
    } else if (exitCode == sls::ExitCode::SessionRevoked) {
        if (code == "SESSION_REVOKED") {
            std::cerr << "[SESSION_REVOKED] " << message << "\n";
        } else {
            std::cerr << "[SESSION_REVOKED] [" << code << "] " << message << "\n";
        }
    } else {
        std::cerr << "[" << code << "] " << message << "\n";
    }
}

bool readFileText(const std::string& path, std::string& out, std::string& errOut) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.good()) {
        errOut = "Failed to open file: " + path;
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

int runHwidCommand(const std::vector<std::string>& args) {
    const bool jsonMode = hasJsonFlag(args);
    for (const auto& a : args) {
        if (a == "--json") {
            continue;
        } else if (a == "--help" || a == "-h") {
            printUsage();
            return static_cast<int>(sls::ExitCode::Ok);
        } else {
            emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Unknown flag for hwid: " + a);
            return static_cast<int>(sls::ExitCode::UsageError);
        }
    }

    auto profile = sls::collectHardwareProfile();
    if (jsonMode) {
        std::cout << sls::stringifyJson(sls::hardwareProfileToJson(profile)) << "\n";
    } else {
        std::cout << "Fingerprint: " << profile.fingerprint << "\n";
        std::cout << "Platform:    " << profile.platform << " (" << profile.osInfo << ")\n";
        std::cout << "Machine:     " << profile.machineName << "\n";
        std::cout << "Cores:       " << profile.cores << "\n";
        std::cout << "Memory:      " << profile.memoryBytes << " bytes\n";
        std::cout << "Disk:        " << profile.diskBytes << " bytes\n";
        std::cout << "VM Detected: " << (profile.isVm ? "true" : "false") << "\n";
        std::cout << "Components:  " << profile.components.size() << "\n";
        for (const auto& c : profile.components) {
            std::cout << "  - " << c.type << ": " << c.hash << "\n";
        }
    }
    return static_cast<int>(sls::ExitCode::Ok);
}

int runVerifyCertCommand(const std::vector<std::string>& args) {
    std::string certPath;
    std::string pubkeySrc;
    std::optional<std::string> licenseKey;
    std::optional<std::string> hwid;
    std::string domain = "auto";
    std::string watermarkPath;
    std::optional<int64_t> minEpoch;
    std::optional<int64_t> lastRefreshSeq;
    const bool jsonMode = hasJsonFlag(args);

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto needVal = [&](std::string& dst) -> bool {
            if (i + 1 >= args.size()) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Missing value for " + a);
                return false;
            }
            const std::string& val = args[++i];
            if (val.empty()) {
                emitJsonOrHumanError(
                    jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR",
                    "Value for " + a + " cannot be empty");
                return false;
            }
            dst = val;
            return true;
        };
        if (a == "--json") {
            continue;
        } else if (a == "--cert") {
            if (!needVal(certPath)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--pubkey") {
            if (!needVal(pubkeySrc)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--key") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            licenseKey = v;
        } else if (a == "--hwid") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            hwid = v;
        } else if (a == "--domain") {
            if (!needVal(domain)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--watermark") {
            if (!needVal(watermarkPath)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--min-epoch") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            int64_t parsed = 0;
            if (!parseStrictInt64(v, parsed)) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Invalid --min-epoch integer");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
            minEpoch = parsed;
        } else if (a == "--last-refresh-seq") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            int64_t parsed = 0;
            if (!parseStrictInt64(v, parsed)) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Invalid --last-refresh-seq integer");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
            lastRefreshSeq = parsed;
        } else if (a == "--help" || a == "-h") {
            printUsage();
            return static_cast<int>(sls::ExitCode::Ok);
        } else {
            emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Unknown flag for verify-cert: " + a);
            return static_cast<int>(sls::ExitCode::UsageError);
        }
    }

    if (certPath.empty() || pubkeySrc.empty()) {
        emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR",
                             "--cert and --pubkey are required for verify-cert");
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    std::string pemContent;
    std::string err;
    if (!readFileText(certPath, pemContent, err)) {
        emitJsonOrHumanError(jsonMode, sls::ExitCode::GenericError, "IO_ERROR", err);
        return static_cast<int>(sls::ExitCode::GenericError);
    }

    sls::Ed25519KeyRing keyRing;
    if (!keyRing.loadFromSource(pubkeySrc, err)) {
        emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "INVALID_PUBKEY", err);
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    sls::OfflineCertVerifyOptions opts;
    opts.expectedDomain = domain;
    opts.licenseKey = licenseKey;
    opts.fingerprint = hwid;
    opts.minRevocationEpoch = minEpoch;
    opts.lastRefreshSeq = lastRefreshSeq;

    std::optional<sls::ClockGuard> guard;
    if (!watermarkPath.empty()) {
        const std::string salt = hwid.value_or(sls::collectHardwareProfile().fingerprint);
        guard.emplace(watermarkPath, salt);
        opts.clockGuard = &(*guard);
    }

    auto result = sls::verifyOfflineCertPem(pemContent, keyRing, opts);
    sls::ExitCode exitCode = sls::ExitCode::Ok;
    if (!result.valid) {
        if (result.reason == "INVALID_SIGNATURE" || result.reason == "UNKNOWN_KID" ||
            result.reason == "DOMAIN_MISMATCH") {
            exitCode = sls::ExitCode::SignatureInvalid;
        } else if (result.reason == "CLOCK_ROLLBACK_DETECTED") {
            exitCode = sls::ExitCode::ClockRollback;
        } else {
            exitCode = sls::ExitCode::AuthFailed;
        }
    }

    if (jsonMode) {
        sls::JsonValue obj = sls::JsonValue::makeObject();
        obj.set("ok", sls::JsonValue::makeBool(result.valid));
        obj.set("valid", sls::JsonValue::makeBool(result.valid));
        obj.set("exit_code", sls::JsonValue::makeInt(static_cast<int>(exitCode)));
        if (!result.domain.empty()) obj.set("domain", sls::JsonValue::makeString(result.domain));
        if (!result.alg.empty()) obj.set("alg", sls::JsonValue::makeString(result.alg));
        if (!result.kid.empty()) obj.set("kid", sls::JsonValue::makeString(result.kid));
        if (!result.reason.empty()) obj.set("reason", sls::JsonValue::makeString(result.reason));
        if (result.payload.has_value()) {
            obj.set("payload", result.payload->rawPayload);
        }
        std::cout << sls::stringifyJson(obj) << "\n";
    } else if (result.valid) {
        std::cout << "VALID offline certificate (domain=" << result.domain
                  << ", alg=" << result.alg
                  << ", kid=" << result.kid
                  << ", license_id=" << result.payload->licenseId << ")\n";
    } else {
        std::cerr << "INVALID offline certificate: " << result.reason << "\n";
    }

    return static_cast<int>(exitCode);
}

int runAuthCommand(const std::vector<std::string>& args) {
    sls::TlsConnectOptions tlsOpts;
    std::string appSlug;
    std::optional<std::string> licenseKey;
    std::optional<std::string> username;
    std::string passwordEnv;
    std::string pubkeySrc;
    std::optional<std::string> clientVersion;
    std::optional<std::string> binarySha256;
    std::optional<std::string> explicitHwid;
    std::optional<std::string> getVarKey;
    std::optional<std::string> downloadFileId;
    std::optional<std::string> downloadOutPath;
    std::optional<double> heartbeatWaitSec;
    bool doDeactivate = false;
    const bool jsonMode = hasJsonFlag(args);

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto needVal = [&](std::string& dst) -> bool {
            if (i + 1 >= args.size()) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Missing value for " + a);
                return false;
            }
            const std::string& val = args[++i];
            if (val.empty()) {
                emitJsonOrHumanError(
                    jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR",
                    "Value for " + a + " cannot be empty");
                return false;
            }
            dst = val;
            return true;
        };
        if (a == "--json") {
            continue;
        } else if (a == "--deactivate") {
            doDeactivate = true;
        } else if (a == "--tls13-only") {
            tlsOpts.tls13Only = true;
        } else if (a == "--host") {
            if (!needVal(tlsOpts.host)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--port") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            uint16_t parsedPort = 0;
            if (!parseStrictPort(v, parsedPort)) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Invalid --port");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
            tlsOpts.port = parsedPort;
        } else if (a == "--app" || a == "--product") {
            if (!needVal(appSlug)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--key") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            licenseKey = v;
        } else if (a == "--user") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            username = v;
        } else if (a == "--password-env") {
            if (!needVal(passwordEnv)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--pubkey") {
            if (!needVal(pubkeySrc)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--pin-spki") {
            if (i + 1 >= args.size()) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Missing value for --pin-spki");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
            tlsOpts.pinSpkiSha256Hex = args[++i];
            if (tlsOpts.pinSpkiSha256Hex.empty() || !sls::isValidSha256Hex(tlsOpts.pinSpkiSha256Hex)) {
                emitJsonOrHumanError(
                    jsonMode, sls::ExitCode::UsageError, "INVALID_PIN",
                    "--pin-spki must be a 64-character SHA-256 hex digest");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
        } else if (a == "--ca") {
            if (!needVal(tlsOpts.caCertPath)) return static_cast<int>(sls::ExitCode::UsageError);
        } else if (a == "--client-version") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            clientVersion = v;
        } else if (a == "--binary-sha256") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            binarySha256 = v;
        } else if (a == "--hwid") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            explicitHwid = v;
        } else if (a == "--get-var") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            getVarKey = v;
        } else if (a == "--download") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            downloadFileId = v;
        } else if (a == "--out") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            downloadOutPath = v;
        } else if (a == "--heartbeat-wait") {
            std::string v;
            if (!needVal(v)) return static_cast<int>(sls::ExitCode::UsageError);
            double parsedWait = 0.0;
            if (!parseStrictHeartbeatWait(v, parsedWait)) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR",
                                     "Invalid --heartbeat-wait (must be finite and between 0 and 31536000)");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
            heartbeatWaitSec = parsedWait;
        } else if (a == "--help" || a == "-h") {
            printUsage();
            return static_cast<int>(sls::ExitCode::Ok);
        } else {
            emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR", "Unknown flag for auth: " + a);
            return static_cast<int>(sls::ExitCode::UsageError);
        }
    }

    if (appSlug.empty() || pubkeySrc.empty() || (!licenseKey.has_value() && !username.has_value())) {
        emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR",
                             "--app, --pubkey, and either --key or --user are required");
        return static_cast<int>(sls::ExitCode::UsageError);
    }
    if (downloadFileId.has_value() && !downloadOutPath.has_value()) {
        emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "USAGE_ERROR",
                             "--download requires --out <path>");
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    sls::SecureString passwordBuf;
    if (username.has_value()) {
        if (!passwordEnv.empty()) {
            const char* envVal = std::getenv(passwordEnv.c_str());
            if (!envVal || std::strlen(envVal) == 0) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "MISSING_PASSWORD_ENV",
                                     "Environment variable '" + passwordEnv + "' is unset or empty");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
            passwordBuf = sls::SecureString(std::string(envVal));
        } else {
            passwordBuf = readPasswordHidden("Password: ");
            if (passwordBuf.empty()) {
                emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "MISSING_PASSWORD",
                                     "Password cannot be empty");
                return static_cast<int>(sls::ExitCode::UsageError);
            }
        }
    }

    sls::Ed25519KeyRing keyRing;
    std::string err;
    if (!keyRing.loadFromSource(pubkeySrc, err)) {
        emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "INVALID_PUBKEY", err);
        return static_cast<int>(sls::ExitCode::UsageError);
    }

    sls::TlsSocketClient client(std::move(keyRing));
    auto connRes = client.connect(tlsOpts);
    if (!connRes.ok) {
        emitJsonOrHumanError(jsonMode, connRes.exitCode, connRes.code, connRes.message);
        return static_cast<int>(connRes.exitCode);
    }

    auto hwProfile = sls::collectHardwareProfile();
    sls::AuthRequestOptions authOpts;
    authOpts.product = appSlug;
    authOpts.licenseKey = licenseKey;
    authOpts.username = username;
    if (username.has_value()) {
        authOpts.password = passwordBuf.str();
    }
    authOpts.clientVersion = clientVersion;
    authOpts.binarySha256 = binarySha256;
    authOpts.machineName = hwProfile.machineName;
    authOpts.platform = hwProfile.platform;
    authOpts.osInfo = hwProfile.osInfo;
    authOpts.cores = hwProfile.cores;
    authOpts.memoryBytes = hwProfile.memoryBytes;
    authOpts.diskBytes = hwProfile.diskBytes;
    authOpts.isVm = hwProfile.isVm;

    if (explicitHwid.has_value()) {
        authOpts.fingerprint = *explicitHwid;
        authOpts.attachLocalComponents = false; // Do NOT attach local host components when --hwid overridden!
    } else {
        authOpts.fingerprint = hwProfile.fingerprint;
        authOpts.attachLocalComponents = true;
        authOpts.components = hwProfile.components;
    }

    auto authRes = client.authenticate(authOpts);
    // Cleanse password buffers immediately after AUTH_REQUEST
    passwordBuf.clear();
    if (authOpts.password.has_value() && !authOpts.password->empty()) {
        OPENSSL_cleanse(&(*authOpts.password)[0], authOpts.password->size());
        authOpts.password.reset();
    }

    if (!authRes.ok) {
        emitJsonOrHumanError(jsonMode, authRes.exitCode, authRes.code, authRes.message);
        return static_cast<int>(authRes.exitCode);
    }

    sls::JsonValue out = sls::JsonValue::makeObject();
    out.set("ok", sls::JsonValue::makeBool(true));
    out.set("exit_code", sls::JsonValue::makeInt(0));
    out.set("code", sls::JsonValue::makeString(authRes.code));
    out.set("message", sls::JsonValue::makeString(authRes.message));
    out.set("tls_protocol", sls::JsonValue::makeString(client.negotiatedTlsProtocol()));
    out.set("peer_spki_sha256", sls::JsonValue::makeString(client.peerSpkiSha256Hex()));
    out.set("lease_id", sls::JsonValue::makeString(authRes.leaseId));
    out.set("license_id", sls::JsonValue::makeString(authRes.licenseId));
    out.set("product_id", sls::JsonValue::makeString(authRes.productId));
    out.set("machine_id", sls::JsonValue::makeString(authRes.machineId));
    out.set("expires_at", sls::JsonValue::makeString(authRes.expiresAt));
    out.set("epoch", sls::JsonValue::makeInt(authRes.epoch));
    out.set("session_encrypted", sls::JsonValue::makeBool(authRes.sessionEncrypted));
    out.set("variables", authRes.variables);

    std::vector<sls::JsonValue> entArr;
    for (const auto& e : authRes.entitlements) entArr.push_back(sls::JsonValue::makeString(e));
    out.set("entitlements", sls::JsonValue::makeArray(std::move(entArr)));

    // Optional --get-var
    if (getVarKey.has_value()) {
        auto varRes = client.getVariable(*getVarKey, true);
        if (!varRes.ok) {
            emitJsonOrHumanError(jsonMode, varRes.exitCode, varRes.code, varRes.message);
            return static_cast<int>(varRes.exitCode);
        }
        sls::JsonValue varObj = sls::JsonValue::makeObject();
        varObj.set("key", sls::JsonValue::makeString(varRes.key));
        varObj.set("found", sls::JsonValue::makeBool(varRes.found));
        varObj.set("encrypted", sls::JsonValue::makeBool(varRes.encrypted));
        varObj.set("value", varRes.value);
        out.set("variable", std::move(varObj));
    }

    // Optional --download --out
    if (downloadFileId.has_value()) {
        auto dlRes = client.downloadFile(*downloadFileId, *downloadOutPath);
        if (!dlRes.ok) {
            emitJsonOrHumanError(jsonMode, dlRes.exitCode, dlRes.code, dlRes.message);
            return static_cast<int>(dlRes.exitCode);
        }
        sls::JsonValue dlObj = sls::JsonValue::makeObject();
        dlObj.set("fileid", sls::JsonValue::makeString(dlRes.fileid));
        dlObj.set("filename", sls::JsonValue::makeString(dlRes.filename));
        dlObj.set("sha256", sls::JsonValue::makeString(dlRes.sha256));
        dlObj.set("total_bytes", sls::JsonValue::makeInt(static_cast<int64_t>(dlRes.totalBytes)));
        dlObj.set("total_chunks", sls::JsonValue::makeInt(static_cast<int64_t>(dlRes.totalChunks)));
        dlObj.set("out", sls::JsonValue::makeString(dlRes.outputPath));
        out.set("download", std::move(dlObj));
    }

    // Optional --heartbeat-wait
    if (heartbeatWaitSec.has_value() && *heartbeatWaitSec > 0.0) {
        auto waitRes = client.waitAndMonitor(*heartbeatWaitSec);
        if (!waitRes.ok) {
            emitJsonOrHumanError(jsonMode, waitRes.exitCode, waitRes.code, waitRes.message);
            return static_cast<int>(waitRes.exitCode);
        }
        out.set("heartbeat_wait_completed", sls::JsonValue::makeBool(true));
    }

    // Optional --deactivate vs clean LOGOUT
    if (doDeactivate) {
        auto deactRes = client.deactivate("CLI requested deactivation");
        if (!deactRes.ok) {
            emitJsonOrHumanError(jsonMode, deactRes.exitCode, deactRes.code, deactRes.message);
            return static_cast<int>(deactRes.exitCode);
        }
        out.set("deactivated", sls::JsonValue::makeBool(true));
    } else if (client.isConnected()) {
        (void)client.logout();
    }

    if (jsonMode) {
        std::cout << sls::stringifyJson(out) << "\n";
    } else {
        std::cout << "Authenticated successfully (lease=" << authRes.leaseId
                  << ", tls=" << client.negotiatedTlsProtocol() << ")\n";
        if (getVarKey.has_value()) {
            const auto* vObj = out.get("variable");
            if (vObj) {
                std::cout << "Variable[" << *getVarKey << "]: "
                          << sls::stringifyJson(*vObj->get("value")) << "\n";
            }
        }
        if (downloadFileId.has_value()) {
            const auto* dObj = out.get("download");
            if (dObj) {
                std::cout << "Downloaded '" << *downloadFileId << "' -> " << *downloadOutPath
                          << " (sha256=" << dObj->getString("sha256").value_or("") << ")\n";
            }
        }
    }

    return static_cast<int>(sls::ExitCode::Ok);
}

int runInteractiveMode() {
    std::cout << "=== Secure License System CLI v" << kCliVersion << " (Interactive) ===\n";
    std::string host = "127.0.0.1";
    std::string portStr = "8443";
    std::string app;
    std::string pubkey;
    std::string caPath;
    std::string pinSpki;
    std::string mode;

    std::cout << "Server host [127.0.0.1]: ";
    std::string line;
    if (std::getline(std::cin, line) && !line.empty()) host = line;

    std::cout << "Server TLS port [8443]: ";
    if (std::getline(std::cin, line) && !line.empty()) portStr = line;

    std::cout << "Product slug: ";
    std::getline(std::cin, app);

    std::cout << "Ed25519 public key (path/hex/b64url/JWKS): ";
    std::getline(std::cin, pubkey);

    std::cout << "Custom CA cert path (optional): ";
    std::getline(std::cin, caPath);

    std::cout << "SPKI SHA-256 pin hex (optional): ";
    std::getline(std::cin, pinSpki);

    std::cout << "Auth method [key/user]: ";
    std::getline(std::cin, mode);

    std::vector<std::string> args = {
        "--host", host,
        "--port", portStr,
        "--app", app,
        "--pubkey", pubkey
    };
    if (!caPath.empty()) { args.push_back("--ca"); args.push_back(caPath); }
    if (!pinSpki.empty()) { args.push_back("--pin-spki"); args.push_back(pinSpki); }

    if (mode == "user") {
        std::string user;
        std::cout << "Username: ";
        std::getline(std::cin, user);
        args.push_back("--user");
        args.push_back(user);
    } else {
        std::string key;
        std::cout << "License key: ";
        std::getline(std::cin, key);
        args.push_back("--key");
        args.push_back(key);
    }
    return runAuthCommand(args);
}

} // namespace

int main(int argc, char** argv) {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    if (argc <= 1) {
        return runInteractiveMode();
    }

    const std::string cmd = argv[1];
    std::vector<std::string> rest;
    for (int i = 2; i < argc; ++i) {
        rest.emplace_back(argv[i]);
    }

    if (cmd == "--version" || cmd == "-v") {
        std::cout << "license_cli " << kCliVersion << " (Protocol v2, OpenSSL 3, C++17)\n";
        return static_cast<int>(sls::ExitCode::Ok);
    }
    if (cmd == "--help" || cmd == "-h") {
        printUsage();
        return static_cast<int>(sls::ExitCode::Ok);
    }
    if (cmd == "hwid") {
        return runHwidCommand(rest);
    }
    if (cmd == "verify-cert") {
        return runVerifyCertCommand(rest);
    }
    if (cmd == "auth") {
        return runAuthCommand(rest);
    }

    bool jsonMode = false;
    for (const auto& a : rest) {
        if (a == "--json") jsonMode = true;
    }
    emitJsonOrHumanError(jsonMode, sls::ExitCode::UsageError, "UNKNOWN_COMMAND",
                         "Unknown subcommand: " + cmd);
    return static_cast<int>(sls::ExitCode::UsageError);
}
