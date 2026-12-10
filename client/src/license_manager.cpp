#include "license_manager.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sls {

namespace {

const std::vector<std::string> kAllDomains = {"license", "machine", "borrow", "refresh"};

std::optional<std::string> pemLabelForDomain(const std::string& domain) {
    if (domain == "license") return "LICENSE CERTIFICATE";
    if (domain == "machine") return "MACHINE CERTIFICATE";
    if (domain == "borrow") return "BORROW CERTIFICATE";
    if (domain == "refresh") return "REFRESH CERTIFICATE";
    return std::nullopt;
}

std::optional<std::string> domainForPemLabel(const std::string& label) {
    if (label == "LICENSE CERTIFICATE" || label == "LICENSE FILE") return "license";
    if (label == "MACHINE CERTIFICATE" || label == "MACHINE FILE") return "machine";
    if (label == "BORROW CERTIFICATE"  || label == "BORROW FILE")  return "borrow";
    if (label == "REFRESH CERTIFICATE" || label == "REFRESH FILE") return "refresh";
    return std::nullopt;
}

// Maximum exact JSON safe integer (2^53 - 1, matching JS Number.MAX_SAFE_INTEGER)
constexpr int64_t kMaxSafeJsonInt = 9007199254740991LL;

bool parseOptionalNonNegInt64Field(
    const JsonValue& obj,
    const std::string& key,
    std::optional<int64_t>& out) {
    out.reset();
    const JsonValue* v = obj.get(key);
    if (v == nullptr || v->isNull()) {
        return true;
    }
    auto iv = v->asInt64();
    if (!iv.has_value() || *iv < 0 || *iv > kMaxSafeJsonInt) {
        return false;
    }
    out = *iv;
    return true;
}

int64_t saturatingAddInt64(int64_t a, int64_t b) noexcept {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a + b;
}

int64_t saturatingSubInt64(int64_t a, int64_t b) noexcept {
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a - b;
}

std::string trimWhitespace(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) start++;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) end--;
    return s.substr(start, end - start);
}

std::string stripAllWhitespace(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (!std::isspace(c)) out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string wrapBase64(const std::string& b64, size_t width = 64) {
    std::string out;
    for (size_t i = 0; i < b64.size(); i += width) {
        if (i > 0) out.push_back('\n');
        out += b64.substr(i, std::min(width, b64.size() - i));
    }
    return out;
}

bool isValidDomain(const std::string& d) {
    return d == "license" || d == "machine" || d == "borrow" || d == "refresh";
}

struct ExtractedPem {
    std::string domain;
    std::string bodyBase64;
};

std::optional<ExtractedPem> extractPemBase64Body(const std::string& pemCert) {
    const std::string trimmed = trimWhitespace(pemCert);
    constexpr const char* kBeginPrefix = "-----BEGIN ";
    constexpr const char* kDashSuffix = "-----";
    const size_t beginPrefixLen = std::strlen(kBeginPrefix);
    const size_t dashSuffixLen = std::strlen(kDashSuffix);

    const size_t firstNewline = trimmed.find('\n');
    if (firstNewline == std::string::npos) return std::nullopt;
    const size_t lastNewline = trimmed.rfind('\n');
    if (lastNewline <= firstNewline) return std::nullopt;

    std::string headerLine = trimmed.substr(0, firstNewline);
    if (!headerLine.empty() && headerLine.back() == '\r') {
        headerLine.pop_back();
    }
    if (headerLine.size() <= beginPrefixLen + dashSuffixLen ||
        headerLine.compare(0, beginPrefixLen, kBeginPrefix) != 0 ||
        headerLine.compare(headerLine.size() - dashSuffixLen, dashSuffixLen, kDashSuffix) != 0) {
        return std::nullopt;
    }

    const std::string label = headerLine.substr(
        beginPrefixLen, headerLine.size() - beginPrefixLen - dashSuffixLen);
    auto pemDomainOpt = domainForPemLabel(label);
    if (!pemDomainOpt) {
        return std::nullopt;
    }

    const std::string expectedFooter = "-----END " + label + "-----";
    const std::string footerLine = trimmed.substr(lastNewline + 1);
    if (footerLine != expectedFooter) {
        return std::nullopt;
    }

    const std::string innerB64 = stripAllWhitespace(
        trimmed.substr(firstNewline + 1, lastNewline - firstNewline - 1));
    if (innerB64.empty()) {
        return std::nullopt;
    }
    return ExtractedPem{*pemDomainOpt, innerB64};
}

std::optional<SecureBuffer> deriveOfflineCertKey(
    const std::string& domain,
    const std::string& kid,
    const std::string& canonicalLicenseKey,
    const std::optional<std::string>& fingerprint) {
    if (canonicalLicenseKey.empty()) return std::nullopt;
    std::string ikmStr;
    if (domain == "machine" || domain == "borrow") {
        if (!fingerprint || fingerprint->empty()) return std::nullopt;
        ikmStr = canonicalLicenseKey + ":" + *fingerprint;
    } else {
        ikmStr = canonicalLicenseKey;
    }
    const std::string info = "sls-" + domain + "-cert-v1";
    auto key = hkdfSha256(
        reinterpret_cast<const uint8_t*>(ikmStr.data()), ikmStr.size(),
        reinterpret_cast<const uint8_t*>(kid.data()), kid.size(),
        reinterpret_cast<const uint8_t*>(info.data()), info.size(),
        32);
    if (!ikmStr.empty()) {
        OPENSSL_cleanse(&ikmStr[0], ikmStr.size());
    }
    return key;
}

bool writeFileMode0600Atomic(const std::string& path, const std::string& content) {
    const std::string tmpPath = path + ".tmp";
#ifdef _WIN32
    {
        std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
        if (!ofs.good()) return false;
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        if (!ofs.good()) return false;
    }
    std::remove(path.c_str());
    return std::rename(tmpPath.c_str(), path.c_str()) == 0;
#else
    int fd = open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    // Ensure strict 0600 even if file already existed
    (void)fchmod(fd, 0600);
    size_t written = 0;
    while (written < content.size()) {
        ssize_t n = write(fd, content.data() + written, content.size() - written);
        if (n <= 0) {
            close(fd);
            unlink(tmpPath.c_str());
            return false;
        }
        written += static_cast<size_t>(n);
    }
    (void)fsync(fd);
    close(fd);
    if (rename(tmpPath.c_str(), path.c_str()) != 0) {
        unlink(tmpPath.c_str());
        return false;
    }
    (void)chmod(path.c_str(), 0600);
    return true;
#endif
}

} // namespace

// ---------------------------------------------------------------------------
// Wall & Monotonic Time
// ---------------------------------------------------------------------------

int64_t currentWallTimeMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

int64_t currentMonotonicTimeMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// ---------------------------------------------------------------------------
// ClockGuard
// ---------------------------------------------------------------------------

ClockGuard::ClockGuard(std::string watermarkPath, std::string bindingSalt, int64_t maxSkewMs)
    : watermarkPath_(std::move(watermarkPath)),
      bindingKey_(sha256Hex("sls-clock-wm-v1:" + bindingSalt + ":" + watermarkPath_)),
      maxSkewMs_(std::max<int64_t>(0, maxSkewMs)),
      anchorWallMs_(currentWallTimeMs()),
      anchorMonoMs_(currentMonotonicTimeMs()) {}

std::string ClockGuard::computeWatermarkHmac(int64_t utcMs) const {
    const std::string msg = "wm:v1:" + std::to_string(utcMs);
    auto mac = hmacSha256Hex(bindingKey_, msg);
    return mac.value_or("");
}

bool ClockGuard::loadWatermark(std::string& reasonOut) {
    if (tampered_) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    if (loaded_) return true;
    if (watermarkPath_.empty()) {
        loaded_ = true;
        return true;
    }

    std::string raw;
    constexpr size_t kMaxWatermarkBytes = 65536;
#ifdef _WIN32
    errno = 0;
    std::FILE* fp = std::fopen(watermarkPath_.c_str(), "rb");
    if (!fp) {
        if (errno == ENOENT) {
            // Genuine first run: watermark file does not exist yet
            loaded_ = true;
            return true;
        }
        tampered_ = true;
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    char buf[4096];
    while (true) {
        const size_t n = std::fread(buf, 1, sizeof(buf), fp);
        if (n > 0) {
            if (raw.size() + n > kMaxWatermarkBytes) {
                std::fclose(fp);
                tampered_ = true;
                reasonOut = "CLOCK_ROLLBACK_DETECTED";
                return false;
            }
            raw.append(buf, n);
        }
        if (n < sizeof(buf)) {
            if (std::ferror(fp)) {
                std::fclose(fp);
                tampered_ = true;
                reasonOut = "CLOCK_ROLLBACK_DETECTED";
                return false;
            }
            break;
        }
    }
    std::fclose(fp);
#else
    errno = 0;
    const int fd = ::open(watermarkPath_.c_str(), O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) {
            // Genuine first run: watermark file does not exist yet
            loaded_ = true;
            return true;
        }
        // Permission denied, path error, etc. -> fail closed without marking loaded_
        tampered_ = true;
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        static_cast<uint64_t>(st.st_size) > kMaxWatermarkBytes) {
        ::close(fd);
        tampered_ = true;
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    raw.reserve(static_cast<size_t>(st.st_size));
    char buf[4096];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            tampered_ = true;
            reasonOut = "CLOCK_ROLLBACK_DETECTED";
            return false;
        }
        if (n == 0) break;
        if (raw.size() + static_cast<size_t>(n) > kMaxWatermarkBytes) {
            ::close(fd);
            tampered_ = true;
            reasonOut = "CLOCK_ROLLBACK_DETECTED";
            return false;
        }
        raw.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
#endif

    auto parsed = parseJsonStrict(raw);
    if (!parsed.ok || !parsed.value.isObject()) {
        tampered_ = true;
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    auto ts = parsed.value.getInt64("last_utc_ms");
    auto mac = parsed.value.getString("hmac");
    if (!ts || !mac || *ts <= 0) {
        tampered_ = true;
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    const std::string expectedMac = computeWatermarkHmac(*ts);
    if (expectedMac.empty() || !constantTimeEqual(*mac, expectedMac)) {
        tampered_ = true;
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    lastSeenUtcMs_ = *ts;
    loaded_ = true;
    return true;
}

bool ClockGuard::saveWatermark(int64_t utcMs, std::string& reasonOut) {
    if (tampered_ || utcMs <= 0) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    if (watermarkPath_.empty()) return true;
    JsonValue obj = JsonValue::makeObject();
    obj.set("last_utc_ms", JsonValue::makeInt(utcMs));
    obj.set("hmac", JsonValue::makeString(computeWatermarkHmac(utcMs)));
    auto serialized = serializeCanonicalJson(obj);
    if (!serialized) {
        reasonOut = "WATERMARK_WRITE_FAILED";
        return false;
    }
    if (!writeFileMode0600Atomic(watermarkPath_, *serialized + "\n")) {
        reasonOut = "WATERMARK_WRITE_FAILED";
        return false;
    }
    return true;
}

bool ClockGuard::checkAndAdvance(int64_t wallNowMs, std::string& reasonOut) {
    if (tampered_ || wallNowMs <= 0) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    if (!loadWatermark(reasonOut)) {
        return false;
    }

    // 1. In-process CLOCK_MONOTONIC guard: wall clock must not move backwards relative to monotonic elapsed
    const int64_t skew = std::max<int64_t>(0, maxSkewMs_);
    const int64_t monoNowMs = currentMonotonicTimeMs();
    const int64_t monoDelta = std::max<int64_t>(0, saturatingSubInt64(monoNowMs, anchorMonoMs_));
    const int64_t expectedWall = saturatingAddInt64(anchorWallMs_, monoDelta);
    const int64_t expectedMinWall = saturatingSubInt64(expectedWall, skew);
    if (wallNowMs < expectedMinWall) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }

    // 2. Persisted watermark guard (overflow-free comparison)
    if (lastSeenUtcMs_.has_value() &&
        wallNowMs < saturatingSubInt64(*lastSeenUtcMs_, skew)) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }

    // Advance watermark strictly monotonically
    const int64_t newWatermark = lastSeenUtcMs_.has_value()
        ? std::max(*lastSeenUtcMs_, wallNowMs)
        : wallNowMs;
    lastSeenUtcMs_ = newWatermark;
    return saveWatermark(newWatermark, reasonOut);
}

bool ClockGuard::observeAuthenticatedTime(int64_t authenticatedMs, std::string& reasonOut) {
    if (tampered_ || authenticatedMs <= 0) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    if (!loadWatermark(reasonOut)) {
        return false;
    }
    if (lastSeenUtcMs_.has_value() && authenticatedMs < *lastSeenUtcMs_) {
        reasonOut = "CLOCK_ROLLBACK_DETECTED";
        return false;
    }
    lastSeenUtcMs_ = authenticatedMs;
    return saveWatermark(authenticatedMs, reasonOut);
}

// ---------------------------------------------------------------------------
// Offline .lic PEM Verifier & Creator
// ---------------------------------------------------------------------------

OfflineCertVerifyResult verifyOfflineCertPem(
    const std::string& pemCert,
    const Ed25519KeyRing& keyRing,
    const OfflineCertVerifyOptions& opts) {
    OfflineCertVerifyResult res;

    auto extractedPem = extractPemBase64Body(pemCert);
    if (!extractedPem) {
        res.reason = "MALFORMED_PEM";
        return res;
    }
    auto envBytes = base64DecodeStrict(extractedPem->bodyBase64);
    if (!envBytes) {
        res.reason = "MALFORMED_PEM";
        return res;
    }

    const std::string envStr(reinterpret_cast<const char*>(envBytes->data()), envBytes->size());
    auto envParsed = parseJsonStrict(envStr);
    if (!envParsed.ok || !envParsed.value.isObject()) {
        res.reason = "MALFORMED_ENVELOPE";
        return res;
    }

    auto algOpt = envParsed.value.getString("alg");
    auto kidOpt = envParsed.value.getString("kid");
    auto encOpt = envParsed.value.getString("enc");
    auto sigOpt = envParsed.value.getString("sig");
    if (!algOpt || !kidOpt || !encOpt || !sigOpt ||
        kidOpt->empty() || encOpt->empty() || sigOpt->empty()) {
        res.reason = "MALFORMED_ENVELOPE";
        return res;
    }

    res.kid = *kidOpt;
    res.alg = *algOpt;

    if (*algOpt != "aes-256-gcm+ed25519" && *algOpt != "base64+ed25519") {
        res.reason = "UNSUPPORTED_ALG";
        return res;
    }

    auto sigBytes = base64DecodeStrict(*sigOpt);
    if (!sigBytes || sigBytes->size() != 64) {
        res.reason = "MALFORMED_ENVELOPE";
        return res;
    }

    auto pubKey = keyRing.resolve(*kidOpt);
    if (!pubKey) {
        res.reason = "UNKNOWN_KID";
        return res;
    }

    // Sign-then-decrypt: verify Ed25519 over "<domain>/<kid>/<enc>" BEFORE decrypting or parsing payload
    const std::string expectedDom = opts.expectedDomain.empty() ? "auto" : opts.expectedDomain;
    std::vector<std::string> candidates;
    if (expectedDom == "auto") {
        candidates = kAllDomains;
    } else if (isValidDomain(expectedDom)) {
        candidates.push_back(expectedDom);
    } else {
        res.reason = "DOMAIN_MISMATCH";
        return res;
    }

    std::string verifiedDomain;
    for (const auto& dom : candidates) {
        const std::string signingInput = dom + "/" + *kidOpt + "/" + *encOpt;
        if (ed25519Verify(
                reinterpret_cast<const uint8_t*>(signingInput.data()), signingInput.size(),
                sigBytes->data(), sigBytes->size(),
                *pubKey)) {
            verifiedDomain = dom;
            break;
        }
    }

    if (verifiedDomain.empty()) {
        if (expectedDom != "auto") {
            for (const auto& otherDom : kAllDomains) {
                if (otherDom == expectedDom) continue;
                const std::string otherInput = otherDom + "/" + *kidOpt + "/" + *encOpt;
                if (ed25519Verify(
                        reinterpret_cast<const uint8_t*>(otherInput.data()), otherInput.size(),
                        sigBytes->data(), sigBytes->size(),
                        *pubKey)) {
                    res.reason = "DOMAIN_MISMATCH";
                    return res;
                }
            }
        }
        res.reason = "INVALID_SIGNATURE";
        return res;
    }

    res.domain = verifiedDomain;
    if (extractedPem->domain != verifiedDomain) {
        res.reason = "DOMAIN_MISMATCH";
        return res;
    }

    // Signature is valid; now decode or decrypt payload
    std::string payloadJsonStr;
    if (*algOpt == "aes-256-gcm+ed25519") {
        std::string canonicalKey = opts.licenseKey ? trimWhitespace(*opts.licenseKey) : std::string();
        if (canonicalKey.empty()) {
            res.reason = "MISSING_DECRYPTION_KEY";
            return res;
        }

        std::optional<std::string> trimmedFp;
        if (opts.fingerprint) {
            std::string fpTrimmed = trimWhitespace(*opts.fingerprint);
            if (!fpTrimmed.empty()) {
                trimmedFp = std::move(fpTrimmed);
            }
        }
        if ((verifiedDomain == "machine" || verifiedDomain == "borrow") && !trimmedFp) {
            res.reason = "MISSING_DECRYPTION_KEY";
            return res;
        }

        // Normalize Crockford license key if valid; otherwise use trimmed key as-is
        auto parsedKey = parseAndValidateLicenseKey(canonicalKey);
        if (parsedKey.valid) {
            canonicalKey = parsedKey.canonicalKey;
        }

        // Split enc into ct_b64.iv_b64.tag_b64
        const size_t dot1 = encOpt->find('.');
        if (dot1 == std::string::npos) {
            res.reason = "MALFORMED_ENVELOPE";
            return res;
        }
        const size_t dot2 = encOpt->find('.', dot1 + 1);
        if (dot2 == std::string::npos || encOpt->find('.', dot2 + 1) != std::string::npos) {
            res.reason = "MALFORMED_ENVELOPE";
            return res;
        }

        auto ct = base64DecodeStrict(encOpt->substr(0, dot1));
        auto iv = base64DecodeStrict(encOpt->substr(dot1 + 1, dot2 - dot1 - 1));
        auto tag = base64DecodeStrict(encOpt->substr(dot2 + 1));
        if (!ct || !iv || !tag || iv->size() != 12 || tag->size() != 16) {
            res.reason = "MALFORMED_ENVELOPE";
            return res;
        }

        auto key32 = deriveOfflineCertKey(verifiedDomain, *kidOpt, canonicalKey, trimmedFp);
        if (!key32) {
            res.reason = "MISSING_DECRYPTION_KEY";
            return res;
        }

        const std::string aad = verifiedDomain + "/" + *kidOpt + "/aes-256-gcm+ed25519";
        auto pt = aes256GcmDecrypt(
            ct->data(), ct->size(),
            key32->data(),
            iv->data(),
            tag->data(),
            reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
        key32->clear();
        if (!pt) {
            res.reason = "DECRYPTION_FAILED";
            return res;
        }
        payloadJsonStr.assign(reinterpret_cast<const char*>(pt->data()), pt->size());
    } else {
        auto rawPayload = base64DecodeStrict(*encOpt);
        if (!rawPayload) {
            res.reason = "MALFORMED_ENVELOPE";
            return res;
        }
        payloadJsonStr.assign(reinterpret_cast<const char*>(rawPayload->data()), rawPayload->size());
    }

    auto payloadParsed = parseJsonStrict(payloadJsonStr);
    if (!payloadParsed.ok || !payloadParsed.value.isObject()) {
        res.reason = "MALFORMED_ENVELOPE";
        return res;
    }

    const JsonValue& pv = payloadParsed.value;
    auto typeOpt = pv.getString("type");
    if (!typeOpt || *typeOpt != verifiedDomain) {
        res.reason = "DOMAIN_MISMATCH";
        return res;
    }

    auto issuedAtOpt = pv.getInt64("issued_at");
    auto revEpochOpt = pv.getInt64("revocation_epoch");
    if (!issuedAtOpt || *issuedAtOpt < 0 || *issuedAtOpt > kMaxSafeJsonInt ||
        !revEpochOpt || *revEpochOpt < 0 || *revEpochOpt > kMaxSafeJsonInt) {
        res.reason = "MALFORMED_ENVELOPE";
        return res;
    }

    OfflineCertPayload payload;
    payload.schema = pv.getInt64("schema").value_or(1);
    payload.type = *typeOpt;
    payload.issuedAt = *issuedAtOpt;
    payload.revocationEpoch = *revEpochOpt;
    const JsonValue* expiresVal = pv.get("expires_at");
    if (expiresVal != nullptr && !expiresVal->isNull()) {
        if (auto intMs = expiresVal->asInt64(); intMs.has_value()) {
            if (*intMs < 0 || *intMs > kMaxSafeJsonInt) {
                res.reason = "MALFORMED_ENVELOPE";
                return res;
            }
            payload.expiresAt = *intMs;
        } else if (expiresVal->isString()) {
            auto parsedMs = parseIso8601UtcToEpochMs(expiresVal->stringVal);
            if (!parsedMs.has_value()) {
                res.reason = "MALFORMED_ENVELOPE";
                return res;
            }
            payload.expiresAt = *parsedMs;
        } else {
            res.reason = "MALFORMED_ENVELOPE";
            return res;
        }
    }
    if (!parseOptionalNonNegInt64Field(pv, "cert_ttl_expires_at", payload.certTtlExpiresAt) ||
        !parseOptionalNonNegInt64Field(pv, "consumable_until", payload.consumableUntil)) {
        res.reason = "MALFORMED_ENVELOPE";
        return res;
    }
    payload.refreshSeq = pv.getInt64("refresh_seq");
    payload.licenseId = pv.getString("license_id").value_or("");
    payload.productId = pv.getString("product_id").value_or("");
    payload.policyId = pv.getString("policy_id").value_or("");
    payload.licenseType = pv.getString("license_type").value_or("");
    const JsonValue* fpVal = pv.get("machine_fingerprint");
    if (fpVal != nullptr && fpVal->isString()) {
        payload.machineFingerprint = fpVal->stringVal;
    } else {
        payload.machineFingerprint.reset();
    }
    payload.maxUses = pv.getInt64("max_uses");
    payload.nonce = pv.getString("nonce").value_or("");
    if (const JsonValue* ent = pv.get("entitlements"); ent && ent->isArray()) {
        for (const auto& item : ent->arrayVal) {
            if (item.isString()) payload.entitlements.push_back(item.stringVal);
        }
    }
    if (const JsonValue* vars = pv.get("variables"); vars) {
        payload.variables = *vars;
    } else {
        payload.variables = JsonValue::makeObject();
    }
    payload.rawPayload = pv;
    res.payload = payload;

    const int64_t nowMs = opts.nowMs.value_or(currentWallTimeMs());
    const int64_t skewMs = std::max<int64_t>(0, opts.clockSkewMs);

    // Clock rollback checks (explicit lastSeenUtcMs AND optional ClockGuard; overflow-free)
    if (opts.lastSeenUtcMs.has_value() &&
        nowMs < saturatingSubInt64(*opts.lastSeenUtcMs, skewMs)) {
        res.reason = "CLOCK_ROLLBACK_DETECTED";
        return res;
    }
    if (opts.clockGuard != nullptr) {
        std::string guardReason;
        if (!opts.clockGuard->checkAndAdvance(nowMs, guardReason)) {
            res.reason = guardReason.empty() ? "CLOCK_ROLLBACK_DETECTED" : guardReason;
            return res;
        }
    }

    if (payload.issuedAt > saturatingAddInt64(nowMs, skewMs)) {
        res.reason = "FUTURE_ISSUED";
        return res;
    }

    if (payload.certTtlExpiresAt.has_value() && nowMs > *payload.certTtlExpiresAt) {
        res.reason = "CERT_EXPIRED";
        return res;
    }

    if (payload.expiresAt.has_value() && nowMs > *payload.expiresAt) {
        res.reason = "LICENSE_EXPIRED";
        return res;
    }

    if (payload.consumableUntil.has_value() && nowMs > *payload.consumableUntil) {
        res.reason = "RESPONSE_EXPIRED";
        return res;
    }

    if (opts.minRevocationEpoch.has_value() && payload.revocationEpoch < *opts.minRevocationEpoch) {
        res.reason = "REVOKED_BY_EPOCH";
        return res;
    }

    if (verifiedDomain == "refresh" && opts.lastRefreshSeq.has_value()) {
        if (!payload.refreshSeq.has_value() ||
            *payload.refreshSeq < 0 ||
            *payload.refreshSeq > kMaxSafeJsonInt ||
            *payload.refreshSeq <= *opts.lastRefreshSeq) {
            res.reason = "STALE_REFRESH_SEQ";
            return res;
        }
    }

    if (fpVal == nullptr || !fpVal->isNull()) {
        if (fpVal == nullptr ||
            !fpVal->isString() ||
            !opts.fingerprint.has_value() ||
            !constantTimeEqual(fpVal->stringVal, trimWhitespace(*opts.fingerprint))) {
            res.reason = "FINGERPRINT_MISMATCH";
            return res;
        }
    }

    res.valid = true;
    res.reason.clear();
    return res;
}

std::optional<std::string> createOfflineCertPem(
    const JsonValue& payloadObj,
    const Ed25519KeyPair& signingKey,
    const std::string& alg,
    const std::string& canonicalLicenseKey,
    const uint8_t* optionalIv12) {
    auto domOpt = payloadObj.getString("type");
    if (!domOpt || !isValidDomain(*domOpt)) return std::nullopt;
    const std::string& domain = *domOpt;

    auto canonicalPayload = serializeCanonicalJson(payloadObj);
    if (!canonicalPayload) return std::nullopt;

    std::string enc;
    if (alg == "aes-256-gcm+ed25519") {
        auto fpOpt = payloadObj.getString("machine_fingerprint");
        auto key32 = deriveOfflineCertKey(domain, signingKey.kid, canonicalLicenseKey, fpOpt);
        if (!key32) return std::nullopt;
        const std::string aad = domain + "/" + signingKey.kid + "/aes-256-gcm+ed25519";
        auto sealed = aes256GcmEncrypt(
            reinterpret_cast<const uint8_t*>(canonicalPayload->data()), canonicalPayload->size(),
            key32->data(),
            optionalIv12,
            reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
        key32->clear();
        if (!sealed) return std::nullopt;
        enc = base64Encode(sealed->ciphertext) + "." +
              base64Encode(sealed->iv.data(), sealed->iv.size()) + "." +
              base64Encode(sealed->tag.data(), sealed->tag.size());
    } else if (alg == "base64+ed25519") {
        enc = base64Encode(
            reinterpret_cast<const uint8_t*>(canonicalPayload->data()), canonicalPayload->size());
    } else {
        return std::nullopt;
    }

    const std::string signingInput = domain + "/" + signingKey.kid + "/" + enc;
    auto sig = ed25519Sign(
        reinterpret_cast<const uint8_t*>(signingInput.data()), signingInput.size(),
        signingKey.privateKey.data());
    if (!sig) return std::nullopt;

    JsonValue envelope = JsonValue::makeObject();
    envelope.set("alg", JsonValue::makeString(alg));
    envelope.set("kid", JsonValue::makeString(signingKey.kid));
    envelope.set("enc", JsonValue::makeString(enc));
    envelope.set("sig", JsonValue::makeString(base64Encode(sig->data(), sig->size())));

    auto envJson = serializeCanonicalJson(envelope);
    if (!envJson) return std::nullopt;

    const std::string envB64 = base64Encode(
        reinterpret_cast<const uint8_t*>(envJson->data()), envJson->size());

    auto pemLabel = pemLabelForDomain(domain);
    if (!pemLabel) return std::nullopt;
    return "-----BEGIN " + *pemLabel + "-----\n" + wrapBase64(envB64, 64) + "\n-----END " +
           *pemLabel + "-----\n";
}

} // namespace sls
