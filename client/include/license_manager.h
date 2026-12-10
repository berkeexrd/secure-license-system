#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "crypto_utils.h"
#include "json_utils.h"

namespace sls {

// Monotonic + HMAC-authenticated persistent watermark clock rollback guard
class ClockGuard {
public:
    ClockGuard(std::string watermarkPath, std::string bindingSalt, int64_t maxSkewMs = 300000);

    // Checks wall clock against in-process CLOCK_MONOTONIC progression and persisted watermark.
    // Returns false and sets reasonOut on rollback or watermark tampering.
    bool checkAndAdvance(int64_t wallNowMs, std::string& reasonOut);

    // Explicitly records an authenticated timestamp (e.g., server_time after Ed25519 verify).
    bool observeAuthenticatedTime(int64_t authenticatedMs, std::string& reasonOut);

    std::optional<int64_t> lastSeenUtcMs() const noexcept { return lastSeenUtcMs_; }

private:
    bool loadWatermark(std::string& reasonOut);
    bool saveWatermark(int64_t utcMs, std::string& reasonOut);
    std::string computeWatermarkHmac(int64_t utcMs) const;

    std::string watermarkPath_;
    std::string bindingKey_;
    int64_t maxSkewMs_ = 300000;
    int64_t anchorWallMs_ = 0;
    int64_t anchorMonoMs_ = 0;
    std::optional<int64_t> lastSeenUtcMs_;
    bool loaded_ = false;
    bool tampered_ = false;
};

struct OfflineCertVerifyOptions {
    std::string expectedDomain = "auto"; // "auto" | "license" | "machine" | "borrow" | "refresh"
    std::optional<std::string> licenseKey; // Normalized automatically via Crockford Base32 if set
    std::optional<std::string> fingerprint;
    std::optional<int64_t> nowMs;
    int64_t clockSkewMs = 300000;
    std::optional<int64_t> lastSeenUtcMs;
    std::optional<int64_t> minRevocationEpoch;
    std::optional<int64_t> lastRefreshSeq;
    ClockGuard* clockGuard = nullptr; // Optional persistent + monotonic clock rollback guard
};

struct OfflineCertPayload {
    int64_t schema = 1;
    std::string type; // "license" | "machine" | "borrow" | "refresh"
    int64_t issuedAt = 0;
    std::optional<int64_t> expiresAt;
    std::optional<int64_t> certTtlExpiresAt;
    std::optional<int64_t> consumableUntil;
    std::optional<int64_t> refreshSeq;
    int64_t revocationEpoch = 0;
    std::string licenseId;
    std::string productId;
    std::string policyId;
    std::string licenseType;
    std::vector<std::string> entitlements;
    JsonValue variables;
    std::optional<std::string> machineFingerprint;
    std::optional<int64_t> maxUses;
    std::string nonce;
    JsonValue rawPayload;
};

struct OfflineCertVerifyResult {
    bool valid = false;
    std::string domain;
    std::string alg;
    std::string kid;
    std::string reason; // Empty when valid; otherwise exact reason code
    std::optional<OfflineCertPayload> payload;
};

// Verifies an offline PEM-armored .lic certificate (sign-then-decrypt, all 4 domains, both algs).
OfflineCertVerifyResult verifyOfflineCertPem(
    const std::string& pemCert,
    const Ed25519KeyRing& keyRing,
    const OfflineCertVerifyOptions& opts = {});

// Helper to create an offline .lic PEM certificate (used in unit tests).
std::optional<std::string> createOfflineCertPem(
    const JsonValue& payloadObj,
    const Ed25519KeyPair& signingKey,
    const std::string& alg,
    const std::string& canonicalLicenseKey = "",
    const uint8_t* optionalIv12 = nullptr);

// Deterministic wall-clock and monotonic milliseconds helpers
int64_t currentWallTimeMs();
int64_t currentMonotonicTimeMs();

} // namespace sls
