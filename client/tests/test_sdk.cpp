#include "crypto_utils.h"
#include "hwid_utils.h"
#include "json_utils.h"
#include "license_manager.h"
#include "socket_client.h"

#include <atomic>
#include <chrono>
#include <clocale>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace {

int gPassed = 0;
int gFailed = 0;

#define CHECK(cond, msg)                                                                   \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::cerr << "FAIL [" << __func__ << ":" << __LINE__ << "] " << (msg) << "\n"; \
            gFailed++;                                                                     \
            return;                                                                        \
        }                                                                                  \
    } while (0)

void runTest(const char* name, void (*fn)()) {
    int before = gFailed;
    fn();
    if (gFailed == before) {
        gPassed++;
        std::cout << "PASS: " << name << "\n";
    }
}

// 1. Encodings, CSPRNG, Constant-Time
void testEncodingsAndRandom() {
    auto r1 = sls::randomBytes(32);
    auto r2 = sls::randomBytes(32);
    CHECK(r1 && r2 && r1->size() == 32 && r2->size() == 32, "randomBytes length");
    CHECK(*r1 != *r2, "randomBytes uniqueness");

    std::string b64 = sls::base64Encode(*r1);
    auto d1 = sls::base64DecodeStrict(b64);
    CHECK(d1 && *d1 == *r1, "base64 roundtrip");
    CHECK(!sls::base64DecodeStrict("AAAA=").has_value(), "reject bad base64 len");
    // Non-canonical trailing bits: 'AB==' has low 4 bits of 'B' (1) non-zero!
    CHECK(!sls::base64DecodeStrict("AB==").has_value(), "reject non-canonical base64 bits");
    CHECK(!sls::base64DecodeStrict("AA== ").has_value(), "reject base64 whitespace");

    std::string b64u = sls::base64UrlEncode(*r1);
    CHECK(b64u.size() == 43 && b64u.find('=') == std::string::npos, "base64url unpadded 43 chars");
    auto du = sls::base64UrlDecodeStrict(b64u);
    CHECK(du && *du == *r1, "base64url roundtrip");
    CHECK(!sls::base64UrlDecodeStrict(b64u + "=").has_value(), "reject padded base64url");
    CHECK(!sls::base64UrlDecodeStrict("AB").has_value(), "reject non-canonical base64url bits");

    CHECK(sls::constantTimeEqual("hello", "hello"), "ct equal");
    CHECK(!sls::constantTimeEqual("hello", "hella"), "ct not equal");
    CHECK(!sls::constantTimeEqual("hello", "hell"), "ct len mismatch");
}

// 2. SHA-256, HMAC, PBKDF2, RFC 5869 HKDF-SHA256
void testHashAndKdf() {
    // SHA-256("")
    std::string emptyHash = sls::sha256Hex("");
    CHECK(emptyHash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "SHA-256 empty vector");

    sls::Sha256Hasher h;
    h.update("abc");
    auto hHex = h.finalizeHex();
    CHECK(hHex && *hHex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "streaming SHA-256('abc')");

    // RFC 5869 Test Case 1 (HKDF-SHA256)
    auto ikm = sls::hexDecodeStrict("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto salt = sls::hexDecodeStrict("000102030405060708090a0b0c");
    auto info = sls::hexDecodeStrict("f0f1f2f3f4f5f6f7f8f9");
    auto okm = sls::hkdfSha256(
        ikm->data(), ikm->size(), salt->data(), salt->size(), info->data(), info->size(), 42);
    CHECK(okm.has_value(), "HKDF succeeded");
    CHECK(sls::hexEncode(okm->data(), okm->size()) ==
              "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
          "RFC 5869 HKDF-SHA256 vector");

    auto pbk = sls::pbkdf2HmacSha256(
        reinterpret_cast<const uint8_t*>("password"), 8,
        reinterpret_cast<const uint8_t*>("salt"), 4, 1, 32);
    CHECK(pbk && sls::hexEncode(pbk->data(), pbk->size()) ==
              "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
          "PBKDF2-HMAC-SHA256 vector");
}

// 3. AES-256-GCM AEAD
void testAesGcm() {
    auto key = sls::randomBytes(32);
    const std::string msg = "Sensitive license runtime secret payload";
    const std::string aad = "tls-var:prod1:lease1:2";

    auto enc = sls::aes256GcmEncrypt(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
        key->data(), nullptr,
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
    CHECK(enc.has_value(), "AES-GCM encrypt");

    auto dec = sls::aes256GcmDecrypt(
        enc->ciphertext.data(), enc->ciphertext.size(),
        key->data(), enc->iv.data(), enc->tag.data(),
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
    CHECK(dec && std::string(reinterpret_cast<const char*>(dec->data()), dec->size()) == msg,
          "AES-GCM decrypt matches");

    // Wrong AAD fails
    const std::string wrongAad = "tls-var:prod1:lease1:3";
    auto decWrongAad = sls::aes256GcmDecrypt(
        enc->ciphertext.data(), enc->ciphertext.size(),
        key->data(), enc->iv.data(), enc->tag.data(),
        reinterpret_cast<const uint8_t*>(wrongAad.data()), wrongAad.size());
    CHECK(!decWrongAad.has_value(), "AES-GCM rejects tampered AAD");

    // Flipped tag fails
    auto badTag = enc->tag;
    badTag[0] ^= 0x01;
    auto decBadTag = sls::aes256GcmDecrypt(
        enc->ciphertext.data(), enc->ciphertext.size(),
        key->data(), enc->iv.data(), badTag.data(),
        reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
    CHECK(!decBadTag.has_value(), "AES-GCM rejects flipped tag");

    // Empty plaintext
    auto enc0 = sls::aes256GcmEncrypt(nullptr, 0, key->data(), nullptr,
                                      reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
    CHECK(enc0 && enc0->ciphertext.empty(), "AES-GCM 0-byte encrypt");
    auto dec0 = sls::aes256GcmDecrypt(nullptr, 0, key->data(), enc0->iv.data(), enc0->tag.data(),
                                      reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
    CHECK(dec0 && dec0->empty(), "AES-GCM 0-byte decrypt");
}

// 4. Ed25519 + S < L Malleability Rejection + KeyRing Formats
void testEd25519AndKeyRing() {
    auto kp = sls::ed25519GenerateKeyPair();
    CHECK(kp.has_value(), "Ed25519 keygen");
    CHECK(kp->kid.size() == 43, "RFC 7638 kid is 43 chars");

    const std::string msg = "canonical-signed-message";
    auto sig = sls::ed25519Sign(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), kp->privateKey.data());
    CHECK(sig.has_value(), "Ed25519 sign");
    CHECK(sls::ed25519Verify(
              reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
              sig->data(), sig->size(), kp->publicKey),
          "Ed25519 verify valid");

    // Malleable signature S' = S + L (little-endian addition)
    static constexpr uint8_t kL[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    auto malleable = *sig;
    uint16_t carry = 0;
    for (int i = 0; i < 32; ++i) {
        uint16_t sum = static_cast<uint16_t>(malleable[32 + i]) + kL[i] + carry;
        malleable[32 + i] = static_cast<uint8_t>(sum & 0xFF);
        carry = static_cast<uint16_t>(sum >> 8);
    }
    CHECK(!sls::isCanonicalEd25519Signature(malleable.data(), 64), "reject S' = S + L canonical check");
    CHECK(!sls::ed25519Verify(
              reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
              malleable.data(), malleable.size(), kp->publicKey),
          "Ed25519 verify rejects malleable S' = S + L");

    // KeyRing: hex, b64url, b64, JWKS (skipping revoked, rejecting forged kid)
    sls::Ed25519KeyRing krHex;
    std::string err;
    CHECK(krHex.loadFromSource(sls::hexEncode(kp->publicKey.data(), 32), err), "KeyRing hex");
    CHECK(krHex.resolve(kp->kid).has_value(), "KeyRing hex resolves kid");

    sls::Ed25519KeyRing krB64u;
    std::string xB64u = sls::base64UrlEncode(kp->publicKey.data(), 32);
    CHECK(krB64u.loadFromSource(xB64u, err), "KeyRing b64url");
    CHECK(krB64u.resolve(kp->kid).has_value(), "KeyRing b64url resolves kid");

    auto kpRevoked = sls::ed25519GenerateKeyPair();
    std::string jwks = "{\"keys\":["
        "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"" + kp->kid + "\",\"x\":\"" + xB64u + "\",\"status\":\"active\"},"
        "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"" + kpRevoked->kid + "\",\"x\":\"" + sls::base64UrlEncode(kpRevoked->publicKey.data(), 32) + "\",\"status\":\"revoked\"}"
        "]}";
    sls::Ed25519KeyRing krJwks;
    CHECK(krJwks.loadFromSource(jwks, err), "KeyRing JWKS load");
    CHECK(krJwks.resolve(kp->kid).has_value(), "KeyRing JWKS has active key");
    CHECK(!krJwks.resolve(kpRevoked->kid).has_value(), "KeyRing JWKS skipped revoked key");

    // Forged kid in JWKS rejected
    std::string forgedJwks = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"forged_kid_value\",\"x\":\"" + xB64u + "\"}]}";
    sls::Ed25519KeyRing krBad;
    CHECK(!krBad.loadFromSource(forgedJwks, err), "KeyRing JWKS rejects forged kid");
}

// 5. X25519 + All-Zero Low-Order Rejection + Protocol v2 HKDF Session Key
void testX25519AndSessionKey() {
    auto a = sls::x25519GenerateKeyPair();
    auto b = sls::x25519GenerateKeyPair();
    CHECK(a && b, "X25519 keygen");

    auto sab = sls::x25519DeriveSharedSecret(a->privateKey.data(), b->publicKey.data());
    auto sba = sls::x25519DeriveSharedSecret(b->privateKey.data(), a->publicKey.data());
    CHECK(sab && sba && sls::constantTimeEqual(sab->data(), 32, sba->data(), 32),
          "X25519 shared secret symmetry");

    // All-zero low-order point rejected
    std::array<uint8_t, 32> zeroPub{};
    auto weak = sls::x25519DeriveSharedSecret(a->privateKey.data(), zeroPub.data());
    CHECK(!weak.has_value(), "X25519 rejects all-zero low-order peer key");

    auto sn = sls::randomBytes(32);
    auto cn = sls::randomBytes(32);
    auto sk1 = sls::deriveV2SessionKey(sab->data(), sn->data(), sn->size(), cn->data(), cn->size());
    auto sk2 = sls::deriveV2SessionKey(sba->data(), sn->data(), sn->size(), cn->data(), cn->size());
    CHECK(sk1 && sk2 && sls::constantTimeEqual(sk1->data(), 32, sk2->data(), 32),
          "deriveV2SessionKey symmetry");
}

// 6. Crockford Base32 MOD-1021 License Key Normalizer
void testCrockfordLicenseKey() {
    // Prefix with I/L/O (e.g., "PRO", "LIC", "SLS") MUST preserve prefix letters!
    const std::string body = "008J4CT4ANK7F24SNAXWSQFEZ";
    const std::string check = sls::computeLicenseKeyCheck("PRO", body);
    CHECK(check.size() == 2, "compute check digits");

    // Input with lowercase, spaces, missing hyphens, and I/L/O lookalikes in suffix!
    const std::string rawInput = "pro 008j4 ct4an k7f24 snaxw sqfez " + check;
    auto parsed = sls::parseAndValidateLicenseKey(rawInput);
    CHECK(parsed.valid, "parse valid PRO key");
    CHECK(parsed.prefix == "PRO", "prefix O preserved as O, not 0");
    CHECK(parsed.canonicalKey == "PRO-008J4-CT4AN-K7F24-SNAXW-SQFEZ-" + check, "canonical format");

    // Replace '0' -> 'O' and '1' -> 'l' in suffix
    const std::string bodyWith01 = "108J4CT4ANK7F24SNAXWSQFEZ";
    const std::string chk01 = sls::computeLicenseKeyCheck("LIC", bodyWith01);
    auto parsedLookalike = sls::parseAndValidateLicenseKey("lic-lO8j4-ct4an-k7f24-snaxw-sqfez-" + chk01);
    CHECK(parsedLookalike.valid, "I/L->1 and O->0 normalized in suffix while LIC prefix preserved");
    CHECK(parsedLookalike.prefix == "LIC", "prefix LIC preserved");

    // Single-char typo rejected
    auto badTypo = sls::parseAndValidateLicenseKey("PRO-008J5-CT4AN-K7F24-SNAXW-SQFEZ-" + check);
    CHECK(!badTypo.valid && badTypo.reason == "INVALID_CHECKSUM", "typo rejected");

    // Adjacent transposition rejected
    auto badSwap = sls::parseAndValidateLicenseKey("PRO-0084J-CT4AN-K7F24-SNAXW-SQFEZ-" + check);
    CHECK(!badSwap.valid && badSwap.reason == "INVALID_CHECKSUM", "transposition rejected");
}

// 7. Strict Bounded RFC 8259 JSON Parser
void testStrictJsonParser() {
    auto ok = sls::parseJsonStrict("{\"a\":1,\"b\":\"hello\\uD83D\\uDE00\",\"c\":[true,false,null,-0]}");
    CHECK(ok.ok && ok.value.isObject(), "valid JSON parsed");
    CHECK(ok.value.getInt64("a").value_or(0) == 1, "int field");
    CHECK(ok.value.getString("b").value_or("") == "hello\xF0\x9F\x98\x80", "surrogate pair decoded to UTF-8");

    // Reject trailing junk, leading zero, control char, lone surrogate, duplicate key
    CHECK(!sls::parseJsonStrict("{\"a\":1} junk").ok, "reject trailing junk");
    CHECK(!sls::parseJsonStrict("{\"a\":01}").ok, "reject leading zero");
    CHECK(!sls::parseJsonStrict("{\"a\":\"\x01\"}").ok, "reject unescaped control char");
    CHECK(!sls::parseJsonStrict("{\"a\":\"\\uD800\"}").ok, "reject lone high surrogate");
    CHECK(!sls::parseJsonStrict("{\"a\":1,\"a\":2}").ok, "reject duplicate keys");
    CHECK(!sls::parseJsonStrict(std::string("{\"a\":\"\xFF\xFE\"}")).ok, "reject invalid UTF-8");

    // Depth limit > 64 rejected
    std::string deep(70, '[');
    deep += std::string(70, ']');
    CHECK(!sls::parseJsonStrict(deep).ok, "reject nesting depth > 64");

    // Max bytes limit rejected
    sls::JsonParseOptions smallOpts;
    smallOpts.maxBytes = 16;
    CHECK(!sls::parseJsonStrict("{\"key\":\"value_exceeding_16_bytes\"}", smallOpts).ok, "reject > maxBytes");
}

// 8. RFC 8785 JCS Canonical JSON Serializer
void testCanonicalJsonJcs() {
    // Key ordering by UTF-16 code units:
    // U+1F600 (surrogate 0xD83D 0xDE00) MUST sort BEFORE U+E000 (0xE000) in UTF-16,
    // even though in UTF-8 bytes 0xF0 > 0xEE!
    sls::JsonValue obj = sls::JsonValue::makeObject();
    obj.set("\xEE\x80\x80", sls::JsonValue::makeInt(2));     // U+E000
    obj.set("\xF0\x9F\x98\x80", sls::JsonValue::makeInt(1)); // U+1F600
    obj.set("slash", sls::JsonValue::makeString("a/b/c"));
    obj.set("negzero", sls::JsonValue::makeDouble(-0.0));
    obj.set("small", sls::JsonValue::makeDouble(1e-7));
    obj.set("big", sls::JsonValue::makeDouble(1e21));

    auto canon = sls::serializeCanonicalJson(obj);
    CHECK(canon.has_value(), "JCS serialize succeeded");
    CHECK(*canon == "{\"big\":1e+21,\"negzero\":0,\"slash\":\"a/b/c\",\"small\":1e-7,\"\xF0\x9F\x98\x80\":1,\"\xEE\x80\x80\":2}",
          "RFC 8785 exact UTF-16 key order, -0->0, ES6 numbers, unescaped /");
}

// 9. Cross-Platform HWID Collector
void testHwidCollector() {
    auto hw = sls::collectHardwareProfile();
    CHECK(hw.fingerprint.size() == 64, "fingerprint is 64-hex");
    CHECK(sls::isValidSha256Hex(hw.fingerprint), "fingerprint valid hex");
    CHECK(!sls::isForbiddenHardwarePlaceholder(hw.fingerprint), "fingerprint not placeholder");
    CHECK(!hw.components.empty(), "at least one hardware component");
    CHECK(hw.cores >= 1, "cores >= 1");
    CHECK(!hw.platform.empty(), "platform non-empty");
    CHECK(sls::isForbiddenHardwarePlaceholder("PLACEHOLDER_HWID"), "detects forbidden placeholder");
    CHECK(sls::isForbiddenHardwarePlaceholder("admin_hwid_placeholder"), "detects admin placeholder");

    auto j = sls::hardwareProfileToJson(hw);
    CHECK(j.getString("fingerprint").value_or("") == hw.fingerprint, "HWID JSON roundtrip");
}

// 10. Offline .lic Certificate Verification (All 4 Domains, Both Algs)
void testOfflineLicenseCerts() {
    auto kp = sls::ed25519GenerateKeyPair();
    CHECK(kp.has_value(), "keygen");
    sls::Ed25519KeyRing kr;
    kr.addRawKey(kp->publicKey);

    const std::string body = "008J4CT4ANK7F24SNAXWSQFEZ";
    const std::string chk = sls::computeLicenseKeyCheck("SLS", body);
    const std::string licKey = "SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-" + chk;
    const std::string fp = sls::sha256Hex("test-machine-hwid-12345");
    const int64_t now = sls::currentWallTimeMs();

    auto makePayload = [&](const std::string& domain, bool withFp) {
        sls::JsonValue p = sls::JsonValue::makeObject();
        p.set("schema", sls::JsonValue::makeInt(1));
        p.set("type", sls::JsonValue::makeString(domain));
        p.set("issued_at", sls::JsonValue::makeInt(now - 5000));
        p.set("expires_at", sls::JsonValue::makeInt(now + 86400000));
        p.set("cert_ttl_expires_at", sls::JsonValue::makeInt(now + 3600000));
        p.set("revocation_epoch", sls::JsonValue::makeInt(3));
        p.set("license_id", sls::JsonValue::makeString("lic-uuid-1"));
        p.set("product_id", sls::JsonValue::makeString("prod-uuid-1"));
        p.set("policy_id", sls::JsonValue::makeString("pol-uuid-1"));
        p.set("license_type", sls::JsonValue::makeString("SUBSCRIPTION"));
        p.set("entitlements", sls::JsonValue::makeArray({sls::JsonValue::makeString("pro")}));
        p.set("variables", sls::JsonValue::makeObject());
        p.set("machine_fingerprint", withFp ? sls::JsonValue::makeString(fp) : sls::JsonValue::makeNull());
        p.set("max_uses", sls::JsonValue::makeNull());
        p.set("nonce", sls::JsonValue::makeString("test-nonce-1234567890"));
        if (domain == "refresh") {
            p.set("refresh_seq", sls::JsonValue::makeInt(5));
        }
        return p;
    };

    // Test all 4 domains with BOTH aes-256-gcm+ed25519 and base64+ed25519
    for (const char* domCstr : {"license", "machine", "borrow", "refresh"}) {
        const std::string dom(domCstr);
        const bool needsFp = (dom == "machine" || dom == "borrow");
        for (const char* algCstr : {"aes-256-gcm+ed25519", "base64+ed25519"}) {
            const std::string alg(algCstr);
            auto pem = sls::createOfflineCertPem(makePayload(dom, needsFp), *kp, alg, licKey);
            CHECK(pem.has_value(), "create offline cert " + dom + "/" + alg);

            sls::OfflineCertVerifyOptions vo;
            vo.expectedDomain = "auto";
            vo.licenseKey = licKey;
            if (needsFp) vo.fingerprint = fp;
            vo.nowMs = now;
            vo.minRevocationEpoch = 2;
            if (dom == "refresh") vo.lastRefreshSeq = 4;

            auto vr = sls::verifyOfflineCertPem(*pem, kr, vo);
            CHECK(vr.valid && vr.domain == dom && vr.alg == alg, "verify valid " + dom + "/" + alg);

            // Domain mismatch detection
            sls::OfflineCertVerifyOptions wrongDom = vo;
            wrongDom.expectedDomain = (dom == "license") ? "machine" : "license";
            auto vrDom = sls::verifyOfflineCertPem(*pem, kr, wrongDom);
            CHECK(!vrDom.valid && vrDom.reason == "DOMAIN_MISMATCH", "detect DOMAIN_MISMATCH");
        }
    }

    // Encrypted machine cert fails with wrong key or wrong fingerprint
    auto machPem = sls::createOfflineCertPem(
        makePayload("machine", true), *kp, "aes-256-gcm+ed25519", licKey);
    sls::OfflineCertVerifyOptions badFp;
    badFp.licenseKey = licKey;
    badFp.fingerprint = sls::sha256Hex("other-machine");
    badFp.nowMs = now;
    auto vrBadFp = sls::verifyOfflineCertPem(*machPem, kr, badFp);
    CHECK(!vrBadFp.valid && vrBadFp.reason == "DECRYPTION_FAILED", "wrong fp fails GCM decrypt");

    // Epoch revocation & stale refresh_seq & expiry checks
    auto refPem = sls::createOfflineCertPem(
        makePayload("refresh", false), *kp, "base64+ed25519");
    sls::OfflineCertVerifyOptions staleOpts;
    staleOpts.nowMs = now;
    staleOpts.lastRefreshSeq = 5;
    auto vrStale = sls::verifyOfflineCertPem(*refPem, kr, staleOpts);
    CHECK(!vrStale.valid && vrStale.reason == "STALE_REFRESH_SEQ", "detect STALE_REFRESH_SEQ");

    // Negative / non-integer refresh_seq MUST fail closed with STALE_REFRESH_SEQ even when lastRefreshSeq < 0
    {
        sls::OfflineCertVerifyOptions negLastOpts;
        negLastOpts.nowMs = now;
        negLastOpts.lastRefreshSeq = -10;

        auto negSeqPayload = makePayload("refresh", false);
        negSeqPayload.set("refresh_seq", sls::JsonValue::makeInt(-1));
        auto negSeqPem = sls::createOfflineCertPem(negSeqPayload, *kp, "base64+ed25519");
        CHECK(negSeqPem.has_value(), "create negative refresh_seq cert");
        auto vrNegSeq = sls::verifyOfflineCertPem(*negSeqPem, kr, negLastOpts);
        CHECK(!vrNegSeq.valid && vrNegSeq.reason == "STALE_REFRESH_SEQ",
              "negative refresh_seq rejected fail-closed");

        auto strSeqPayload = makePayload("refresh", false);
        strSeqPayload.set("refresh_seq", sls::JsonValue::makeString("999"));
        auto strSeqPem = sls::createOfflineCertPem(strSeqPayload, *kp, "base64+ed25519");
        CHECK(strSeqPem.has_value(), "create string refresh_seq cert");
        auto vrStrSeq = sls::verifyOfflineCertPem(*strSeqPem, kr, staleOpts);
        CHECK(!vrStrSeq.valid && vrStrSeq.reason == "STALE_REFRESH_SEQ",
              "string refresh_seq rejected fail-closed");

        auto dblSeqPayload = makePayload("refresh", false);
        dblSeqPayload.set("refresh_seq", sls::JsonValue::makeDouble(9.5));
        auto dblSeqPem = sls::createOfflineCertPem(dblSeqPayload, *kp, "base64+ed25519");
        CHECK(dblSeqPem.has_value(), "create float refresh_seq cert");
        auto vrDblSeq = sls::verifyOfflineCertPem(*dblSeqPem, kr, staleOpts);
        CHECK(!vrDblSeq.valid && vrDblSeq.reason == "STALE_REFRESH_SEQ",
              "float refresh_seq rejected fail-closed");

        // 3-runtime safe-integer boundary parity (JS Number.MAX_SAFE_INTEGER = 9007199254740991)
        constexpr int64_t kMaxSafeInt = 9007199254740991LL;

        // Boundary 9007199254740991 MUST be accepted cleanly
        auto maxSafeSeqPayload = makePayload("refresh", false);
        maxSafeSeqPayload.set("refresh_seq", sls::JsonValue::makeInt(kMaxSafeInt));
        auto maxSafeSeqPem = sls::createOfflineCertPem(maxSafeSeqPayload, *kp, "base64+ed25519");
        CHECK(maxSafeSeqPem.has_value(), "create MAX_SAFE_INTEGER refresh_seq cert");
        sls::OfflineCertVerifyOptions maxSafeOpts;
        maxSafeOpts.nowMs = now;
        maxSafeOpts.lastRefreshSeq = kMaxSafeInt - 1;
        auto vrMaxSafe = sls::verifyOfflineCertPem(*maxSafeSeqPem, kr, maxSafeOpts);
        CHECK(vrMaxSafe.valid, "MAX_SAFE_INTEGER refresh_seq accepted cleanly");

        // MAX_SAFE_INTEGER + 1 (9007199254740992) and + 2 (9007199254740993) MUST fail closed with STALE_REFRESH_SEQ
        sls::OfflineCertVerifyOptions zeroLastOpts;
        zeroLastOpts.nowMs = now;
        zeroLastOpts.lastRefreshSeq = 0;
        for (int64_t unsafeSeq : {kMaxSafeInt + 1, kMaxSafeInt + 2}) {
            auto unsafeSeqPayload = makePayload("refresh", false);
            unsafeSeqPayload.set("refresh_seq", sls::JsonValue::makeInt(unsafeSeq));
            auto unsafeSeqPem = sls::createOfflineCertPem(unsafeSeqPayload, *kp, "base64+ed25519");
            CHECK(unsafeSeqPem.has_value(), "create unsafe refresh_seq cert");
            auto vrUnsafeSeq = sls::verifyOfflineCertPem(*unsafeSeqPem, kr, zeroLastOpts);
            CHECK(!vrUnsafeSeq.valid && vrUnsafeSeq.reason == "STALE_REFRESH_SEQ",
                  "unsafe refresh_seq > 2^53-1 rejected with STALE_REFRESH_SEQ");
        }

        // Timestamp/epoch fields > MAX_SAFE_INTEGER MUST fail closed with MALFORMED_ENVELOPE
        sls::OfflineCertVerifyOptions basicOpts;
        basicOpts.nowMs = now;
        for (const char* fieldName :
             {"revocation_epoch", "cert_ttl_expires_at", "issued_at", "expires_at", "consumable_until"}) {
            auto unsafeTsPayload = makePayload("license", false);
            unsafeTsPayload.set(fieldName, sls::JsonValue::makeInt(kMaxSafeInt + 2));
            auto unsafeTsPem = sls::createOfflineCertPem(unsafeTsPayload, *kp, "base64+ed25519");
            CHECK(unsafeTsPem.has_value(), std::string("create unsafe ") + fieldName + " cert");
            auto vrUnsafeTs = sls::verifyOfflineCertPem(*unsafeTsPem, kr, basicOpts);
            CHECK(!vrUnsafeTs.valid && vrUnsafeTs.reason == "MALFORMED_ENVELOPE",
                  std::string("unsafe ") + fieldName + " > 2^53-1 rejected with MALFORMED_ENVELOPE");
        }
    }

    sls::OfflineCertVerifyOptions revOpts;
    revOpts.nowMs = now;
    revOpts.minRevocationEpoch = 4;
    auto vrRev = sls::verifyOfflineCertPem(*refPem, kr, revOpts);
    CHECK(!vrRev.valid && vrRev.reason == "REVOKED_BY_EPOCH", "detect REVOKED_BY_EPOCH");

    sls::OfflineCertVerifyOptions expOpts;
    expOpts.nowMs = now + 4000000;
    auto vrExp = sls::verifyOfflineCertPem(*refPem, kr, expOpts);
    CHECK(!vrExp.valid && vrExp.reason == "CERT_EXPIRED", "detect CERT_EXPIRED");

    // C4 (T3-20): Domain-matched PEM headers, mismatched/unknown header rejection, and ISO-8601 UTC expires_at
    CHECK(machPem->rfind("-----BEGIN MACHINE CERTIFICATE-----\n", 0) == 0, "machine cert uses MACHINE CERTIFICATE header");
    CHECK(refPem->rfind("-----BEGIN REFRESH CERTIFICATE-----\n", 0) == 0, "refresh cert uses REFRESH CERTIFICATE header");

    // Mismatched BEGIN/END header rejected fail-closed
    std::string mismatchedPem = *machPem;
    const size_t endPos = mismatchedPem.find("-----END MACHINE CERTIFICATE-----");
    CHECK(endPos != std::string::npos, "find machine footer");
    mismatchedPem.replace(endPos, std::strlen("-----END MACHINE CERTIFICATE-----"), "-----END LICENSE CERTIFICATE-----");
    sls::OfflineCertVerifyOptions mismatchOpts;
    mismatchOpts.licenseKey = licKey;
    mismatchOpts.fingerprint = fp;
    mismatchOpts.nowMs = now;
    auto vrMismatch = sls::verifyOfflineCertPem(mismatchedPem, kr, mismatchOpts);
    CHECK(!vrMismatch.valid && vrMismatch.reason == "MALFORMED_PEM", "mismatched PEM header/footer rejected");

    // Unknown PEM label rejected fail-closed
    std::string unknownLabelPem = *machPem;
    const size_t beginPos = unknownLabelPem.find("-----BEGIN MACHINE CERTIFICATE-----");
    const size_t endPos2 = unknownLabelPem.find("-----END MACHINE CERTIFICATE-----");
    unknownLabelPem.replace(endPos2, std::strlen("-----END MACHINE CERTIFICATE-----"), "-----END PRIVATE KEY-----");
    unknownLabelPem.replace(beginPos, std::strlen("-----BEGIN MACHINE CERTIFICATE-----"), "-----BEGIN PRIVATE KEY-----");
    auto vrUnknownLabel = sls::verifyOfflineCertPem(unknownLabelPem, kr, mismatchOpts);
    CHECK(!vrUnknownLabel.valid && vrUnknownLabel.reason == "MALFORMED_PEM", "unknown PEM label rejected");

    // ISO-8601 UTC expires_at: valid future, expired past, leap day, invalid non-leap day, garbage, boolean
    const int64_t fixedNowMs = 1796860800000LL; // 2026-12-10T00:00:00.000Z
    auto makeIsoPayload = [&](const sls::JsonValue& expiresField) {
        sls::JsonValue p = makePayload("machine", true);
        p.set("issued_at", sls::JsonValue::makeInt(fixedNowMs - 1000));
        p.set("cert_ttl_expires_at", sls::JsonValue::makeInt(fixedNowMs + 86400000));
        p.set("expires_at", expiresField);
        return p;
    };
    sls::OfflineCertVerifyOptions isoOpts;
    isoOpts.expectedDomain = "machine";
    isoOpts.licenseKey = licKey;
    isoOpts.fingerprint = fp;
    isoOpts.nowMs = fixedNowMs;

    auto isoValidPem = sls::createOfflineCertPem(
        makeIsoPayload(sls::JsonValue::makeString("2026-12-11T00:00:00.000Z")),
        *kp, "aes-256-gcm+ed25519", licKey);
    CHECK(isoValidPem.has_value(), "create ISO expires_at cert");
    auto vrIsoValid = sls::verifyOfflineCertPem(*isoValidPem, kr, isoOpts);
    CHECK(vrIsoValid.valid && vrIsoValid.payload.has_value() &&
          vrIsoValid.payload->expiresAt.value_or(0) == fixedNowMs + 86400000LL,
          "ISO-8601 UTC expires_at parsed accurately to epoch ms");

    auto isoExpiredPem = sls::createOfflineCertPem(
        makeIsoPayload(sls::JsonValue::makeString("2026-12-09T23:59:59.999Z")),
        *kp, "base64+ed25519");
    auto vrIsoExpired = sls::verifyOfflineCertPem(*isoExpiredPem, kr, isoOpts);
    CHECK(!vrIsoExpired.valid && vrIsoExpired.reason == "LICENSE_EXPIRED", "expired ISO-8601 triggers LICENSE_EXPIRED");

    sls::OfflineCertVerifyOptions leapOpts = isoOpts;
    leapOpts.nowMs = 1709209845000LL; // 2024-02-29T12:30:45.000Z (500ms before expiry)
    auto leapPayload = makePayload("machine", true);
    leapPayload.set("issued_at", sls::JsonValue::makeInt(1709209844000LL));
    leapPayload.set("cert_ttl_expires_at", sls::JsonValue::makeInt(1709213445000LL));
    leapPayload.set("expires_at", sls::JsonValue::makeString("2024-02-29T12:30:45.5Z"));
    auto leapValidPem = sls::createOfflineCertPem(leapPayload, *kp, "base64+ed25519");
    auto vrLeapValid = sls::verifyOfflineCertPem(*leapValidPem, kr, leapOpts);
    CHECK(vrLeapValid.valid && vrLeapValid.payload->expiresAt.value_or(0) == 1709209845500LL,
          "leap-year ISO-8601 fractional second parsed accurately");

    for (const char* badIso : {
             "2026-02-29T00:00:00Z",
             "not-a-date",
             "",
             "2026-13-01T00:00:00Z",
             "2026-01-01T00:00:00+02:00",
             "2099-01-01T00:00:00+02:00",
             "2099-01-01T00:00:00-05:00",
             "2099-01-01T00:00:00+00:00"}) {
        auto badIsoPem = sls::createOfflineCertPem(
            makeIsoPayload(sls::JsonValue::makeString(badIso)),
            *kp, "base64+ed25519");
        auto vrBadIso = sls::verifyOfflineCertPem(*badIsoPem, kr, isoOpts);
        CHECK(!vrBadIso.valid && vrBadIso.reason == "MALFORMED_ENVELOPE",
              std::string("invalid or non-UTC ISO-8601 fails closed: ") + badIso);
    }

    // PEM armor domain-swap attack rejected with DOMAIN_MISMATCH under both auto and explicit domain
    {
        auto licPemOrig = sls::createOfflineCertPem(
            makePayload("license", false), *kp, "aes-256-gcm+ed25519", licKey);
        CHECK(licPemOrig.has_value(), "create license cert for swap test");
        std::string swappedLicToMach = *licPemOrig;
        const size_t bPos = swappedLicToMach.find("-----BEGIN LICENSE CERTIFICATE-----");
        const size_t ePos = swappedLicToMach.find("-----END LICENSE CERTIFICATE-----");
        CHECK(bPos != std::string::npos && ePos != std::string::npos, "find license PEM headers");
        swappedLicToMach.replace(ePos, std::strlen("-----END LICENSE CERTIFICATE-----"), "-----END MACHINE CERTIFICATE-----");
        swappedLicToMach.replace(bPos, std::strlen("-----BEGIN LICENSE CERTIFICATE-----"), "-----BEGIN MACHINE CERTIFICATE-----");

        sls::OfflineCertVerifyOptions swapAuto;
        swapAuto.expectedDomain = "auto";
        swapAuto.licenseKey = licKey;
        swapAuto.fingerprint = fp;
        swapAuto.nowMs = now;
        auto vrSwapAuto = sls::verifyOfflineCertPem(swappedLicToMach, kr, swapAuto);
        CHECK(!vrSwapAuto.valid && vrSwapAuto.reason == "DOMAIN_MISMATCH",
              "license cert re-armored as MACHINE CERTIFICATE fails DOMAIN_MISMATCH (auto)");

        sls::OfflineCertVerifyOptions swapExplicit = swapAuto;
        swapExplicit.expectedDomain = "license";
        auto vrSwapExp = sls::verifyOfflineCertPem(swappedLicToMach, kr, swapExplicit);
        CHECK(!vrSwapExp.valid && vrSwapExp.reason == "DOMAIN_MISMATCH",
              "license cert re-armored as MACHINE CERTIFICATE fails DOMAIN_MISMATCH (explicit)");
    }

    // Fractional float, negative, and wrong-type expires_at / issued_at / cert_ttl_expires_at / consumable_until fail closed
    {
        auto floatExpPem = sls::createOfflineCertPem(
            makeIsoPayload(sls::JsonValue::makeDouble(static_cast<double>(fixedNowMs) + 60000.5)),
            *kp, "base64+ed25519");
        auto vrFloatExp = sls::verifyOfflineCertPem(*floatExpPem, kr, isoOpts);
        CHECK(!vrFloatExp.valid && vrFloatExp.reason == "MALFORMED_ENVELOPE",
              "float expires_at fails closed");

        auto negExpPem = sls::createOfflineCertPem(
            makeIsoPayload(sls::JsonValue::makeInt(-1)),
            *kp, "base64+ed25519");
        auto vrNegExp = sls::verifyOfflineCertPem(*negExpPem, kr, isoOpts);
        CHECK(!vrNegExp.valid && vrNegExp.reason == "MALFORMED_ENVELOPE",
              "negative numeric expires_at fails closed");

        auto checkBadField = [&](const std::string& field, const sls::JsonValue& badVal, const char* label) {
            sls::JsonValue p = makeIsoPayload(sls::JsonValue::makeString("2026-12-11T00:00:00.000Z"));
            p.set(field, badVal);
            auto pem = sls::createOfflineCertPem(p, *kp, "base64+ed25519");
            CHECK(pem.has_value(), std::string("create bad field cert: ") + label);
            auto vr = sls::verifyOfflineCertPem(*pem, kr, isoOpts);
            CHECK(!vr.valid && vr.reason == "MALFORMED_ENVELOPE",
                  std::string("malformed timestamp field fails closed: ") + label);
        };

        checkBadField("issued_at", sls::JsonValue::makeString("2020-01-01T00:00:00Z"), "issued_at string");
        checkBadField("issued_at", sls::JsonValue::makeDouble(static_cast<double>(fixedNowMs) - 100.5), "issued_at float");
        checkBadField("issued_at", sls::JsonValue::makeInt(-1), "issued_at negative");
        checkBadField("cert_ttl_expires_at", sls::JsonValue::makeString("2020-01-01T00:00:00Z"), "cert_ttl string");
        checkBadField("cert_ttl_expires_at", sls::JsonValue::makeDouble(static_cast<double>(fixedNowMs) + 100.5), "cert_ttl float");
        checkBadField("cert_ttl_expires_at", sls::JsonValue::makeInt(-1), "cert_ttl negative");
        checkBadField("cert_ttl_expires_at", sls::JsonValue::makeBool(true), "cert_ttl bool");
        checkBadField("cert_ttl_expires_at", sls::JsonValue::makeObject(), "cert_ttl object");
        checkBadField("consumable_until", sls::JsonValue::makeString("2020-01-01T00:00:00Z"), "consumable_until string");
        checkBadField("consumable_until", sls::JsonValue::makeDouble(static_cast<double>(fixedNowMs) + 100.5), "consumable_until float");
        checkBadField("consumable_until", sls::JsonValue::makeInt(-1), "consumable_until negative");
        checkBadField("consumable_until", sls::JsonValue::makeBool(false), "consumable_until bool");
        checkBadField("consumable_until", sls::JsonValue::makeObject(), "consumable_until object");
    }

    auto badTypePem = sls::createOfflineCertPem(
        makeIsoPayload(sls::JsonValue::makeBool(true)),
        *kp, "base64+ed25519");
    auto vrBadType = sls::verifyOfflineCertPem(*badTypePem, kr, isoOpts);
    CHECK(!vrBadType.valid && vrBadType.reason == "MALFORMED_ENVELOPE", "non-number/non-string expires_at fails closed");

    // C1-I2-02: Omitted or non-string machine_fingerprint MUST fail closed with FINGERPRINT_MISMATCH
    // (3-runtime parity with @sls/core & @sls/sdk-node), while JSON null (unbound) passes cleanly.
    {
        sls::OfflineCertVerifyOptions fpCheckOpts;
        fpCheckOpts.expectedDomain = "license";
        fpCheckOpts.nowMs = now;

        // JSON null (unbound cert) passes cleanly even without caller fingerprint
        auto unboundPayload = makePayload("license", false);
        auto unboundPem = sls::createOfflineCertPem(unboundPayload, *kp, "base64+ed25519");
        CHECK(unboundPem.has_value(), "create unbound null machine_fingerprint cert");
        auto vrUnbound = sls::verifyOfflineCertPem(*unboundPem, kr, fpCheckOpts);
        CHECK(vrUnbound.valid, "JSON null machine_fingerprint passes cleanly");

        // Omitted machine_fingerprint fails closed with FINGERPRINT_MISMATCH (even if caller passes fingerprint)
        auto omittedPayload = makePayload("license", false);
        omittedPayload.objectVal.erase("machine_fingerprint");
        auto omittedPem = sls::createOfflineCertPem(omittedPayload, *kp, "base64+ed25519");
        CHECK(omittedPem.has_value(), "create omitted machine_fingerprint cert");
        auto vrOmittedNoOpt = sls::verifyOfflineCertPem(*omittedPem, kr, fpCheckOpts);
        CHECK(!vrOmittedNoOpt.valid && vrOmittedNoOpt.reason == "FINGERPRINT_MISMATCH",
              "omitted machine_fingerprint rejected with FINGERPRINT_MISMATCH (no caller fp)");
        sls::OfflineCertVerifyOptions fpCheckWithOpt = fpCheckOpts;
        fpCheckWithOpt.fingerprint = fp;
        auto vrOmittedWithOpt = sls::verifyOfflineCertPem(*omittedPem, kr, fpCheckWithOpt);
        CHECK(!vrOmittedWithOpt.valid && vrOmittedWithOpt.reason == "FINGERPRINT_MISMATCH",
              "omitted machine_fingerprint rejected with FINGERPRINT_MISMATCH (with caller fp)");

        // Non-string machine_fingerprint types (123, true, {}, []) fail closed with FINGERPRINT_MISMATCH
        auto checkNonStringFp = [&](const sls::JsonValue& val, const char* label) {
            auto badFpPayload = makePayload("license", false);
            badFpPayload.set("machine_fingerprint", val);
            auto badFpPem = sls::createOfflineCertPem(badFpPayload, *kp, "base64+ed25519");
            CHECK(badFpPem.has_value(), std::string("create non-string machine_fingerprint cert: ") + label);
            auto vrNoOpt = sls::verifyOfflineCertPem(*badFpPem, kr, fpCheckOpts);
            CHECK(!vrNoOpt.valid && vrNoOpt.reason == "FINGERPRINT_MISMATCH",
                  std::string("non-string machine_fingerprint fails closed (no opt): ") + label);
            auto vrWithOpt = sls::verifyOfflineCertPem(*badFpPem, kr, fpCheckWithOpt);
            CHECK(!vrWithOpt.valid && vrWithOpt.reason == "FINGERPRINT_MISMATCH",
                  std::string("non-string machine_fingerprint fails closed (with opt): ") + label);
        };
        checkNonStringFp(sls::JsonValue::makeInt(123), "int 123");
        checkNonStringFp(sls::JsonValue::makeBool(true), "bool true");
        checkNonStringFp(sls::JsonValue::makeObject(), "object {}");
        checkNonStringFp(sls::JsonValue::makeArray(), "array []");

        // Empty string machine_fingerprint requires empty trimmed caller fingerprint (matches JS runtimes)
        auto emptyFpPayload = makePayload("license", false);
        emptyFpPayload.set("machine_fingerprint", sls::JsonValue::makeString(""));
        auto emptyFpPem = sls::createOfflineCertPem(emptyFpPayload, *kp, "base64+ed25519");
        CHECK(emptyFpPem.has_value(), "create empty string machine_fingerprint cert");
        auto vrEmptyNoOpt = sls::verifyOfflineCertPem(*emptyFpPem, kr, fpCheckOpts);
        CHECK(!vrEmptyNoOpt.valid && vrEmptyNoOpt.reason == "FINGERPRINT_MISMATCH",
              "empty string machine_fingerprint fails without caller fp");
        auto vrEmptyWrongOpt = sls::verifyOfflineCertPem(*emptyFpPem, kr, fpCheckWithOpt);
        CHECK(!vrEmptyWrongOpt.valid && vrEmptyWrongOpt.reason == "FINGERPRINT_MISMATCH",
              "empty string machine_fingerprint fails with non-empty caller fp");

        // Whitespace-padded caller fingerprint matches trimmed on both plaintext and encrypted certs
        sls::OfflineCertVerifyOptions trimPlainOpts;
        trimPlainOpts.expectedDomain = "machine";
        trimPlainOpts.fingerprint = "  " + fp + "  ";
        trimPlainOpts.nowMs = now;
        auto plainMachPem = sls::createOfflineCertPem(makePayload("machine", true), *kp, "base64+ed25519");
        CHECK(plainMachPem.has_value(), "create plaintext machine cert for trim check");
        CHECK(sls::verifyOfflineCertPem(*plainMachPem, kr, trimPlainOpts).valid,
              "whitespace-padded caller fp matches plaintext cert");

        sls::OfflineCertVerifyOptions trimEncOpts = trimPlainOpts;
        trimEncOpts.licenseKey = licKey;
        CHECK(sls::verifyOfflineCertPem(*machPem, kr, trimEncOpts).valid,
              "whitespace-padded caller fp matches encrypted cert");
    }
}

// 11. Monotonic ClockGuard + Mode-0600 HMAC Watermark
void testClockGuard() {
    const std::string wmPath = "/tmp/sls_cpp_test_wm_" + std::to_string(sls::currentWallTimeMs()) + ".json";
    std::remove(wmPath.c_str());

    const int64_t t0 = sls::currentWallTimeMs();
    std::string reason;
    {
        sls::ClockGuard g(wmPath, "machine-salt-1", 1000);
        CHECK(g.checkAndAdvance(t0, reason), "initial watermark advance");
        CHECK(g.checkAndAdvance(t0 + 5000, reason), "forward advance");
        // Rollback beyond skew detected!
        CHECK(!g.checkAndAdvance(t0 - 5000, reason) && reason == "CLOCK_ROLLBACK_DETECTED",
              "in-process rollback detected");
    }

#ifndef _WIN32
    struct stat st{};
    CHECK(stat(wmPath.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "watermark file mode 0600");
#endif

    // Fresh ClockGuard instance reads persisted watermark and rejects rollback
    {
        sls::ClockGuard g2(wmPath, "machine-salt-1", 1000);
        CHECK(!g2.checkAndAdvance(t0, reason) && reason == "CLOCK_ROLLBACK_DETECTED",
              "persisted rollback detected");
    }

    // Tampered watermark file is rejected!
    {
        std::ofstream ofs(wmPath, std::ios::binary | std::ios::trunc);
        ofs << "{\"hmac\":\"0000\",\"last_utc_ms\":1}\n";
    }
    {
        sls::ClockGuard g3(wmPath, "machine-salt-1", 1000);
        CHECK(!g3.checkAndAdvance(t0 + 10000, reason) && reason == "CLOCK_ROLLBACK_DETECTED",
              "tampered watermark detected");
    }

    std::remove(wmPath.c_str());
}

// 12. Real Loopback OpenSSL 3 TLS 1.3 Server with Self-Signed CA:FALSE Cert (Matching generate-certs.mjs)
void testLoopbackTlsPinAndSelfSignedCa() {
#ifndef _WIN32
    // Generate self-signed ECDSA P-256 cert with CA:FALSE & SAN=IP:127.0.0.1,DNS:localhost
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    CHECK(pkey != nullptr, "EC P-256 keygen");

    X509* cert = X509_new();
    CHECK(cert != nullptr, "X509_new");
    X509_set_version(cert, 2); // v3
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, pkey);
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(cert, name);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, cert, cert, nullptr, nullptr, 0);
    auto addExt = [&](int nid, const char* val) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, val);
        if (ext) {
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    };
    addExt(NID_basic_constraints, "critical,CA:FALSE");
    addExt(NID_key_usage, "critical,digitalSignature");
    addExt(NID_ext_key_usage, "serverAuth");
    addExt(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
    CHECK(X509_sign(cert, pkey, EVP_sha256()) > 0, "self-sign cert");

    // Compute SPKI SHA-256 hex
    X509_PUBKEY* xpk = X509_get_X509_PUBKEY(cert);
    int spkiLen = i2d_X509_PUBKEY(xpk, nullptr);
    std::vector<uint8_t> spkiDer(static_cast<size_t>(spkiLen));
    unsigned char* pSpki = spkiDer.data();
    i2d_X509_PUBKEY(xpk, &pSpki);
    const std::string spkiHex = sls::sha256Hex(spkiDer.data(), spkiDer.size());

    // Write cert & another dummy cert to /tmp
    const std::string certPath = "/tmp/sls_test_self_ca_" + std::to_string(sls::currentWallTimeMs()) + ".crt";
    const std::string wrongCaPath = "/tmp/sls_test_wrong_ca_" + std::to_string(sls::currentWallTimeMs()) + ".crt";
    {
        FILE* f = std::fopen(certPath.c_str(), "wb");
        CHECK(f != nullptr, "open cert tmp");
        PEM_write_X509(f, cert);
        std::fclose(f);
    }
    {
        EVP_PKEY* otherKey = EVP_EC_gen("P-256");
        X509* otherCert = X509_new();
        X509_set_version(otherCert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(otherCert), 2);
        X509_gmtime_adj(X509_getm_notBefore(otherCert), -60);
        X509_gmtime_adj(X509_getm_notAfter(otherCert), 86400);
        X509_set_pubkey(otherCert, otherKey);
        X509_NAME* on = X509_get_subject_name(otherCert);
        X509_NAME_add_entry_by_txt(on, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("other"), -1, -1, 0);
        X509_set_issuer_name(otherCert, on);
        X509_sign(otherCert, otherKey, EVP_sha256());
        FILE* f = std::fopen(wrongCaPath.c_str(), "wb");
        PEM_write_X509(f, otherCert);
        std::fclose(f);
        X509_free(otherCert);
        EVP_PKEY_free(otherKey);
    }

    auto edKp = sls::ed25519GenerateKeyPair();
    auto edWrong = sls::ed25519GenerateKeyPair();
    auto xSrv = sls::x25519GenerateKeyPair();
    CHECK(edKp && edWrong && xSrv, "server crypto keygen");

    SSL_CTX* srvCtx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(srvCtx, TLS1_3_VERSION);
    SSL_CTX_use_certificate(srvCtx, cert);
    SSL_CTX_use_PrivateKey(srvCtx, pkey);

    int listenFd = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(::bind(listenFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0, "bind loopback");
    CHECK(::listen(listenFd, 8) == 0, "listen loopback");
    socklen_t alen = sizeof(addr);
    ::getsockname(listenFd, reinterpret_cast<struct sockaddr*>(&addr), &alen);
    uint16_t port = ntohs(addr.sin_port);

    std::atomic<bool> stopFlag{false};
    std::thread srvThread([&]() {
        while (!stopFlag.load()) {
            int cfd = ::accept(listenFd, nullptr, nullptr);
            if (cfd < 0) break;
            SSL* ssl = SSL_new(srvCtx);
            SSL_set_fd(ssl, cfd);
            if (SSL_accept(ssl) == 1) {
                auto nonce = sls::randomBase64Url(32).value();
                int64_t nowMs = sls::currentWallTimeMs();
                sls::JsonValue payload = sls::JsonValue::makeObject();
                payload.set("protocol_version", sls::JsonValue::makeInt(2));
                payload.set("server_nonce", sls::JsonValue::makeString(nonce));
                payload.set("server_time", sls::JsonValue::makeInt(nowMs));
                payload.set("server_x25519_pub", sls::JsonValue::makeString(xSrv->publicKeyB64Url));

                sls::JsonValue unsignedFrame = sls::JsonValue::makeObject();
                unsignedFrame.set("type", sls::JsonValue::makeString("SERVER_HELLO"));
                unsignedFrame.set("server_time", sls::JsonValue::makeInt(nowMs));
                unsignedFrame.set("nonce", sls::JsonValue::makeString(nonce));
                unsignedFrame.set("kid", sls::JsonValue::makeString(edKp->kid));
                unsignedFrame.set("payload", payload);

                auto canon = sls::serializeCanonicalJson(unsignedFrame).value();
                auto sig = sls::ed25519Sign(
                    reinterpret_cast<const uint8_t*>(canon.data()), canon.size(), edKp->privateKey.data()).value();
                unsignedFrame.set("signature", sls::JsonValue::makeString(sls::base64Encode(sig.data(), sig.size())));
                auto wireBody = sls::serializeCanonicalJson(unsignedFrame).value();
                uint32_t len = static_cast<uint32_t>(wireBody.size());
                uint8_t hdr[4] = {
                    static_cast<uint8_t>((len >> 24) & 0xFF),
                    static_cast<uint8_t>((len >> 16) & 0xFF),
                    static_cast<uint8_t>((len >> 8) & 0xFF),
                    static_cast<uint8_t>(len & 0xFF)
                };
                SSL_write(ssl, hdr, 4);
                SSL_write(ssl, wireBody.data(), static_cast<int>(wireBody.size()));
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(cfd);
        }
    });

    sls::Ed25519KeyRing goodKr;
    goodKr.addRawKey(edKp->publicKey);
    sls::Ed25519KeyRing badKr;
    badKr.addRawKey(edWrong->publicKey);

    // Case A: --ca matching self-signed CA:FALSE cert + matching --pin-spki -> OK!
    {
        sls::TlsSocketClient cli(goodKr);
        sls::TlsConnectOptions o;
        o.host = "127.0.0.1";
        o.port = port;
        o.caCertPath = certPath;
        o.pinSpkiSha256Hex = spkiHex;
        auto r = cli.connect(o);
        CHECK(r.ok && cli.negotiatedTlsProtocol() == "TLSv1.3", "TLS 1.3 + self-signed CA:FALSE + SPKI pin OK");
    }

    // Case B: wrong --pin-spki -> PinMismatch (4)
    {
        sls::TlsSocketClient cli(goodKr);
        sls::TlsConnectOptions o;
        o.host = "127.0.0.1";
        o.port = port;
        o.caCertPath = certPath;
        o.pinSpkiSha256Hex = std::string(64, 'a');
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::PinMismatch, "wrong SPKI pin -> PinMismatch (4)");
    }

    // Case C: wrong --ca -> TlsError (3)
    {
        sls::TlsSocketClient cli(goodKr);
        sls::TlsConnectOptions o;
        o.host = "127.0.0.1";
        o.port = port;
        o.caCertPath = wrongCaPath;
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::TlsError, "wrong CA -> TlsError (3)");
    }

    // Case D: untrusted self-signed cert with no --ca and no --pin-spki -> TlsError (3)
    {
        sls::TlsSocketClient cli(goodKr);
        sls::TlsConnectOptions o;
        o.host = "127.0.0.1";
        o.port = port;
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::TlsError, "untrusted cert -> TlsError (3)");
    }

    // Case E: valid TLS, wrong Ed25519 pubkey -> SignatureInvalid (5)
    {
        sls::TlsSocketClient cli(badKr);
        sls::TlsConnectOptions o;
        o.host = "127.0.0.1";
        o.port = port;
        o.caCertPath = certPath;
        o.pinSpkiSha256Hex = spkiHex;
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::SignatureInvalid, "wrong Ed25519 pubkey -> SignatureInvalid (5)");
    }

    stopFlag.store(true);
    ::shutdown(listenFd, SHUT_RDWR);
    ::close(listenFd);
    if (srvThread.joinable()) srvThread.join();

    SSL_CTX_free(srvCtx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    std::remove(certPath.c_str());
    std::remove(wrongCaPath.c_str());
#endif
}

// 13. Locale-independent JSON float parsing & overflow rejection
void testLocaleSafeJsonFloatParsing() {
    const char* prevLocale = std::setlocale(LC_NUMERIC, nullptr);
    std::string savedLocale = prevLocale ? std::string(prevLocale) : "C";
    struct LocaleRestore {
        std::string orig;
        ~LocaleRestore() { std::setlocale(LC_NUMERIC, orig.c_str()); }
    } restoreGuard{savedLocale};

    // Attempt switching to a comma-decimal locale if installed on the host
    for (const char* loc : {"tr_TR.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8", "es_ES.UTF-8"}) {
        if (std::setlocale(LC_NUMERIC, loc) != nullptr) {
            break;
        }
    }

    auto parsed = sls::parseJsonStrict("{\"pi\":3.14159,\"tiny\":-1.25e-4,\"nz\":-0.0}");
    CHECK(parsed.ok && parsed.value.isObject(), "locale-safe float JSON parsed");
    auto pi = parsed.value.getDouble("pi");
    auto tiny = parsed.value.getDouble("tiny");
    auto nz = parsed.value.getInt64("nz");
    CHECK(pi && std::fabs(*pi - 3.14159) < 1e-9, "pi value accurate under locale");
    CHECK(tiny && std::fabs(*tiny - (-1.25e-4)) < 1e-12, "scientific float accurate under locale");
    CHECK(nz && *nz == 0, "-0.0 normalized to 0");
    CHECK(!sls::parseJsonStrict("{\"ovf\":1e309}").ok, "overflow double rejected");
    CHECK(!sls::parseJsonStrict("{\"ovf\":-1e309}").ok, "negative overflow double rejected");
}

// 14. Reconnect without X509* leaks, Low-Order X25519 zero-send rejection,
//     waitAndMonitor invalid-duration guards & RFC 8446 TLS 1.3 KeyUpdate resilience
void testTlsHardeningRegressions() {
#ifndef _WIN32
    // Self-signed ECDSA P-256 cert with SAN=IP:127.0.0.1,DNS:localhost
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    CHECK(pkey != nullptr, "EC P-256 keygen");
    X509* cert = X509_new();
    CHECK(cert != nullptr, "X509_new");
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 42);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, pkey);
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(cert, name);
    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, cert, cert, nullptr, nullptr, 0);
    auto addExt = [&](int nid, const char* val) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, val);
        if (ext) {
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    };
    addExt(NID_basic_constraints, "critical,CA:FALSE");
    addExt(NID_key_usage, "critical,digitalSignature");
    addExt(NID_ext_key_usage, "serverAuth");
    addExt(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
    CHECK(X509_sign(cert, pkey, EVP_sha256()) > 0, "self-sign cert");

    const std::string certPath =
        "/tmp/sls_test_hardening_" + std::to_string(sls::currentWallTimeMs()) + ".crt";
    {
        FILE* f = std::fopen(certPath.c_str(), "wb");
        CHECK(f != nullptr, "open cert tmp");
        PEM_write_X509(f, cert);
        std::fclose(f);
    }

    auto edKp = sls::ed25519GenerateKeyPair();
    auto xSrv = sls::x25519GenerateKeyPair();
    CHECK(edKp && xSrv, "server keys generated");

    SSL_CTX* srvCtx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(srvCtx, TLS1_3_VERSION);
    SSL_CTX_use_certificate(srvCtx, cert);
    SSL_CTX_use_PrivateKey(srvCtx, pkey);

    int listenFd = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(::bind(listenFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0, "bind");
    CHECK(::listen(listenFd, 8) == 0, "listen");
    socklen_t alen = sizeof(addr);
    ::getsockname(listenFd, reinterpret_cast<struct sockaddr*>(&addr), &alen);
    uint16_t port = ntohs(addr.sin_port);

    auto sendSignedFrame = [&](SSL* ssl, const std::string& type, const std::string& nonce,
                               const sls::JsonValue& payload,
                               std::optional<int64_t> overrideServerTime = std::nullopt) -> bool {
        int64_t nowMs = overrideServerTime.value_or(sls::currentWallTimeMs());
        sls::JsonValue f = sls::JsonValue::makeObject();
        f.set("type", sls::JsonValue::makeString(type));
        f.set("server_time", sls::JsonValue::makeInt(nowMs));
        f.set("nonce", sls::JsonValue::makeString(nonce));
        f.set("kid", sls::JsonValue::makeString(edKp->kid));
        f.set("payload", payload);
        auto canon = sls::serializeCanonicalJson(f);
        if (!canon) return false;
        auto sig = sls::ed25519Sign(
            reinterpret_cast<const uint8_t*>(canon->data()), canon->size(), edKp->privateKey.data());
        if (!sig) return false;
        f.set("signature", sls::JsonValue::makeString(sls::base64Encode(sig->data(), sig->size())));
        auto body = sls::serializeCanonicalJson(f);
        if (!body) return false;
        uint32_t len = static_cast<uint32_t>(body->size());
        uint8_t hdr[4] = {
            static_cast<uint8_t>((len >> 24) & 0xFF),
            static_cast<uint8_t>((len >> 16) & 0xFF),
            static_cast<uint8_t>((len >> 8) & 0xFF),
            static_cast<uint8_t>(len & 0xFF)
        };
        return SSL_write(ssl, hdr, 4) == 4 &&
               SSL_write(ssl, body->data(), static_cast<int>(body->size())) ==
                   static_cast<int>(body->size());
    };

    auto readClientFrame = [&](SSL* ssl, sls::JsonValue& out) -> bool {
        uint8_t hdr[4] = {};
        size_t got = 0;
        while (got < 4) {
            int n = SSL_read(ssl, hdr + got, static_cast<int>(4 - got));
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        uint32_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                       (static_cast<uint32_t>(hdr[1]) << 16) |
                       (static_cast<uint32_t>(hdr[2]) << 8) |
                       static_cast<uint32_t>(hdr[3]);
        if (len == 0 || len > 65536) return false;
        std::string body(len, '\0');
        got = 0;
        while (got < len) {
            int n = SSL_read(ssl, &body[got], static_cast<int>(len - got));
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        auto parsed = sls::parseJsonStrict(body);
        if (!parsed.ok || !parsed.value.isObject()) return false;
        out = std::move(parsed.value);
        return true;
    };

    // Modes: 0 = normal hello-only, 1 = low-order all-zero X25519, 2 = KeyUpdate + logout,
    //        3 = KeyUpdate + SESSION_REVOKED, 4 = INT64_MIN server_time, 5 = (localNow - 2^63) server_time,
    //        6 = SESSION_REVOKED + post-revocation byte check (BUG-M5-C4-01 / BUG-M5-C5-01),
    //        7 = peer close_notify on HEARTBEAT (BUG-M5-C4-02),
    //        8 = partial 2B header + close_notify during waitAndMonitor (BUG-M5-C4-02),
    //        9 = tampered Ed25519 frame during waitAndMonitor (BUG-M5-C4-02),
    //       10 = DEACTIVATE_RESPONSE + immediate peer close_notify,
    //       11 = DOWNLOAD_META + valid chunk #0 + mid-download SESSION_REVOKED (BUG-M5-C5-02),
    //       12 = HEARTBEAT_RESPONSE { valid: false } + post-revocation byte check (BUG-M5-C5-03),
    //       13 = DOWNLOAD_META + bad GCM chunk #0 + trailing chunk #1 & COMPLETE (BUG-M5-C5-04),
    //       14 = tampered Ed25519 HEARTBEAT_RESPONSE (BUG-M5-C5-04),
    //       15 = mid-frame 2B header + stall on HEARTBEAT (BUG-M5-C5-04)
    std::atomic<int> mode{0};
    std::atomic<int> leakedAuthBytes{0};
    std::atomic<int> postRevBytes{0};
    std::atomic<bool> srvConnDone{false};
    std::atomic<bool> stopFlag{false};

    std::thread srvThread([&]() {
        while (!stopFlag.load()) {
            int cfd = ::accept(listenFd, nullptr, nullptr);
            if (cfd < 0) break;
            SSL* ssl = SSL_new(srvCtx);
            SSL_set_fd(ssl, cfd);
            if (SSL_accept(ssl) == 1) {
                srvConnDone.store(false);
                const int curMode = mode.load();
                const std::string srvNonce = sls::randomBase64Url(32).value();
                const std::string pubStr = (curMode == 1)
                    ? std::string(43, 'A') // 32 zero bytes in canonical base64url
                    : xSrv->publicKeyB64Url;

                std::optional<int64_t> evilTime;
                if (curMode == 4) {
                    evilTime = std::numeric_limits<int64_t>::min();
                } else if (curMode == 5) {
                    const uint64_t nowU = static_cast<uint64_t>(sls::currentWallTimeMs());
                    evilTime = static_cast<int64_t>(nowU - 0x8000000000000000ULL);
                }

                sls::JsonValue helloPayload = sls::JsonValue::makeObject();
                helloPayload.set("protocol_version", sls::JsonValue::makeInt(2));
                helloPayload.set("server_nonce", sls::JsonValue::makeString(srvNonce));
                helloPayload.set("server_time",
                                 sls::JsonValue::makeInt(evilTime.value_or(sls::currentWallTimeMs())));
                helloPayload.set("server_x25519_pub", sls::JsonValue::makeString(pubStr));
                sendSignedFrame(ssl, "SERVER_HELLO", srvNonce, helloPayload, evilTime);

                if (curMode == 1 || curMode == 4 || curMode == 5) {
                    // Verify client sends ZERO application bytes before closing!
                    uint8_t probeBuf[64];
                    int r = SSL_read(ssl, probeBuf, sizeof(probeBuf));
                    if (r > 0) {
                        leakedAuthBytes.fetch_add(r);
                    }
                } else if (curMode == 2 || curMode == 3 || (curMode >= 6 && curMode <= 15)) {
                    sls::JsonValue authReq;
                    if (readClientFrame(ssl, authReq)) {
                        std::string reqNonce = authReq.getString("nonce").value_or("");
                        std::optional<sls::SecureBuffer> sessKey;
                        if (curMode == 11 || curMode == 13) {
                            const sls::JsonValue* authPl = authReq.get("payload");
                            auto cliPubB64 = authPl ? authPl->getString("client_x25519_pub") : std::nullopt;
                            auto cliPubRaw = cliPubB64 ? sls::base64UrlDecodeStrict(*cliPubB64) : std::nullopt;
                            auto srvNonceRaw = sls::base64UrlDecodeStrict(srvNonce);
                            auto reqNonceRaw = sls::base64UrlDecodeStrict(reqNonce);
                            if (cliPubRaw && cliPubRaw->size() == 32 && srvNonceRaw && reqNonceRaw) {
                                auto shared = sls::x25519DeriveSharedSecret(
                                    xSrv->privateKey.data(), cliPubRaw->data());
                                if (shared) {
                                    sessKey = sls::deriveV2SessionKey(
                                        shared->data(),
                                        srvNonceRaw->data(), srvNonceRaw->size(),
                                        reqNonceRaw->data(), reqNonceRaw->size());
                                }
                            }
                        }

                        sls::JsonValue authResp = sls::JsonValue::makeObject();
                        authResp.set("valid", sls::JsonValue::makeBool(true));
                        authResp.set("code", sls::JsonValue::makeString("VALID"));
                        authResp.set("message", sls::JsonValue::makeString("OK"));
                        authResp.set("lease_id", sls::JsonValue::makeString("lease-ku-1"));
                        authResp.set("license_id", sls::JsonValue::makeString("lic-ku-1"));
                        authResp.set("product_id", sls::JsonValue::makeString("prod-ku-1"));
                        authResp.set("machine_id", sls::JsonValue::makeString("mach-ku-1"));
                        authResp.set("expires_at", sls::JsonValue::makeString("2099-01-01T00:00:00Z"));
                        authResp.set("heartbeat_interval_seconds", sls::JsonValue::makeInt(120));
                        authResp.set("session_encrypted", sls::JsonValue::makeBool(true));
                        sendSignedFrame(ssl, "AUTH_RESPONSE", reqNonce, authResp);

                        if (curMode == 2 || curMode == 3) {
                            // Trigger RFC 8446 TLS 1.3 post-handshake KeyUpdate while client monitors
                            std::this_thread::sleep_for(std::chrono::milliseconds(100));
                            SSL_key_update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED);
                            SSL_do_handshake(ssl);

                            std::this_thread::sleep_for(std::chrono::milliseconds(80));
                            SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED);
                            SSL_do_handshake(ssl);

                            if (curMode == 3) {
                                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                                sls::JsonValue revPayload = sls::JsonValue::makeObject();
                                revPayload.set("code", sls::JsonValue::makeString("LICENSE_REVOKED"));
                                revPayload.set("reason", sls::JsonValue::makeString("Revoked after KeyUpdate"));
                                sendSignedFrame(
                                    ssl, "SESSION_REVOKED", sls::randomBase64Url(24).value(), revPayload);
                            } else {
                                sls::JsonValue logoutReq;
                                if (readClientFrame(ssl, logoutReq)) {
                                    sls::JsonValue loResp = sls::JsonValue::makeObject();
                                    loResp.set("logged_out", sls::JsonValue::makeBool(true));
                                    sendSignedFrame(
                                        ssl, "LOGOUT_RESPONSE", logoutReq.getString("nonce").value_or(""), loResp);
                                }
                            }
                        } else if (curMode == 6) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(25));
                            sls::JsonValue revPayload = sls::JsonValue::makeObject();
                            revPayload.set("code", sls::JsonValue::makeString("ADMIN_KICK"));
                            revPayload.set("reason", sls::JsonValue::makeString("Revoked before throwing cb"));
                            sendSignedFrame(
                                ssl, "SESSION_REVOKED", sls::randomBase64Url(24).value(), revPayload);
                            struct timeval tv{};
                            tv.tv_sec = 0;
                            tv.tv_usec = 300000;
                            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                            uint8_t probeBuf[64];
                            int r = SSL_read(ssl, probeBuf, sizeof(probeBuf));
                            if (r > 0) {
                                postRevBytes.fetch_add(r);
                            }
                        } else if (curMode == 7) {
                            sls::JsonValue hbReq;
                            (void)readClientFrame(ssl, hbReq);
                            // Peer sends clean TLS close_notify without responding
                        } else if (curMode == 8) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(25));
                            const uint8_t partialHdr[2] = {0x00, 0x00};
                            (void)SSL_write(ssl, partialHdr, 2);
                            // Peer immediately sends clean TLS close_notify mid-frame
                        } else if (curMode == 9) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(25));
                            sls::JsonValue f = sls::JsonValue::makeObject();
                            f.set("type", sls::JsonValue::makeString("SESSION_REVOKED"));
                            f.set("server_time", sls::JsonValue::makeInt(sls::currentWallTimeMs()));
                            f.set("nonce", sls::JsonValue::makeString(sls::randomBase64Url(24).value()));
                            f.set("kid", sls::JsonValue::makeString(edKp->kid));
                            f.set("payload", sls::JsonValue::makeObject());
                            std::array<uint8_t, 64> badSig{};
                            badSig[0] = 0x11;
                            f.set("signature", sls::JsonValue::makeString(sls::base64Encode(badSig.data(), badSig.size())));
                            auto body = sls::serializeCanonicalJson(f);
                            if (body) {
                                uint32_t len = static_cast<uint32_t>(body->size());
                                uint8_t hdr[4] = {
                                    static_cast<uint8_t>((len >> 24) & 0xFF),
                                    static_cast<uint8_t>((len >> 16) & 0xFF),
                                    static_cast<uint8_t>((len >> 8) & 0xFF),
                                    static_cast<uint8_t>(len & 0xFF)
                                };
                                (void)SSL_write(ssl, hdr, 4);
                                (void)SSL_write(ssl, body->data(), static_cast<int>(body->size()));
                            }
                        } else if (curMode == 10) {
                            sls::JsonValue deactReq;
                            if (readClientFrame(ssl, deactReq)) {
                                sls::JsonValue deactResp = sls::JsonValue::makeObject();
                                deactResp.set("deactivated", sls::JsonValue::makeBool(true));
                                sendSignedFrame(
                                    ssl, "DEACTIVATE_RESPONSE", deactReq.getString("nonce").value_or(""), deactResp);
                            }
                        } else if (curMode == 11 && sessKey) {
                            sls::JsonValue dlReq;
                            if (readClientFrame(ssl, dlReq)) {
                                const std::string dlNonce = dlReq.getString("nonce").value_or("");
                                const sls::JsonValue* dlPl = dlReq.get("payload");
                                const std::string fid = dlPl ? dlPl->getString("fileid").value_or("vault-1") : "vault-1";
                                const std::string chunk0Pt = "SECRET_CHUNK_0_PLAINTEXT_MUST_NOT_LEAK_ON_THROW";
                                const std::string chunk1Pt = "SECRET_CHUNK_1_PLAINTEXT";
                                const std::string fullSha = sls::sha256Hex(chunk0Pt + chunk1Pt);

                                sls::JsonValue meta = sls::JsonValue::makeObject();
                                meta.set("fileid", sls::JsonValue::makeString(fid));
                                meta.set("filename", sls::JsonValue::makeString("secret.bin"));
                                meta.set("sha256", sls::JsonValue::makeString(fullSha));
                                meta.set("file_size", sls::JsonValue::makeInt(static_cast<int64_t>(chunk0Pt.size() + chunk1Pt.size())));
                                meta.set("total_chunks", sls::JsonValue::makeInt(2));
                                sendSignedFrame(ssl, "DOWNLOAD_META", dlNonce, meta);

                                const std::string aad0 = fid + "|0|2";
                                auto enc0 = sls::aes256GcmEncrypt(
                                    reinterpret_cast<const uint8_t*>(chunk0Pt.data()), chunk0Pt.size(),
                                    sessKey->data(), nullptr,
                                    reinterpret_cast<const uint8_t*>(aad0.data()), aad0.size());
                                if (enc0) {
                                    sls::JsonValue c0 = sls::JsonValue::makeObject();
                                    c0.set("fileid", sls::JsonValue::makeString(fid));
                                    c0.set("chunk_index", sls::JsonValue::makeInt(0));
                                    c0.set("total_chunks", sls::JsonValue::makeInt(2));
                                    c0.set("iv", sls::JsonValue::makeString(sls::base64Encode(enc0->iv.data(), enc0->iv.size())));
                                    c0.set("auth_tag", sls::JsonValue::makeString(sls::base64Encode(enc0->tag.data(), enc0->tag.size())));
                                    c0.set("ciphertext", sls::JsonValue::makeString(sls::base64Encode(enc0->ciphertext)));
                                    sendSignedFrame(ssl, "DOWNLOAD_CHUNK", dlNonce, c0);
                                }

                                // Push SESSION_REVOKED right after chunk #0 has been written to `.tmp`
                                sls::JsonValue revPayload = sls::JsonValue::makeObject();
                                revPayload.set("code", sls::JsonValue::makeString("MID_DL_REVOKED"));
                                revPayload.set("reason", sls::JsonValue::makeString("Revoked mid-download"));
                                sendSignedFrame(
                                    ssl, "SESSION_REVOKED", sls::randomBase64Url(24).value(), revPayload);
                            }
                        } else if (curMode == 12) {
                            sls::JsonValue hbReq;
                            if (readClientFrame(ssl, hbReq)) {
                                sls::JsonValue hbResp = sls::JsonValue::makeObject();
                                hbResp.set("valid", sls::JsonValue::makeBool(false));
                                hbResp.set("code", sls::JsonValue::makeString("LEASE_EXPIRED"));
                                hbResp.set("message", sls::JsonValue::makeString("Lease expired"));
                                sendSignedFrame(
                                    ssl, "HEARTBEAT_RESPONSE", hbReq.getString("nonce").value_or(""), hbResp);

                                struct timeval tv{};
                                tv.tv_sec = 0;
                                tv.tv_usec = 250000;
                                setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                                uint8_t probeBuf[64];
                                int r = SSL_read(ssl, probeBuf, sizeof(probeBuf));
                                if (r > 0) {
                                    postRevBytes.fetch_add(r);
                                }
                            }
                        } else if (curMode == 13 && sessKey) {
                            sls::JsonValue dlReq;
                            if (readClientFrame(ssl, dlReq)) {
                                const std::string dlNonce = dlReq.getString("nonce").value_or("");
                                const sls::JsonValue* dlPl = dlReq.get("payload");
                                const std::string fid = dlPl ? dlPl->getString("fileid").value_or("vault-bad-gcm") : "vault-bad-gcm";
                                const std::string chunk0Pt = "CHUNK0_DATA";
                                const std::string chunk1Pt = "CHUNK1_DATA";
                                const std::string fullSha = sls::sha256Hex(chunk0Pt + chunk1Pt);

                                sls::JsonValue meta = sls::JsonValue::makeObject();
                                meta.set("fileid", sls::JsonValue::makeString(fid));
                                meta.set("filename", sls::JsonValue::makeString("bad.bin"));
                                meta.set("sha256", sls::JsonValue::makeString(fullSha));
                                meta.set("file_size", sls::JsonValue::makeInt(static_cast<int64_t>(chunk0Pt.size() + chunk1Pt.size())));
                                meta.set("total_chunks", sls::JsonValue::makeInt(2));
                                sendSignedFrame(ssl, "DOWNLOAD_META", dlNonce, meta);

                                const std::string aad0 = fid + "|0|2";
                                auto enc0 = sls::aes256GcmEncrypt(
                                    reinterpret_cast<const uint8_t*>(chunk0Pt.data()), chunk0Pt.size(),
                                    sessKey->data(), nullptr,
                                    reinterpret_cast<const uint8_t*>(aad0.data()), aad0.size());
                                if (enc0) {
                                    enc0->tag[0] ^= 0xFF; // Corrupt GCM tag on chunk #0
                                    sls::JsonValue c0 = sls::JsonValue::makeObject();
                                    c0.set("fileid", sls::JsonValue::makeString(fid));
                                    c0.set("chunk_index", sls::JsonValue::makeInt(0));
                                    c0.set("total_chunks", sls::JsonValue::makeInt(2));
                                    c0.set("iv", sls::JsonValue::makeString(sls::base64Encode(enc0->iv.data(), enc0->iv.size())));
                                    c0.set("auth_tag", sls::JsonValue::makeString(sls::base64Encode(enc0->tag.data(), enc0->tag.size())));
                                    c0.set("ciphertext", sls::JsonValue::makeString(sls::base64Encode(enc0->ciphertext)));
                                    sendSignedFrame(ssl, "DOWNLOAD_CHUNK", dlNonce, c0);
                                }
                                // Keep streaming trailing chunk #1 and DOWNLOAD_COMPLETE
                                const std::string aad1 = fid + "|1|2";
                                auto enc1 = sls::aes256GcmEncrypt(
                                    reinterpret_cast<const uint8_t*>(chunk1Pt.data()), chunk1Pt.size(),
                                    sessKey->data(), nullptr,
                                    reinterpret_cast<const uint8_t*>(aad1.data()), aad1.size());
                                if (enc1) {
                                    sls::JsonValue c1 = sls::JsonValue::makeObject();
                                    c1.set("fileid", sls::JsonValue::makeString(fid));
                                    c1.set("chunk_index", sls::JsonValue::makeInt(1));
                                    c1.set("total_chunks", sls::JsonValue::makeInt(2));
                                    c1.set("iv", sls::JsonValue::makeString(sls::base64Encode(enc1->iv.data(), enc1->iv.size())));
                                    c1.set("auth_tag", sls::JsonValue::makeString(sls::base64Encode(enc1->tag.data(), enc1->tag.size())));
                                    c1.set("ciphertext", sls::JsonValue::makeString(sls::base64Encode(enc1->ciphertext)));
                                    sendSignedFrame(ssl, "DOWNLOAD_CHUNK", dlNonce, c1);
                                }
                                sls::JsonValue comp = sls::JsonValue::makeObject();
                                comp.set("fileid", sls::JsonValue::makeString(fid));
                                comp.set("sha256", sls::JsonValue::makeString(fullSha));
                                comp.set("total_bytes", sls::JsonValue::makeInt(static_cast<int64_t>(chunk0Pt.size() + chunk1Pt.size())));
                                comp.set("total_chunks", sls::JsonValue::makeInt(2));
                                sendSignedFrame(ssl, "DOWNLOAD_COMPLETE", dlNonce, comp);
                            }
                        } else if (curMode == 14) {
                            sls::JsonValue hbReq;
                            if (readClientFrame(ssl, hbReq)) {
                                sls::JsonValue pl = sls::JsonValue::makeObject();
                                pl.set("valid", sls::JsonValue::makeBool(true));
                                pl.set("code", sls::JsonValue::makeString("VALID"));
                                sls::JsonValue f = sls::JsonValue::makeObject();
                                f.set("type", sls::JsonValue::makeString("HEARTBEAT_RESPONSE"));
                                f.set("server_time", sls::JsonValue::makeInt(sls::currentWallTimeMs()));
                                f.set("nonce", sls::JsonValue::makeString(hbReq.getString("nonce").value_or("")));
                                f.set("kid", sls::JsonValue::makeString(edKp->kid));
                                f.set("payload", pl);
                                std::array<uint8_t, 64> badSig{};
                                badSig[0] = 0x22;
                                f.set("signature", sls::JsonValue::makeString(sls::base64Encode(badSig.data(), badSig.size())));
                                auto body = sls::serializeCanonicalJson(f);
                                if (body) {
                                    uint32_t len = static_cast<uint32_t>(body->size());
                                    uint8_t hdr[4] = {
                                        static_cast<uint8_t>((len >> 24) & 0xFF),
                                        static_cast<uint8_t>((len >> 16) & 0xFF),
                                        static_cast<uint8_t>((len >> 8) & 0xFF),
                                        static_cast<uint8_t>(len & 0xFF)
                                    };
                                    (void)SSL_write(ssl, hdr, 4);
                                    (void)SSL_write(ssl, body->data(), static_cast<int>(body->size()));
                                }
                            }
                        } else if (curMode == 15) {
                            sls::JsonValue hbReq;
                            if (readClientFrame(ssl, hbReq)) {
                                // Send only 2 of 4 length-prefix header bytes, then stall until client times out & closes
                                const uint8_t partialHdr[2] = {0x00, 0x00};
                                (void)SSL_write(ssl, partialHdr, 2);
                                struct timeval tv{};
                                tv.tv_sec = 0;
                                tv.tv_usec = 800000;
                                setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                                uint8_t drainBuf[32];
                                (void)SSL_read(ssl, drainBuf, sizeof(drainBuf));
                            }
                        }
                    }
                }
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(cfd);
            srvConnDone.store(true);
        }
    });

    sls::Ed25519KeyRing kr;
    kr.addRawKey(edKp->publicKey);
    sls::TlsConnectOptions o;
    o.host = "127.0.0.1";
    o.port = port;
    o.caCertPath = certPath;

    // A. Double connect() on SAME TlsSocketClient instance with caCertPath (verifies 0 X509* leaks under LSan)
    {
        mode.store(0);
        sls::TlsSocketClient cli(kr);
        auto r1 = cli.connect(o);
        CHECK(r1.ok, "first connect OK");
        auto r2 = cli.connect(o);
        CHECK(r2.ok, "second reconnect OK without X509* leak");
        cli.close();
    }

    // B. Low-order all-zero server_x25519_pub rejected in connect() with 0 bytes of AUTH_REQUEST sent
    {
        mode.store(1);
        leakedAuthBytes.store(0);
        sls::TlsSocketClient cli(kr);
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::ProtocolError && r.code == "WEAK_SHARED_SECRET",
              "low-order server_x25519_pub rejected in connect()");
        CHECK(!cli.isConnected(), "socket closed on weak server_x25519_pub");
        // Verify calling authenticate() afterwards cannot transmit any credentials
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.username = "victim";
        aopts.password = "SUPER_SECRET_PASSWORD";
        aopts.fingerprint = sls::sha256Hex("fp");
        auto ar = cli.authenticate(aopts);
        CHECK(!ar.ok && leakedAuthBytes.load() == 0, "zero credential bytes transmitted on low-order X25519");
    }

    // C. TLS 1.3 KeyUpdate (NOT_REQUESTED & REQUESTED) during waitAndMonitor + invalid duration guards
    {
        mode.store(2);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for KeyUpdate test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-ku");
        auto ar = cli.authenticate(aopts);
        CHECK(ar.ok, "auth for KeyUpdate test");

        // Invalid monitoring durations rejected cleanly with UsageError (no UB!)
        auto badNeg = cli.waitAndMonitor(-1.0);
        CHECK(!badNeg.ok && badNeg.exitCode == sls::ExitCode::UsageError, "reject negative wait");
        auto badInf = cli.waitAndMonitor(std::numeric_limits<double>::infinity());
        CHECK(!badInf.ok && badInf.exitCode == sls::ExitCode::UsageError, "reject +inf wait");
        auto badNan = cli.waitAndMonitor(std::numeric_limits<double>::quiet_NaN());
        CHECK(!badNan.ok && badNan.exitCode == sls::ExitCode::UsageError, "reject NaN wait");

        auto t0 = std::chrono::steady_clock::now();
        auto wr = cli.waitAndMonitor(0.45);
        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(wr.ok && wr.exitCode == sls::ExitCode::Ok, "waitAndMonitor survived TLS 1.3 KeyUpdate");
        CHECK(elapsedMs < 1500, "waitAndMonitor did not stall 2s on KeyUpdate");

        auto lo = cli.logout();
        CHECK(lo.ok, "logout succeeded over rekeyed TLS 1.3 channel");
    }

    // D. TLS 1.3 KeyUpdate followed immediately by SESSION_REVOKED during waitAndMonitor
    {
        mode.store(3);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for KeyUpdate+revocation test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-ku-rev");
        CHECK(cli.authenticate(aopts).ok, "auth for KeyUpdate+revocation test");

        auto wr = cli.waitAndMonitor(2.0);
        CHECK(!wr.ok && wr.exitCode == sls::ExitCode::SessionRevoked && wr.code == "LICENSE_REVOKED",
              "SESSION_REVOKED received cleanly after TLS 1.3 KeyUpdate");
    }

    // E. Signed SERVER_HELLO with server_time = INT64_MIN rejected with ExitCode::ClockRollback,
    //    0 AUTH_REQUEST bytes transmitted, and 0 UBSan signed-overflow errors
    {
        mode.store(4);
        leakedAuthBytes.store(0);
        sls::TlsSocketClient cli(kr);
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::ClockRollback && r.code == "CLOCK_ROLLBACK",
              "SERVER_HELLO server_time=INT64_MIN rejected with ClockRollback");
        CHECK(!cli.isConnected(), "socket closed on INT64_MIN server_time");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.username = "victim";
        aopts.password = "SUPER_SECRET_PASSWORD";
        aopts.fingerprint = sls::sha256Hex("fp-int64-min");
        auto ar = cli.authenticate(aopts);
        CHECK(!ar.ok && leakedAuthBytes.load() == 0,
              "zero AUTH_REQUEST bytes transmitted on INT64_MIN server_time");
    }

    // F. Signed SERVER_HELLO with server_time = (localNow - 2^63) two's-complement wraparound
    //    rejected with ExitCode::ClockRollback, 0 AUTH_REQUEST bytes transmitted, and 0 UBSan errors
    {
        mode.store(5);
        leakedAuthBytes.store(0);
        sls::TlsSocketClient cli(kr);
        auto r = cli.connect(o);
        CHECK(!r.ok && r.exitCode == sls::ExitCode::ClockRollback && r.code == "CLOCK_ROLLBACK",
              "SERVER_HELLO server_time=(localNow-2^63) rejected with ClockRollback");
        CHECK(!cli.isConnected(), "socket closed on (localNow-2^63) server_time");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.username = "victim";
        aopts.password = "SUPER_SECRET_PASSWORD";
        aopts.fingerprint = sls::sha256Hex("fp-wrap");
        auto ar = cli.authenticate(aopts);
        CHECK(!ar.ok && leakedAuthBytes.load() == 0,
              "zero AUTH_REQUEST bytes transmitted on (localNow-2^63) server_time");
    }

    // G. Overflow-free ClockGuard & verifyOfflineCertPem boundary checks (INT64_MAX / INT64_MIN)
    {
        sls::ClockGuard guard("", "overflow-salt", std::numeric_limits<int64_t>::max());
        std::string reason;
        CHECK(guard.checkAndAdvance(sls::currentWallTimeMs(), reason),
              "ClockGuard handles INT64_MAX maxSkewMs without overflow");

        sls::ClockGuard negGuard("", "neg-salt", std::numeric_limits<int64_t>::min());
        CHECK(!negGuard.checkAndAdvance(std::numeric_limits<int64_t>::min(), reason),
              "ClockGuard handles INT64_MIN maxSkewMs & wallNowMs without overflow");
        CHECK(!negGuard.checkAndAdvance(1, reason) && reason == "CLOCK_ROLLBACK_DETECTED",
              "ClockGuard handles INT64_MIN maxSkewMs with positive wallNowMs without overflow");

        sls::JsonValue payload = sls::JsonValue::makeObject();
        payload.set("schema", sls::JsonValue::makeInt(1));
        payload.set("type", sls::JsonValue::makeString("license"));
        payload.set("issued_at", sls::JsonValue::makeInt(9007199254740991LL));
        payload.set("revocation_epoch", sls::JsonValue::makeInt(1));
        payload.set("machine_fingerprint", sls::JsonValue::makeNull());
        auto pem = sls::createOfflineCertPem(payload, *edKp, "base64+ed25519", "");
        CHECK(pem.has_value(), "created boundary offline cert");
        sls::OfflineCertVerifyOptions vopts;
        vopts.nowMs = std::numeric_limits<int64_t>::max() - 10;
        vopts.clockSkewMs = 300000;
        vopts.lastSeenUtcMs = std::numeric_limits<int64_t>::max();
        auto vr = sls::verifyOfflineCertPem(*pem, kr, vopts);
        CHECK(vr.valid, "verifyOfflineCertPem handles near-INT64_MAX nowMs + skewMs without UB");

        // Unsafe JSON integer (> 2^53 - 1) in issued_at MUST fail closed with MALFORMED_ENVELOPE
        sls::JsonValue unsafePayload = payload;
        unsafePayload.set("issued_at", sls::JsonValue::makeInt(std::numeric_limits<int64_t>::max()));
        auto unsafePem = sls::createOfflineCertPem(unsafePayload, *edKp, "base64+ed25519", "");
        CHECK(unsafePem.has_value(), "created INT64_MAX issued_at offline cert");
        auto vrUnsafe = sls::verifyOfflineCertPem(*unsafePem, kr, vopts);
        CHECK(!vrUnsafe.valid && vrUnsafe.reason == "MALFORMED_ENVELOPE",
              "INT64_MAX issued_at rejected fail-closed with MALFORMED_ENVELOPE");
    }

    // H. BUG-M5-C4-01: Throwing RevocationCallback on SESSION_REVOKED still closes socket & cleanses key
    {
        mode.store(6);
        postRevBytes.store(0);
        srvConnDone.store(false);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for throwing revocationCb test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-throw-cb");
        CHECK(cli.authenticate(aopts).ok, "auth for throwing revocationCb test");

        bool cbSawClosed = false;
        std::string cbCode;
        std::string cbReason;
        cli.setRevocationCallback([&](const std::string& c, const std::string& r) {
            cbSawClosed = !cli.isConnected();
            cbCode = c;
            cbReason = r;
            throw std::runtime_error("user-revocation-callback-boom");
        });

        bool caught = false;
        try {
            (void)cli.waitAndMonitor(1.5);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        CHECK(caught, "throwing revocationCb propagated exception cleanly");
        CHECK(cbSawClosed, "socket already closed BEFORE revocationCb invoked");
        CHECK(cbCode == "ADMIN_KICK" && cbReason == "Revoked before throwing cb",
              "revocationCb received exact code & reason");
        CHECK(!cli.isConnected(), "isConnected() is false after throwing revocationCb");
        CHECK(cli.isRevoked() && cli.revokedCode() == "ADMIN_KICK" &&
                  cli.revokedReason() == "Revoked before throwing cb",
              "revoked state preserved across close() and throw");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after throwing revocationCb");

        auto hbAfter = cli.heartbeat(false);
        CHECK(!hbAfter.ok && hbAfter.exitCode == sls::ExitCode::AuthFailed && hbAfter.code == "UNAUTHORIZED",
              "post-revocation heartbeat rejected locally with UNAUTHORIZED");

        for (int i = 0; i < 100 && !srvConnDone.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        CHECK(postRevBytes.load() == 0, "server received 0 post-revocation bytes");
    }

    // I. BUG-M5-C4-02 EDGE-1: Peer clean SSL_shutdown (close_notify) during heartbeat() closes & wipes session
    {
        mode.store(7);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for heartbeat peer close_notify test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-hb-eof");
        CHECK(cli.authenticate(aopts).ok, "auth for heartbeat peer close_notify test");

        auto hb1 = cli.heartbeat(false);
        CHECK(!hb1.ok && hb1.exitCode == sls::ExitCode::TlsError,
              "heartbeat returns TlsError on peer close_notify");
        CHECK(!cli.isConnected(), "isConnected() is false after peer close_notify on heartbeat");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after heartbeat peer close_notify");

        auto hb2 = cli.heartbeat(false);
        CHECK(!hb2.ok && hb2.exitCode == sls::ExitCode::AuthFailed && hb2.code == "UNAUTHORIZED",
              "subsequent heartbeat fails locally with UNAUTHORIZED");
    }

    // J. BUG-M5-C4-02 EDGE-2: Partial 2B frame header + SSL_shutdown in waitAndMonitor() closes & wipes session
    {
        mode.store(8);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for partial-frame close_notify test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-partial-eof");
        CHECK(cli.authenticate(aopts).ok, "auth for partial-frame close_notify test");

        auto wr = cli.waitAndMonitor(1.5);
        CHECK(!wr.ok && wr.exitCode == sls::ExitCode::TlsError,
              "waitAndMonitor returns TlsError on partial 2B header + close_notify");
        CHECK(!cli.isConnected(), "isConnected() is false after partial-frame peer close_notify");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after partial-frame peer close_notify");

        auto hb = cli.heartbeat(false);
        CHECK(!hb.ok && hb.exitCode == sls::ExitCode::AuthFailed && hb.code == "UNAUTHORIZED",
              "subsequent heartbeat fails locally with UNAUTHORIZED after partial-frame disconnect");
    }

    // K. BUG-M5-C4-02 EDGE-3: Tampered frame in waitAndMonitor() closes & wipes session
    {
        mode.store(9);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for tampered monitor frame test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-bad-sig-mon");
        CHECK(cli.authenticate(aopts).ok, "auth for tampered monitor frame test");

        auto wr = cli.waitAndMonitor(1.5);
        CHECK(!wr.ok && wr.exitCode == sls::ExitCode::SignatureInvalid,
              "waitAndMonitor rejects tampered frame with SignatureInvalid");
        CHECK(!cli.isConnected(), "isConnected() is false after tampered monitor frame");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after tampered monitor frame");

        auto hb = cli.heartbeat(false);
        CHECK(!hb.ok && hb.exitCode == sls::ExitCode::AuthFailed && hb.code == "UNAUTHORIZED",
              "subsequent heartbeat fails locally with UNAUTHORIZED after tampered monitor frame");
    }

    // L. deactivate() succeeds cleanly when peer immediately sends close_notify after DEACTIVATE_RESPONSE
    {
        mode.store(10);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for deactivate + immediate peer close test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-deact-eof");
        CHECK(cli.authenticate(aopts).ok, "auth for deactivate + immediate peer close test");

        auto dr = cli.deactivate("test-done");
        CHECK(dr.ok && dr.exitCode == sls::ExitCode::Ok,
              "deactivate succeeds cleanly despite immediate peer close_notify");
        CHECK(!cli.isConnected(), "isConnected() is false after deactivate");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after deactivate");
    }

    auto waitSrvDone = [&]() {
        for (int i = 0; i < 150 && !srvConnDone.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    };
    waitSrvDone();
    auto pathExists = [](const std::string& p) {
        std::ifstream f(p, std::ios::binary);
        return f.good();
    };

    // M. BUG-M5-C5-01 / BUG-M5-R5-01: Re-entrant self-unregistering capturing RevocationCallback
    //    (>64B captured std::string) calling setRevocationCallback(nullptr) & reading captured state
    //    must complete cleanly without AddressSanitizer heap-use-after-free.
    {
        mode.store(6);
        postRevBytes.store(0);
        srvConnDone.store(false);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for self-unregistering revocationCb test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-self-unreg-cb");
        CHECK(cli.authenticate(aopts).ok, "auth for self-unregistering revocationCb test");

        std::string capturedState(128, 'Z');
        std::string observed;
        bool cbSawClosed = false;
        cli.setRevocationCallback([&cli, &observed, &cbSawClosed, capturedState](
                                      const std::string& c, const std::string& r) {
            cbSawClosed = !cli.isConnected();
            cli.setRevocationCallback(nullptr); // one-shot self-unregister
            observed = capturedState.substr(0, 16) + ":" + c + ":" + r;
        });

        auto wr = cli.waitAndMonitor(1.5);
        CHECK(!wr.ok && wr.exitCode == sls::ExitCode::SessionRevoked,
              "waitAndMonitor returns SessionRevoked on self-unregistering callback");
        CHECK(cbSawClosed, "socket closed before self-unregistering callback ran");
        CHECK(observed == "ZZZZZZZZZZZZZZZZ:ADMIN_KICK:Revoked before throwing cb",
              "captured state intact after self-unregister (zero UAF)");
        CHECK(!cli.isConnected() && cli.isRevoked(), "client disconnected and marked revoked");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after self-unregistering callback");
        waitSrvDone();
        CHECK(postRevBytes.load() == 0, "0 post-revocation bytes after self-unregistering callback");
    }

    // N. BUG-M5-C5-02: Throwing RevocationCallback on SESSION_REVOKED arriving mid-downloadFile()
    //    after chunk #0 is written to `.tmp` must unconditionally close & unlink `.tmp` (0 residue).
    {
        const std::string outPath =
            "/tmp/sls_test_dl_throw_" + std::to_string(sls::currentWallTimeMs()) + ".bin";
        const std::string tmpPath = outPath + ".tmp";
        std::remove(outPath.c_str());
        std::remove(tmpPath.c_str());

        mode.store(11);
        srvConnDone.store(false);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for mid-download throwing revocationCb test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-dl-throw-rev");
        CHECK(cli.authenticate(aopts).ok, "auth for mid-download throwing revocationCb test");

        cli.setRevocationCallback([](const std::string&, const std::string&) {
            throw std::runtime_error("mid-download-revocation-boom");
        });

        bool caught = false;
        try {
            (void)cli.downloadFile("vault-1", outPath);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        CHECK(caught, "throwing revocationCb propagated out of mid-download");
        CHECK(!cli.isConnected() && cli.isRevoked() && cli.revokedCode() == "MID_DL_REVOKED",
              "socket closed & revoked state preserved after mid-download throwing callback");
        CHECK(!pathExists(outPath), "final output path absent after mid-download throwing callback");
        CHECK(!pathExists(tmpPath), "partial plaintext .tmp file unlinked by RAII TmpFileGuard");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after mid-download throwing callback");
        waitSrvDone();
        std::remove(outPath.c_str());
        std::remove(tmpPath.c_str());
    }

    // O. BUG-M5-C5-03: HEARTBEAT_RESPONSE { valid: false } performs full revocation teardown,
    //    invokes capturing self-unregistering callback once, and rejects subsequent heartbeat locally.
    {
        mode.store(12);
        postRevBytes.store(0);
        srvConnDone.store(false);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for HEARTBEAT_RESPONSE valid=false test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-hb-false");
        CHECK(cli.authenticate(aopts).ok, "auth for HEARTBEAT_RESPONSE valid=false test");

        std::string capturedState(128, 'Q');
        int cbCount = 0;
        bool cbSawClosed = false;
        std::string observed;
        cli.setRevocationCallback([&cli, &cbCount, &cbSawClosed, &observed, capturedState](
                                      const std::string& c, const std::string& r) {
            cbCount++;
            cbSawClosed = !cli.isConnected();
            cli.setRevocationCallback(nullptr); // verify self-unregister safe here too
            observed = capturedState.substr(0, 8) + ":" + c + ":" + r;
        });

        auto hb1 = cli.heartbeat(false);
        CHECK(!hb1.ok && hb1.exitCode == sls::ExitCode::SessionRevoked && hb1.code == "LEASE_EXPIRED",
              "heartbeat returns SessionRevoked with LEASE_EXPIRED on valid=false");
        CHECK(!cli.isConnected(), "socket closed on HEARTBEAT_RESPONSE valid=false");
        CHECK(cli.isRevoked() && cli.revokedCode() == "LEASE_EXPIRED" &&
                  cli.revokedReason() == "Lease expired",
              "revoked state populated on HEARTBEAT_RESPONSE valid=false");
        CHECK(cbCount == 1 && cbSawClosed && observed == "QQQQQQQQ:LEASE_EXPIRED:Lease expired",
              "revocation callback fired once safely on stack copy after close()");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after HEARTBEAT_RESPONSE valid=false");

        auto hb2 = cli.heartbeat(false);
        CHECK(!hb2.ok && hb2.exitCode == sls::ExitCode::AuthFailed && hb2.code == "UNAUTHORIZED",
              "subsequent heartbeat fails locally with UNAUTHORIZED");
        waitSrvDone();
        CHECK(postRevBytes.load() == 0, "0 bytes sent after HEARTBEAT_RESPONSE valid=false teardown");
    }

    // P. BUG-M5-C5-04: Fail-closed teardown on mid-download GCM failure, tampered Ed25519
    //    heartbeat frame, and mid-frame readExact() timeout.
    {
        // P1: Bad AES-256-GCM tag on chunk #0 while server keeps streaming chunk #1 + COMPLETE
        const std::string outPath =
            "/tmp/sls_test_dl_badgcm_" + std::to_string(sls::currentWallTimeMs()) + ".bin";
        const std::string tmpPath = outPath + ".tmp";
        std::remove(outPath.c_str());
        std::remove(tmpPath.c_str());

        mode.store(13);
        srvConnDone.store(false);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for bad GCM chunk teardown test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-bad-gcm-dl");
        CHECK(cli.authenticate(aopts).ok, "auth for bad GCM chunk teardown test");

        auto dl = cli.downloadFile("vault-bad-gcm", outPath);
        CHECK(!dl.ok && dl.exitCode == sls::ExitCode::ChecksumMismatch && dl.code == "CHUNK_AUTH_FAILED",
              "bad GCM chunk fails with ChecksumMismatch / CHUNK_AUTH_FAILED");
        CHECK(!cli.isConnected(), "socket closed on CHUNK_AUTH_FAILED preventing stream desync");
        CHECK(!pathExists(outPath) && !pathExists(tmpPath), "zero output/.tmp residue on CHUNK_AUTH_FAILED");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after CHUNK_AUTH_FAILED");

        auto hbAfter = cli.heartbeat(false);
        CHECK(!hbAfter.ok && hbAfter.exitCode == sls::ExitCode::AuthFailed && hbAfter.code == "UNAUTHORIZED",
              "post-CHUNK_AUTH_FAILED heartbeat fails locally with UNAUTHORIZED (no nonce desync)");
        waitSrvDone();
        std::remove(outPath.c_str());
        std::remove(tmpPath.c_str());
    }
    {
        // P2: Tampered Ed25519 signature during heartbeat()
        mode.store(14);
        srvConnDone.store(false);
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(o).ok, "connect for tampered heartbeat Ed25519 teardown test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-hb-badsig");
        CHECK(cli.authenticate(aopts).ok, "auth for tampered heartbeat Ed25519 teardown test");

        auto hb1 = cli.heartbeat(false);
        CHECK(!hb1.ok && hb1.exitCode == sls::ExitCode::SignatureInvalid,
              "tampered heartbeat response rejected with SignatureInvalid");
        CHECK(!cli.isConnected(), "socket closed on tampered Ed25519 heartbeat frame");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after tampered Ed25519 heartbeat frame");

        auto hb2 = cli.heartbeat(false);
        CHECK(!hb2.ok && hb2.exitCode == sls::ExitCode::AuthFailed && hb2.code == "UNAUTHORIZED",
              "subsequent heartbeat fails locally with UNAUTHORIZED after SignatureInvalid");
        waitSrvDone();
    }
    {
        // P3: Mid-frame readExact() timeout (2 of 4 header bytes then stall > ioTimeoutMs)
        mode.store(15);
        srvConnDone.store(false);
        sls::TlsConnectOptions oShort = o;
        oShort.ioTimeoutMs = 250;
        sls::TlsSocketClient cli(kr);
        CHECK(cli.connect(oShort).ok, "connect for mid-frame readExact timeout teardown test");
        sls::AuthRequestOptions aopts;
        aopts.product = "demo";
        aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
        aopts.fingerprint = sls::sha256Hex("fp-midframe-timeout");
        CHECK(cli.authenticate(aopts).ok, "auth for mid-frame readExact timeout teardown test");

        auto hb1 = cli.heartbeat(false);
        CHECK(!hb1.ok && hb1.exitCode == sls::ExitCode::ProtocolError,
              "mid-frame readExact timeout returns ProtocolError");
        CHECK(!cli.isConnected(), "socket closed on mid-frame readExact timeout");
        CHECK(ERR_peek_error() == 0, "OpenSSL error queue clean after mid-frame readExact timeout");

        auto hb2 = cli.heartbeat(false);
        CHECK(!hb2.ok && hb2.exitCode == sls::ExitCode::AuthFailed && hb2.code == "UNAUTHORIZED",
              "subsequent heartbeat fails locally with UNAUTHORIZED after readExact timeout");
        waitSrvDone();
    }

    stopFlag.store(true);
    ::shutdown(listenFd, SHUT_RDWR);
    ::close(listenFd);
    if (srvThread.joinable()) srvThread.join();

    SSL_CTX_free(srvCtx);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    std::remove(certPath.c_str());
#endif
}

// 15. Sticky ClockGuard watermark tamper & corruption protection (BUG-M5-C3-01) + SPKI pin helper
void testClockGuardTamperSticky() {
    // Verify isValidSha256Hex rejects empty and malformed pin inputs
    CHECK(!sls::isValidSha256Hex(""), "isValidSha256Hex rejects empty string");
    CHECK(!sls::isValidSha256Hex("deadbeef"), "isValidSha256Hex rejects short hex");
    CHECK(!sls::isValidSha256Hex(std::string(64, 'g')), "isValidSha256Hex rejects non-hex");
    CHECK(sls::isValidSha256Hex(std::string(64, 'a')), "isValidSha256Hex accepts 64-hex");

    auto readAll = [](const std::string& p) -> std::string {
        std::ifstream ifs(p, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        return content;
    };

    const int64_t now = sls::currentWallTimeMs();
    auto kp = sls::ed25519GenerateKeyPair();
    CHECK(kp.has_value(), "ed25519 keygen");
    sls::Ed25519KeyRing kr;
    kr.addRawKey(kp->publicKey);

    sls::JsonValue certPayload = sls::JsonValue::makeObject();
    certPayload.set("schema", sls::JsonValue::makeInt(1));
    certPayload.set("type", sls::JsonValue::makeString("license"));
    certPayload.set("issued_at", sls::JsonValue::makeInt(now - 5000));
    certPayload.set("expires_at", sls::JsonValue::makeInt(now + 86400000));
    certPayload.set("cert_ttl_expires_at", sls::JsonValue::makeInt(now + 3600000));
    certPayload.set("revocation_epoch", sls::JsonValue::makeInt(1));
    certPayload.set("license_id", sls::JsonValue::makeString("lic-wm-1"));
    certPayload.set("product_id", sls::JsonValue::makeString("prod-wm-1"));
    certPayload.set("policy_id", sls::JsonValue::makeString("pol-wm-1"));
    certPayload.set("license_type", sls::JsonValue::makeString("SUBSCRIPTION"));
    certPayload.set("machine_fingerprint", sls::JsonValue::makeNull());
    auto pem = sls::createOfflineCertPem(certPayload, *kp, "base64+ed25519", "");
    CHECK(pem.has_value(), "offline cert created");

    const std::string baseTmp = "/tmp/sls_cpp_sticky_wm_" + std::to_string(now);
    const std::string wmTampered = baseTmp + "_tampered.json";
    const std::string wmCorrupt = baseTmp + "_corrupt.json";
    std::remove(wmTampered.c_str());
    std::remove(wmCorrupt.c_str());

    // A. Tampered HMAC watermark called repeatedly on the SAME ClockGuard instance
    const std::string tamperedBody = "{\"hmac\":\"deadbeef\",\"last_utc_ms\":9999999999999}\n";
    {
        std::ofstream ofs(wmTampered, std::ios::binary | std::ios::trunc);
        ofs << tamperedBody;
    }
    {
        sls::ClockGuard guard(wmTampered, "sticky-salt-1", 300000);
        std::string r1, r2, r3;
        CHECK(!guard.checkAndAdvance(now, r1) && r1 == "CLOCK_ROLLBACK_DETECTED",
              "tampered watermark call #1 fails");
        CHECK(readAll(wmTampered) == tamperedBody, "tampered disk file untouched after call #1");

        CHECK(!guard.checkAndAdvance(now, r2) && r2 == "CLOCK_ROLLBACK_DETECTED",
              "tampered watermark call #2 still fails on same ClockGuard");
        CHECK(readAll(wmTampered) == tamperedBody, "tampered disk file untouched after call #2");

        CHECK(!guard.observeAuthenticatedTime(now + 1000, r3) && r3 == "CLOCK_ROLLBACK_DETECTED",
              "observeAuthenticatedTime still fails on tampered ClockGuard");
        CHECK(readAll(wmTampered) == tamperedBody, "tampered disk file untouched after observeAuthenticatedTime");

        sls::OfflineCertVerifyOptions vopts;
        vopts.nowMs = now;
        vopts.clockGuard = &guard;
        auto vr1 = sls::verifyOfflineCertPem(*pem, kr, vopts);
        auto vr2 = sls::verifyOfflineCertPem(*pem, kr, vopts);
        CHECK(!vr1.valid && vr1.reason == "CLOCK_ROLLBACK_DETECTED",
              "verifyOfflineCertPem call #1 fails with tampered watermark");
        CHECK(!vr2.valid && vr2.reason == "CLOCK_ROLLBACK_DETECTED",
              "verifyOfflineCertPem call #2 still fails with tampered watermark");
        CHECK(readAll(wmTampered) == tamperedBody, "tampered disk file untouched after verifyOfflineCertPem");
    }

    // B. Corrupted non-JSON watermark file called repeatedly via verifyOfflineCertPem
    const std::string corruptBody = "CORRUPTED_NOT_JSON\n";
    {
        std::ofstream ofs(wmCorrupt, std::ios::binary | std::ios::trunc);
        ofs << corruptBody;
    }
    {
        sls::ClockGuard guard(wmCorrupt, "sticky-salt-2", 300000);
        sls::OfflineCertVerifyOptions vopts;
        vopts.nowMs = now;
        vopts.clockGuard = &guard;
        auto vr1 = sls::verifyOfflineCertPem(*pem, kr, vopts);
        auto vr2 = sls::verifyOfflineCertPem(*pem, kr, vopts);
        CHECK(!vr1.valid && vr1.reason == "CLOCK_ROLLBACK_DETECTED",
              "corrupted watermark call #1 fails");
        CHECK(!vr2.valid && vr2.reason == "CLOCK_ROLLBACK_DETECTED",
              "corrupted watermark call #2 still fails");
        CHECK(readAll(wmCorrupt) == corruptBody, "corrupted disk file untouched");
    }

#ifndef _WIN32
    // C. Non-ENOENT path error (directory path instead of regular file) fails closed repeatedly
    {
        sls::ClockGuard dirGuard("/tmp", "sticky-salt-dir", 300000);
        std::string r1, r2;
        CHECK(!dirGuard.checkAndAdvance(now, r1) && r1 == "CLOCK_ROLLBACK_DETECTED",
              "directory watermark path fails closed call #1");
        CHECK(!dirGuard.checkAndAdvance(now, r2) && r2 == "CLOCK_ROLLBACK_DETECTED",
              "directory watermark path fails closed call #2");
    }
#endif

    // D. OBS-M5-C4-03: Reject non-positive timestamps (0, -5, INT64_MIN) before persistence
    const std::string wmNonPos = baseTmp + "_nonpos.json";
    std::remove(wmNonPos.c_str());
    {
        sls::ClockGuard guard(wmNonPos, "nonpos-salt", std::numeric_limits<int64_t>::max());
        std::string r;
        auto fileExists = [](const std::string& p) {
            std::ifstream f(p, std::ios::binary);
            return f.good();
        };

        CHECK(!guard.observeAuthenticatedTime(0, r) && r == "CLOCK_ROLLBACK_DETECTED",
              "observeAuthenticatedTime(0) rejected");
        CHECK(!fileExists(wmNonPos), "observeAuthenticatedTime(0) did not create watermark file");

        CHECK(!guard.observeAuthenticatedTime(-5, r) && r == "CLOCK_ROLLBACK_DETECTED",
              "observeAuthenticatedTime(-5) rejected");
        CHECK(!fileExists(wmNonPos), "observeAuthenticatedTime(-5) did not create watermark file");

        CHECK(!guard.observeAuthenticatedTime(std::numeric_limits<int64_t>::min(), r) &&
                  r == "CLOCK_ROLLBACK_DETECTED",
              "observeAuthenticatedTime(INT64_MIN) rejected");
        CHECK(!fileExists(wmNonPos), "observeAuthenticatedTime(INT64_MIN) did not create watermark file");

        CHECK(!guard.checkAndAdvance(0, r) && r == "CLOCK_ROLLBACK_DETECTED",
              "checkAndAdvance(0) rejected even with INT64_MAX skew");
        CHECK(!fileExists(wmNonPos), "checkAndAdvance(0) did not create watermark file");

        CHECK(!guard.checkAndAdvance(-5, r) && r == "CLOCK_ROLLBACK_DETECTED",
              "checkAndAdvance(-5) rejected even with INT64_MAX skew");
        CHECK(!fileExists(wmNonPos), "checkAndAdvance(-5) did not create watermark file");

        // Subsequent positive timestamp still persists cleanly and is not corrupted by later <= 0 calls
        CHECK(guard.observeAuthenticatedTime(now, r), "valid observeAuthenticatedTime(now) succeeds");
        const std::string validBody = readAll(wmNonPos);
        CHECK(!validBody.empty(), "valid watermark persisted");

        CHECK(!guard.observeAuthenticatedTime(0, r) && r == "CLOCK_ROLLBACK_DETECTED",
              "observeAuthenticatedTime(0) rejected after valid persist");
        CHECK(!guard.checkAndAdvance(-5, r) && r == "CLOCK_ROLLBACK_DETECTED",
              "checkAndAdvance(-5) rejected after valid persist");
        CHECK(readAll(wmNonPos) == validBody, "valid watermark file untouched after rejected <=0 calls");

        sls::ClockGuard reloaded(wmNonPos, "nonpos-salt", 300000);
        CHECK(reloaded.checkAndAdvance(now + 1000, r), "reloaded ClockGuard reads valid watermark cleanly");
    }

    std::remove(wmTampered.c_str());
    std::remove(wmCorrupt.c_str());
    std::remove(wmNonPos.c_str());
}

// 16. OpenSSL thread error queue hygiene before non-blocking SSL_* & across SDK helpers (BUG-M5-C3-02)
void testOpenSslErrorQueueHygiene() {
#ifndef _WIN32
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    CHECK(pkey != nullptr, "EC P-256 keygen");
    X509* cert = X509_new();
    CHECK(cert != nullptr, "X509_new");
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 99);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, pkey);
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
    X509_set_issuer_name(cert, name);
    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, cert, cert, nullptr, nullptr, 0);
    auto addExt = [&](int nid, const char* val) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, val);
        if (ext) {
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    };
    addExt(NID_basic_constraints, "critical,CA:FALSE");
    addExt(NID_key_usage, "critical,digitalSignature");
    addExt(NID_ext_key_usage, "serverAuth");
    addExt(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
    CHECK(X509_sign(cert, pkey, EVP_sha256()) > 0, "self-sign cert");

    const std::string certPath =
        "/tmp/sls_test_errqueue_" + std::to_string(sls::currentWallTimeMs()) + ".crt";
    {
        FILE* f = std::fopen(certPath.c_str(), "wb");
        CHECK(f != nullptr, "open cert tmp");
        PEM_write_X509(f, cert);
        std::fclose(f);
    }

    auto edKp = sls::ed25519GenerateKeyPair();
    auto xSrv = sls::x25519GenerateKeyPair();
    CHECK(edKp && xSrv, "server keys generated");

    SSL_CTX* srvCtx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(srvCtx, TLS1_3_VERSION);
    SSL_CTX_use_certificate(srvCtx, cert);
    SSL_CTX_use_PrivateKey(srvCtx, pkey);

    int listenFd = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(::bind(listenFd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0, "bind");
    CHECK(::listen(listenFd, 8) == 0, "listen");
    socklen_t alen = sizeof(addr);
    ::getsockname(listenFd, reinterpret_cast<struct sockaddr*>(&addr), &alen);
    uint16_t port = ntohs(addr.sin_port);

    auto sendSignedFrame = [&](SSL* ssl, const std::string& type, const std::string& nonce,
                               const sls::JsonValue& payload) -> bool {
        int64_t nowMs = sls::currentWallTimeMs();
        sls::JsonValue f = sls::JsonValue::makeObject();
        f.set("type", sls::JsonValue::makeString(type));
        f.set("server_time", sls::JsonValue::makeInt(nowMs));
        f.set("nonce", sls::JsonValue::makeString(nonce));
        f.set("kid", sls::JsonValue::makeString(edKp->kid));
        f.set("payload", payload);
        auto canon = sls::serializeCanonicalJson(f);
        if (!canon) return false;
        auto sig = sls::ed25519Sign(
            reinterpret_cast<const uint8_t*>(canon->data()), canon->size(), edKp->privateKey.data());
        if (!sig) return false;
        f.set("signature", sls::JsonValue::makeString(sls::base64Encode(sig->data(), sig->size())));
        auto body = sls::serializeCanonicalJson(f);
        if (!body) return false;
        uint32_t len = static_cast<uint32_t>(body->size());
        uint8_t hdr[4] = {
            static_cast<uint8_t>((len >> 24) & 0xFF),
            static_cast<uint8_t>((len >> 16) & 0xFF),
            static_cast<uint8_t>((len >> 8) & 0xFF),
            static_cast<uint8_t>(len & 0xFF)
        };
        return SSL_write(ssl, hdr, 4) == 4 &&
               SSL_write(ssl, body->data(), static_cast<int>(body->size())) ==
                   static_cast<int>(body->size());
    };

    auto readClientFrame = [&](SSL* ssl, sls::JsonValue& out) -> bool {
        uint8_t hdr[4] = {};
        size_t got = 0;
        while (got < 4) {
            int n = SSL_read(ssl, hdr + got, static_cast<int>(4 - got));
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        uint32_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                       (static_cast<uint32_t>(hdr[1]) << 16) |
                       (static_cast<uint32_t>(hdr[2]) << 8) |
                       static_cast<uint32_t>(hdr[3]);
        if (len == 0 || len > 65536) return false;
        std::string body(len, '\0');
        got = 0;
        while (got < len) {
            int n = SSL_read(ssl, &body[got], static_cast<int>(len - got));
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        auto parsed = sls::parseJsonStrict(body);
        if (!parsed.ok || !parsed.value.isObject()) return false;
        out = std::move(parsed.value);
        return true;
    };

    std::atomic<bool> stopFlag{false};
    std::thread srvThread([&]() {
        while (!stopFlag.load()) {
            int cfd = ::accept(listenFd, nullptr, nullptr);
            if (cfd < 0) break;
            SSL* ssl = SSL_new(srvCtx);
            SSL_set_fd(ssl, cfd);
            if (SSL_accept(ssl) == 1) {
                const std::string srvNonce = sls::randomBase64Url(32).value();
                sls::JsonValue helloPayload = sls::JsonValue::makeObject();
                helloPayload.set("protocol_version", sls::JsonValue::makeInt(2));
                helloPayload.set("server_nonce", sls::JsonValue::makeString(srvNonce));
                helloPayload.set("server_time", sls::JsonValue::makeInt(sls::currentWallTimeMs()));
                helloPayload.set("server_x25519_pub", sls::JsonValue::makeString(xSrv->publicKeyB64Url));
                sendSignedFrame(ssl, "SERVER_HELLO", srvNonce, helloPayload);

                sls::JsonValue req;
                while (readClientFrame(ssl, req)) {
                    const std::string reqType = req.getString("type").value_or("");
                    const std::string reqNonce = req.getString("nonce").value_or("");
                    if (reqType == "AUTH_REQUEST") {
                        sls::JsonValue resp = sls::JsonValue::makeObject();
                        resp.set("valid", sls::JsonValue::makeBool(true));
                        resp.set("code", sls::JsonValue::makeString("VALID"));
                        resp.set("message", sls::JsonValue::makeString("OK"));
                        resp.set("lease_id", sls::JsonValue::makeString("lease-errq-1"));
                        resp.set("license_id", sls::JsonValue::makeString("lic-errq-1"));
                        resp.set("product_id", sls::JsonValue::makeString("prod-errq-1"));
                        resp.set("machine_id", sls::JsonValue::makeString("mach-errq-1"));
                        resp.set("expires_at", sls::JsonValue::makeString("2099-01-01T00:00:00Z"));
                        resp.set("heartbeat_interval_seconds", sls::JsonValue::makeInt(120));
                        resp.set("session_encrypted", sls::JsonValue::makeBool(true));
                        sendSignedFrame(ssl, "AUTH_RESPONSE", reqNonce, resp);
                    } else if (reqType == "HEARTBEAT") {
                        // Brief delay ensures client's non-blocking SSL_read hits WANT_READ (EAGAIN)
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        sls::JsonValue resp = sls::JsonValue::makeObject();
                        resp.set("valid", sls::JsonValue::makeBool(true));
                        resp.set("code", sls::JsonValue::makeString("VALID"));
                        resp.set("expires_at", sls::JsonValue::makeString("2099-01-01T00:00:00Z"));
                        sendSignedFrame(ssl, "HEARTBEAT_RESPONSE", reqNonce, resp);
                    } else if (reqType == "LOGOUT") {
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));
                        sls::JsonValue resp = sls::JsonValue::makeObject();
                        resp.set("logged_out", sls::JsonValue::makeBool(true));
                        sendSignedFrame(ssl, "LOGOUT_RESPONSE", reqNonce, resp);
                        break;
                    }
                }
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ::close(cfd);
        }
    });

    struct ServerCleanup {
        std::atomic<bool>& stopRef;
        int listenFd;
        std::thread& thr;
        SSL_CTX* ctx;
        X509* c;
        EVP_PKEY* k;
        std::string certFile;
        ~ServerCleanup() {
            stopRef.store(true);
            ::shutdown(listenFd, SHUT_RDWR);
            ::close(listenFd);
            if (thr.joinable()) thr.join();
            SSL_CTX_free(ctx);
            X509_free(c);
            EVP_PKEY_free(k);
            std::remove(certFile.c_str());
            ERR_clear_error();
        }
    } cleanupGuard{stopFlag, listenFd, srvThread, srvCtx, cert, pkey, certPath};

    sls::Ed25519KeyRing kr;
    kr.addRawKey(edKp->publicKey);
    sls::TlsConnectOptions o;
    o.host = "127.0.0.1";
    o.port = port;
    o.caCertPath = certPath;

    ERR_clear_error();

    // 0. Failing TlsSocketClient::connect() with wrong SPKI pin must leave 0 queued OpenSSL errors
    {
        sls::TlsSocketClient badPinCli(kr);
        sls::TlsConnectOptions badPinO = o;
        badPinO.pinSpkiSha256Hex = std::string(64, '0');
        auto pinRes = badPinCli.connect(badPinO);
        CHECK(!pinRes.ok && pinRes.exitCode == sls::ExitCode::PinMismatch, "pin mismatch fails");
        CHECK(ERR_peek_error() == 0, "pin mismatch leaves 0 queued OpenSSL errors");
    }

    sls::TlsSocketClient cli(kr);
    CHECK(cli.connect(o).ok, "connect for error-queue hygiene test");
    CHECK(ERR_peek_error() == 0, "connect leaves 0 queued OpenSSL errors");

    sls::AuthRequestOptions aopts;
    aopts.product = "demo";
    aopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
    aopts.fingerprint = sls::sha256Hex("fp-errq");
    CHECK(cli.authenticate(aopts).ok, "authenticate for error-queue hygiene test");
    CHECK(ERR_peek_error() == 0, "authenticate leaves 0 queued OpenSSL errors");

    // 1. Failing Ed25519KeyRing::loadFromSource(bad PEM) must leave 0 queued OpenSSL errors
    {
        sls::Ed25519KeyRing tmpKr;
        std::string err;
        CHECK(!tmpKr.loadFromSource("-----BEGIN PUBLIC KEY-----\nBAD!!!\n-----END PUBLIC KEY-----", err),
              "bad PEM rejected");
        CHECK(ERR_peek_error() == 0, "bad PEM leaves 0 queued OpenSSL errors");
    }

    // 2. Failing TlsSocketClient::connect() with missing CA on same thread must leave 0 queued OpenSSL errors
    {
        sls::TlsSocketClient badCaCli(kr);
        sls::TlsConnectOptions badO = o;
        badO.caCertPath = "/nonexistent/sls_missing_ca_file_99999.pem";
        CHECK(!badCaCli.connect(badO).ok, "missing CA connect fails");
        CHECK(ERR_peek_error() == 0, "failed CA connect leaves 0 queued OpenSSL errors");
    }

    // 3. Even if caller code leaves a stale OpenSSL error on the thread queue, heartbeat/wait/logout succeed!
    {
        BIO* b = BIO_new_file("/nonexistent/sls_caller_stale_err_99999", "rb");
        if (b) BIO_free(b);
        CHECK(ERR_peek_error() != 0, "simulated foreign OpenSSL error is queued");

        auto hb = cli.heartbeat(false);
        CHECK(hb.ok, "heartbeat succeeds despite stale thread OpenSSL error");
        CHECK(ERR_peek_error() == 0, "error queue clean after heartbeat");
    }
    {
        BIO* b = BIO_new_file("/nonexistent/sls_caller_stale_err_99999", "rb");
        if (b) BIO_free(b);
        CHECK(ERR_peek_error() != 0, "simulated foreign OpenSSL error before waitAndMonitor");

        auto wr = cli.waitAndMonitor(0.06);
        CHECK(wr.ok, "waitAndMonitor succeeds despite stale thread OpenSSL error");
    }
    {
        BIO* b = BIO_new_file("/nonexistent/sls_caller_stale_err_99999", "rb");
        if (b) BIO_free(b);
        CHECK(ERR_peek_error() != 0, "simulated foreign OpenSSL error before logout");

        auto lo = cli.logout();
        CHECK(lo.ok, "logout succeeds despite stale thread OpenSSL error");
        CHECK(ERR_peek_error() == 0, "error queue clean after logout");
    }
#endif
}

void testTier5Regressions() {
    // T5-C1-05: RFC 8785 JCS parity on integers outside IEEE-754 safe range [-2^53+1, 2^53-1]
    {
        auto p1 = sls::parseJsonStrict(
            R"({"safe":9007199254740991,"plus1":9007199254740992,"plus2":9007199254740993})");
        CHECK(p1.ok, "parse safe/plus1/plus2 JSON");
        auto jcs1 = sls::serializeCanonicalJson(p1.value);
        CHECK(jcs1.has_value(), "serialize safe/plus1/plus2 JCS");
        CHECK(*jcs1 == R"({"plus1":9007199254740992,"plus2":9007199254740992,"safe":9007199254740991})",
              "JCS matches ES6 Number::toString for 2^53 and 2^53+1 (got: " + *jcs1 + ")");

        auto p2 = sls::parseJsonStrict(
            R"({"i64max":9223372036854775807,"i64min":-9223372036854775808})");
        CHECK(p2.ok, "parse INT64_MAX/INT64_MIN JSON");
        auto jcs2 = sls::serializeCanonicalJson(p2.value);
        CHECK(jcs2.has_value(), "serialize INT64_MAX/INT64_MIN JCS");
        CHECK(*jcs2 == R"({"i64max":9223372036854776000,"i64min":-9223372036854776000})",
              "JCS matches ES6 for INT64_MAX/INT64_MIN (got: " + *jcs2 + ")");

        auto p3 = sls::parseJsonStrict(R"({"neg_over_safe":-9007199254740993})");
        CHECK(p3.ok, "parse -9007199254740993 JSON");
        auto jcs3 = sls::serializeCanonicalJson(p3.value);
        CHECK(jcs3.has_value(), "serialize -9007199254740993 JCS");
        CHECK(*jcs3 == R"({"neg_over_safe":-9007199254740992})",
              "JCS matches ES6 for -9007199254740993 (got: " + *jcs3 + ")");

        // Also check programmatic JsonValue::makeInt outside safe range
        sls::JsonValue obj = sls::JsonValue::makeObject();
        obj.set("max", sls::JsonValue::makeInt(std::numeric_limits<int64_t>::max()));
        obj.set("min", sls::JsonValue::makeInt(std::numeric_limits<int64_t>::min()));
        obj.set("safeNeg", sls::JsonValue::makeInt(-9007199254740991LL));
        auto jcs4 = sls::serializeCanonicalJson(obj);
        CHECK(jcs4.has_value(), "serialize programmatic int64 extremes");
        CHECK(*jcs4 == R"({"max":9223372036854776000,"min":-9223372036854776000,"safeNeg":-9007199254740991})",
              "programmatic makeInt JCS matches ES6 (got: " + *jcs4 + ")");
    }

    // T5-C1-06: Ed25519KeyRing skips expired and malformed retiring JWKS keys while keeping active/non-expired retiring keys
    {
        auto kpActive = sls::ed25519GenerateKeyPair();
        auto kpRetiringValid = sls::ed25519GenerateKeyPair();
        auto kpRetiringExpired = sls::ed25519GenerateKeyPair();
        auto kpRetiringBadDate = sls::ed25519GenerateKeyPair();
        CHECK(kpActive && kpRetiringValid && kpRetiringExpired && kpRetiringBadDate,
              "generate 4 Ed25519 keypairs for retiring-expiry test");

        std::string jwksJson =
            std::string("{\"keys\":[") +
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"" +
            kpActive->kid + "\",\"x\":\"" +
            sls::base64UrlEncode(kpActive->publicKey.data(), 32) + "\",\"status\":\"active\"}," +
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"" +
            kpRetiringValid->kid + "\",\"x\":\"" +
            sls::base64UrlEncode(kpRetiringValid->publicKey.data(), 32) +
            "\",\"status\":\"retiring\",\"expires_at\":\"2099-01-01T00:00:00.000Z\"}," +
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"" +
            kpRetiringExpired->kid + "\",\"x\":\"" +
            sls::base64UrlEncode(kpRetiringExpired->publicKey.data(), 32) +
            "\",\"status\":\"retiring\",\"expires_at\":\"2020-01-01T00:00:00.000Z\"}," +
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"kid\":\"" +
            kpRetiringBadDate->kid + "\",\"x\":\"" +
            sls::base64UrlEncode(kpRetiringBadDate->publicKey.data(), 32) +
            "\",\"status\":\"retiring\",\"expires_at\":\"not-a-date\"}" +
            "]}";

        sls::Ed25519KeyRing kr;
        std::string err;
        CHECK(kr.loadFromSource(jwksJson, err), "load mixed JWKS: " + err);
        CHECK(kr.size() == 2, "exactly 2 keys loaded (active + valid retiring)");
        CHECK(kr.resolve(kpActive->kid).has_value(), "active key present");
        CHECK(kr.resolve(kpRetiringValid->kid).has_value(), "non-expired retiring key present");
        CHECK(!kr.resolve(kpRetiringExpired->kid).has_value(), "expired retiring key skipped");
        CHECK(!kr.resolve(kpRetiringBadDate->kid).has_value(), "malformed retiring key skipped");

        // JWKS containing ONLY expired retiring key must fail to load
        std::string expiredOnlyJwks =
            std::string("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"") +
            kpRetiringExpired->kid + "\",\"x\":\"" +
            sls::base64UrlEncode(kpRetiringExpired->publicKey.data(), 32) +
            "\",\"status\":\"retiring\",\"expires_at\":\"2020-01-01T00:00:00Z\"}]}";
        sls::Ed25519KeyRing emptyKr;
        CHECK(!emptyKr.loadFromSource(expiredOnlyJwks, err),
              "JWKS with only expired retiring key rejected");
    }

    // T5-P1-02: whitespace-only opts.fingerprint on machine/borrow aes-256-gcm+ed25519 returns
    // MISSING_DECRYPTION_KEY even when `enc` is malformed (matching @sls/core & @sls/sdk-node)
    {
        auto kp = sls::ed25519GenerateKeyPair();
        CHECK(kp.has_value(), "generate keypair for T5-P1-02");
        sls::Ed25519KeyRing kr;
        kr.addRawKey(kp->publicKey);

        const std::string badEnc = "not-three-dot-separated-parts";
        for (const std::string& domain : {std::string("machine"), std::string("borrow")}) {
            const std::string signingInput = domain + "/" + kp->kid + "/" + badEnc;
            auto sig = sls::ed25519Sign(
                reinterpret_cast<const uint8_t*>(signingInput.data()),
                signingInput.size(),
                kp->privateKey.data());
            CHECK(sig.has_value(), "sign synthetic malformed-enc cert");

            sls::JsonValue envObj = sls::JsonValue::makeObject();
            envObj.set("alg", sls::JsonValue::makeString("aes-256-gcm+ed25519"));
            envObj.set("kid", sls::JsonValue::makeString(kp->kid));
            envObj.set("enc", sls::JsonValue::makeString(badEnc));
            envObj.set("sig", sls::JsonValue::makeString(sls::base64Encode(sig->data(), sig->size())));
            auto envJson = sls::serializeCanonicalJson(envObj);
            CHECK(envJson.has_value(), "serialize synthetic envelope");
            const std::string envB64 = sls::base64Encode(
                reinterpret_cast<const uint8_t*>(envJson->data()), envJson->size());
            const std::string label =
                (domain == "machine") ? "MACHINE CERTIFICATE" : "BORROW CERTIFICATE";
            const std::string pem =
                "-----BEGIN " + label + "-----\n" + envB64 + "\n-----END " + label + "-----\n";

            sls::OfflineCertVerifyOptions vopts;
            vopts.expectedDomain = domain;
            vopts.licenseKey = "SLS-00000-00000-00000-00000-00000-00";
            vopts.fingerprint = "   \t\n  ";
            auto vres = sls::verifyOfflineCertPem(pem, kr, vopts);
            CHECK(!vres.valid && vres.reason == "MISSING_DECRYPTION_KEY",
                  "whitespace-only fingerprint on " + domain + " returns MISSING_DECRYPTION_KEY (got: " + vres.reason + ")");
        }
    }
}

} // namespace

int main() {
    runTest("encodings_and_random", testEncodingsAndRandom);
    runTest("hash_and_kdf", testHashAndKdf);
    runTest("aes_256_gcm", testAesGcm);
    runTest("ed25519_and_keyring", testEd25519AndKeyRing);
    runTest("x25519_and_session_key", testX25519AndSessionKey);
    runTest("crockford_license_key", testCrockfordLicenseKey);
    runTest("strict_json_parser", testStrictJsonParser);
    runTest("canonical_json_jcs", testCanonicalJsonJcs);
    runTest("hwid_collector", testHwidCollector);
    runTest("offline_license_certs", testOfflineLicenseCerts);
    runTest("clock_guard", testClockGuard);
    runTest("loopback_tls_pin_and_self_signed_ca", testLoopbackTlsPinAndSelfSignedCa);
    runTest("locale_safe_json_float_parsing", testLocaleSafeJsonFloatParsing);
    runTest("tls_hardening_regressions", testTlsHardeningRegressions);
    runTest("clock_guard_tamper_sticky", testClockGuardTamperSticky);
    runTest("openssl_error_queue_hygiene", testOpenSslErrorQueueHygiene);
    runTest("tier5_regressions", testTier5Regressions);

    std::cout << "\nSummary: " << gPassed << " passed, " << gFailed << " failed.\n";
    return gFailed == 0 ? 0 : 1;
}
