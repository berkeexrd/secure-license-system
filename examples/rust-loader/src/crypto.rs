//! Cryptographic primitives backed by system OpenSSL 3 (`libcrypto`):
//! - CSPRNG (`RAND_bytes`)
//! - SHA-256 & HMAC-SHA256 & RFC 5869 HKDF-SHA256 (`sls-v2-session`)
//! - Ed25519 signature verification with strict RFC 8032 canonical `S < L` check
//! - RFC 7638 Ed25519 JWK thumbprint (`kid`) & JWKS/hex/b64url/PEM key ring loader
//! - Ephemeral X25519 ECDH with constant-time all-zero low-order rejection
//! - AES-256-GCM AEAD decryption with 96-bit IV, 128-bit tag, and AAD
//! - Crockford Base32 MOD-1021 license key syntax validator

use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_uint, c_void};
use std::fs;
use std::path::Path;
use std::ptr;

use crate::json;

const EVP_PKEY_ED25519: c_int = 1087;
const EVP_PKEY_X25519: c_int = 1034;
const EVP_CTRL_GCM_SET_IVLEN: c_int = 9;
const EVP_CTRL_GCM_SET_TAG: c_int = 17;

/// Ed25519 subgroup order L in little-endian byte order (RFC 8032).
const ED25519_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
    0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x10,
];

#[repr(C)]
pub struct EVP_MD {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_MD_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_PKEY_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_CIPHER {
    _private: [u8; 0],
}
#[repr(C)]
pub struct EVP_CIPHER_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct ENGINE {
    _private: [u8; 0],
}

extern "C" {
    fn RAND_bytes(buf: *mut u8, num: c_int) -> c_int;
    fn OPENSSL_cleanse(ptr: *mut c_void, len: usize);
    fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int;
    fn ERR_clear_error();

    fn EVP_sha256() -> *const EVP_MD;
    fn EVP_MD_CTX_new() -> *mut EVP_MD_CTX;
    fn EVP_MD_CTX_free(ctx: *mut EVP_MD_CTX);
    fn EVP_DigestInit_ex(ctx: *mut EVP_MD_CTX, md: *const EVP_MD, engine: *mut ENGINE) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut EVP_MD_CTX, d: *const c_void, cnt: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut EVP_MD_CTX, md: *mut u8, s: *mut c_uint) -> c_int;

    fn HMAC(
        evp_md: *const EVP_MD,
        key: *const c_void,
        key_len: c_int,
        d: *const u8,
        n: usize,
        md: *mut u8,
        md_len: *mut c_uint,
    ) -> *mut u8;

    fn EVP_PKEY_new_raw_public_key(
        ty: c_int,
        e: *mut ENGINE,
        key: *const u8,
        keylen: usize,
    ) -> *mut EVP_PKEY;
    fn EVP_PKEY_new_raw_private_key(
        ty: c_int,
        e: *mut ENGINE,
        key: *const u8,
        keylen: usize,
    ) -> *mut EVP_PKEY;
    fn EVP_PKEY_get_raw_public_key(pkey: *const EVP_PKEY, pub_buf: *mut u8, len: *mut usize) -> c_int;
    fn EVP_PKEY_get_raw_private_key(pkey: *const EVP_PKEY, priv_buf: *mut u8, len: *mut usize) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);

    fn EVP_PKEY_CTX_new_id(id: c_int, e: *mut ENGINE) -> *mut EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_new(pkey: *mut EVP_PKEY, e: *mut ENGINE) -> *mut EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_free(ctx: *mut EVP_PKEY_CTX);
    fn EVP_PKEY_keygen_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_keygen(ctx: *mut EVP_PKEY_CTX, ppkey: *mut *mut EVP_PKEY) -> c_int;
    fn EVP_PKEY_derive_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_derive_set_peer(ctx: *mut EVP_PKEY_CTX, peer: *mut EVP_PKEY) -> c_int;
    fn EVP_PKEY_derive(ctx: *mut EVP_PKEY_CTX, key: *mut u8, keylen: *mut usize) -> c_int;

    fn EVP_DigestVerifyInit(
        ctx: *mut EVP_MD_CTX,
        pctx: *mut *mut EVP_PKEY_CTX,
        md: *const EVP_MD,
        e: *mut ENGINE,
        pkey: *mut EVP_PKEY,
    ) -> c_int;
    fn EVP_DigestVerify(
        ctx: *mut EVP_MD_CTX,
        sigret: *const u8,
        siglen: usize,
        tbs: *const u8,
        tbslen: usize,
    ) -> c_int;

    fn EVP_aes_256_gcm() -> *const EVP_CIPHER;
    fn EVP_CIPHER_CTX_new() -> *mut EVP_CIPHER_CTX;
    fn EVP_CIPHER_CTX_free(ctx: *mut EVP_CIPHER_CTX);
    fn EVP_DecryptInit_ex(
        ctx: *mut EVP_CIPHER_CTX,
        cipher: *const EVP_CIPHER,
        engine: *mut ENGINE,
        key: *const u8,
        iv: *const u8,
    ) -> c_int;
    fn EVP_CIPHER_CTX_ctrl(
        ctx: *mut EVP_CIPHER_CTX,
        ty: c_int,
        arg: c_int,
        ptr: *mut c_void,
    ) -> c_int;
    fn EVP_DecryptUpdate(
        ctx: *mut EVP_CIPHER_CTX,
        out: *mut u8,
        outl: *mut c_int,
        in_buf: *const u8,
        inl: c_int,
    ) -> c_int;
    fn EVP_DecryptFinal_ex(
        ctx: *mut EVP_CIPHER_CTX,
        outm: *mut u8,
        outl: *mut c_int,
    ) -> c_int;
}

/// Zero-on-drop buffer for sensitive key material.
pub struct SecretBytes {
    buf: Vec<u8>,
}

impl SecretBytes {
    pub fn new(buf: Vec<u8>) -> Self {
        Self { buf }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        secure_zero(&mut self.buf);
    }
}

pub fn secure_zero(buf: &mut [u8]) {
    if !buf.is_empty() {
        unsafe {
            OPENSSL_cleanse(buf.as_mut_ptr() as *mut c_void, buf.len());
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    unsafe { CRYPTO_memcmp(a.as_ptr() as *const c_void, b.as_ptr() as *const c_void, a.len()) == 0 }
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; len];
    if len == 0 {
        return Ok(out);
    }
    let ok = unsafe { RAND_bytes(out.as_mut_ptr(), len as c_int) };
    if ok != 1 {
        unsafe { ERR_clear_error() };
        return Err("OpenSSL RAND_bytes failed".to_string());
    }
    Ok(out)
}

pub struct Sha256Hasher {
    ctx: *mut EVP_MD_CTX,
}

impl Sha256Hasher {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let ctx = EVP_MD_CTX_new();
            if ctx.is_null() {
                return Err("EVP_MD_CTX_new failed".to_string());
            }
            if EVP_DigestInit_ex(ctx, EVP_sha256(), ptr::null_mut()) != 1 {
                EVP_MD_CTX_free(ctx);
                ERR_clear_error();
                return Err("EVP_DigestInit_ex(SHA-256) failed".to_string());
            }
            Ok(Self { ctx })
        }
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let rc = unsafe { EVP_DigestUpdate(self.ctx, data.as_ptr() as *const c_void, data.len()) };
        if rc != 1 {
            unsafe { ERR_clear_error() };
            return Err("EVP_DigestUpdate failed".to_string());
        }
        Ok(())
    }

    pub fn finalize(self) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        let mut out_len: c_uint = 0;
        let rc = unsafe { EVP_DigestFinal_ex(self.ctx, out.as_mut_ptr(), &mut out_len) };
        if rc != 1 || out_len != 32 {
            unsafe { ERR_clear_error() };
            return Err("EVP_DigestFinal_ex failed".to_string());
        }
        Ok(out)
    }
}

impl Drop for Sha256Hasher {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { EVP_MD_CTX_free(self.ctx) };
            self.ctx = ptr::null_mut();
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new().expect("SHA-256 init");
    h.update(data).expect("SHA-256 update");
    h.finalize().expect("SHA-256 finalize")
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    let mut out_len: c_uint = 0;
    let dummy: u8 = 0;
    let k_ptr = if key.is_empty() {
        &dummy as *const u8
    } else {
        key.as_ptr()
    };
    let d_ptr = if data.is_empty() {
        &dummy as *const u8
    } else {
        data.as_ptr()
    };
    let res = unsafe {
        HMAC(
            EVP_sha256(),
            k_ptr as *const c_void,
            key.len() as c_int,
            d_ptr,
            data.len(),
            out.as_mut_ptr(),
            &mut out_len,
        )
    };
    if res.is_null() || out_len != 32 {
        unsafe { ERR_clear_error() };
        return Err("HMAC-SHA256 failed".to_string());
    }
    Ok(out)
}

/// RFC 5869 HKDF-SHA256 single-block (32-byte) key derivation.
pub fn derive_v2_session_key(
    shared_secret: &[u8; 32],
    server_nonce_raw: &[u8],
    client_nonce_raw: &[u8],
) -> Result<SecretBytes, String> {
    if server_nonce_raw.len() < 16 || client_nonce_raw.len() < 16 {
        return Err("Invalid nonce length for HKDF".to_string());
    }
    let mut salt = Vec::with_capacity(server_nonce_raw.len() + client_nonce_raw.len());
    salt.extend_from_slice(server_nonce_raw);
    salt.extend_from_slice(client_nonce_raw);

    // HKDF-Extract(salt, IKM)
    let mut prk = hmac_sha256(&salt, shared_secret)?;
    secure_zero(&mut salt);

    // HKDF-Expand(PRK, info="sls-v2-session", L=32) -> T(1) = HMAC(PRK, info || 0x01)
    let info = b"sls-v2-session";
    let mut expand_input = Vec::with_capacity(info.len() + 1);
    expand_input.extend_from_slice(info);
    expand_input.push(0x01);

    let okm = hmac_sha256(&prk, &expand_input)?;
    secure_zero(&mut prk);
    Ok(SecretBytes::new(okm.to_vec()))
}

// ---------------------------------------------------------------------------
// Hex / Base64 / Base64Url strict codecs
// ---------------------------------------------------------------------------

pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_strict(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode_impl(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(alphabet[((n >> 18) & 63) as usize] as char);
        out.push(alphabet[((n >> 12) & 63) as usize] as char);
        out.push(alphabet[((n >> 6) & 63) as usize] as char);
        out.push(alphabet[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(alphabet[((n >> 18) & 63) as usize] as char);
            out.push(alphabet[((n >> 12) & 63) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(alphabet[((n >> 18) & 63) as usize] as char);
            out.push(alphabet[((n >> 12) & 63) as usize] as char);
            out.push(alphabet[((n >> 6) & 63) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    b64_encode_impl(data, B64_STD, true)
}

pub fn base64url_encode(data: &[u8]) -> String {
    b64_encode_impl(data, B64_URL, false)
}

fn b64_val(b: u8, url: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' if !url => Some(62),
        b'/' if !url => Some(63),
        b'-' if url => Some(62),
        b'_' if url => Some(63),
        _ => None,
    }
}

pub fn base64_decode_strict(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0], false)?;
        let b = b64_val(chunk[1], false)?;
        if chunk[2] == b'=' && chunk[3] == b'=' && is_last {
            if (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' && is_last {
            let c = b64_val(chunk[2], false)?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(chunk[2], false)?;
            let d = b64_val(chunk[3], false)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    if base64_encode(&out) != s {
        return None;
    }
    Some(out)
}

pub fn base64url_decode_strict(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let rem = bytes.len() % 4;
    if rem == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = b64_val(bytes[i], true)?;
        let b = b64_val(bytes[i + 1], true)?;
        let c = b64_val(bytes[i + 2], true)?;
        let d = b64_val(bytes[i + 3], true)?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match rem {
        2 => {
            let a = b64_val(bytes[i], true)?;
            let b = b64_val(bytes[i + 1], true)?;
            if (b & 0x0f) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = b64_val(bytes[i], true)?;
            let b = b64_val(bytes[i + 1], true)?;
            let c = b64_val(bytes[i + 2], true)?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => {}
    }
    if base64url_encode(&out) != s {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Ed25519 + RFC 7638 KeyRing
// ---------------------------------------------------------------------------

pub fn is_canonical_ed25519_signature(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    for i in (0..32).rev() {
        let s_byte = sig[32 + i];
        let l_byte = ED25519_ORDER_L_LE[i];
        if s_byte < l_byte {
            return true;
        }
        if s_byte > l_byte {
            return false;
        }
    }
    false
}

pub fn compute_ed25519_kid(raw_pub: &[u8; 32]) -> String {
    let x = base64url_encode(raw_pub);
    let thumbprint_input = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
    base64url_encode(&sha256(thumbprint_input.as_bytes()))
}

pub fn ed25519_verify(msg: &[u8], sig: &[u8], raw_pub: &[u8; 32]) -> bool {
    if !is_canonical_ed25519_signature(sig) {
        return false;
    }
    unsafe {
        let pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, ptr::null_mut(), raw_pub.as_ptr(), 32);
        if pkey.is_null() {
            ERR_clear_error();
            return false;
        }
        let md_ctx = EVP_MD_CTX_new();
        if md_ctx.is_null() {
            EVP_PKEY_free(pkey);
            ERR_clear_error();
            return false;
        }
        let dummy: u8 = 0;
        let m_ptr = if msg.is_empty() { &dummy } else { msg.as_ptr() };
        let ok = EVP_DigestVerifyInit(md_ctx, ptr::null_mut(), ptr::null(), ptr::null_mut(), pkey) == 1
            && EVP_DigestVerify(md_ctx, sig.as_ptr(), sig.len(), m_ptr, msg.len()) == 1;
        EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        if !ok {
            ERR_clear_error();
        }
        ok
    }
}

pub struct Ed25519KeyRing {
    keys: BTreeMap<String, [u8; 32]>,
}

impl Ed25519KeyRing {
    pub fn load_from_source(source: &str) -> Result<Self, String> {
        let trimmed = source.trim();
        let content = if Path::new(trimmed).is_file() {
            fs::read_to_string(trimmed)
                .map_err(|e| format!("Failed to read public key file '{trimmed}': {e}"))?
        } else {
            trimmed.to_string()
        };
        Self::parse_content(content.trim())
    }

    fn parse_content(content: &str) -> Result<Self, String> {
        let mut keys = BTreeMap::new();

        // 1. JWKS JSON document
        if content.starts_with('{') {
            let root = json::parse_strict(content)?;
            let arr = root
                .get("keys")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "JWKS JSON missing 'keys' array".to_string())?;
            for item in arr {
                if item.get_str("status") == Some("revoked") {
                    continue;
                }
                if item.get_str("kty") != Some("OKP") || item.get_str("crv") != Some("Ed25519") {
                    continue;
                }
                if let Some(x) = item.get_str("x") {
                    if let Some(raw) = base64url_decode_strict(x) {
                        if raw.len() == 32 {
                            let mut pub32 = [0u8; 32];
                            pub32.copy_from_slice(&raw);
                            let computed_kid = compute_ed25519_kid(&pub32);
                            if let Some(declared) = item.get_str("kid") {
                                if declared != computed_kid {
                                    return Err(format!(
                                        "JWKS kid mismatch: declared '{declared}' != RFC 7638 '{computed_kid}'"
                                    ));
                                }
                            }
                            keys.insert(computed_kid, pub32);
                        }
                    }
                }
            }
            if keys.is_empty() {
                return Err("No active Ed25519 keys found in JWKS".to_string());
            }
            return Ok(Self { keys });
        }

        // 2. PEM SPKI Ed25519 public key (44-byte SubjectPublicKeyInfo = 12-byte ASN.1 header + 32-byte key)
        if content.contains("BEGIN PUBLIC KEY") {
            let b64: String = content
                .lines()
                .filter(|l| !l.trim().starts_with("-----"))
                .map(|l| l.trim())
                .collect();
            let der = base64_decode_strict(&b64)
                .ok_or_else(|| "Invalid PEM base64 public key".to_string())?;
            const ED25519_SPKI_PREFIX: [u8; 12] = [
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
                return Err("Unsupported PEM public key (expected Ed25519 SPKI)".to_string());
            }
            let mut pub32 = [0u8; 32];
            pub32.copy_from_slice(&der[12..44]);
            keys.insert(compute_ed25519_kid(&pub32), pub32);
            return Ok(Self { keys });
        }

        // 3. 64-char hex, 43-char base64url, or 44-char base64 raw 32-byte key
        let raw = if content.len() == 64 {
            hex_decode_strict(content)
        } else if content.len() == 43 {
            base64url_decode_strict(content)
        } else if content.len() == 44 {
            base64_decode_strict(content)
        } else {
            None
        }
        .filter(|v| v.len() == 32)
        .ok_or_else(|| "Unrecognized Ed25519 public key format (expected JWKS, PEM, 64-hex, or b64url)".to_string())?;

        let mut pub32 = [0u8; 32];
        pub32.copy_from_slice(&raw);
        keys.insert(compute_ed25519_kid(&pub32), pub32);
        Ok(Self { keys })
    }

    pub fn resolve(&self, kid: &str) -> Option<&[u8; 32]> {
        self.keys.get(kid)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }
}

// ---------------------------------------------------------------------------
// X25519 ECDH
// ---------------------------------------------------------------------------

pub struct X25519KeyPair {
    #[allow(dead_code)]
    pub public_key: [u8; 32],
    pub private_key: SecretBytes,
    pub public_key_b64url: String,
}

pub fn x25519_generate_keypair() -> Result<X25519KeyPair, String> {
    unsafe {
        let pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, ptr::null_mut());
        if pctx.is_null() {
            ERR_clear_error();
            return Err("EVP_PKEY_CTX_new_id(X25519) failed".to_string());
        }
        let mut pkey: *mut EVP_PKEY = ptr::null_mut();
        let ok = EVP_PKEY_keygen_init(pctx) > 0 && EVP_PKEY_keygen(pctx, &mut pkey) > 0;
        EVP_PKEY_CTX_free(pctx);
        if !ok || pkey.is_null() {
            ERR_clear_error();
            return Err("X25519 keygen failed".to_string());
        }
        let mut pub_buf = [0u8; 32];
        let mut priv_buf = vec![0u8; 32];
        let mut pub_len = 32usize;
        let mut priv_len = 32usize;
        let got = EVP_PKEY_get_raw_public_key(pkey, pub_buf.as_mut_ptr(), &mut pub_len) == 1
            && pub_len == 32
            && EVP_PKEY_get_raw_private_key(pkey, priv_buf.as_mut_ptr(), &mut priv_len) == 1
            && priv_len == 32;
        EVP_PKEY_free(pkey);
        if !got {
            secure_zero(&mut priv_buf);
            ERR_clear_error();
            return Err("Failed to export raw X25519 key material".to_string());
        }
        let b64 = base64url_encode(&pub_buf);
        Ok(X25519KeyPair {
            public_key: pub_buf,
            private_key: SecretBytes::new(priv_buf),
            public_key_b64url: b64,
        })
    }
}

pub fn x25519_derive_shared(
    raw_priv: &[u8],
    peer_pub: &[u8; 32],
) -> Result<[u8; 32], String> {
    if raw_priv.len() != 32 {
        return Err("Invalid X25519 private key length".to_string());
    }
    unsafe {
        let priv_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, ptr::null_mut(), raw_priv.as_ptr(), 32);
        if priv_key.is_null() {
            ERR_clear_error();
            return Err("EVP_PKEY_new_raw_private_key(X25519) failed".to_string());
        }
        let peer_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, ptr::null_mut(), peer_pub.as_ptr(), 32);
        if peer_key.is_null() {
            EVP_PKEY_free(priv_key);
            ERR_clear_error();
            return Err("EVP_PKEY_new_raw_public_key(X25519) failed".to_string());
        }
        let ctx = EVP_PKEY_CTX_new(priv_key, ptr::null_mut());
        let mut shared = [0u8; 32];
        let mut out_len = 32usize;
        let ok = !ctx.is_null()
            && EVP_PKEY_derive_init(ctx) == 1
            && EVP_PKEY_derive_set_peer(ctx, peer_key) == 1
            && EVP_PKEY_derive(ctx, shared.as_mut_ptr(), &mut out_len) == 1
            && out_len == 32;
        if !ctx.is_null() {
            EVP_PKEY_CTX_free(ctx);
        }
        EVP_PKEY_free(peer_key);
        EVP_PKEY_free(priv_key);
        if !ok {
            secure_zero(&mut shared);
            ERR_clear_error();
            return Err("X25519 ECDH derivation failed".to_string());
        }
        // RFC 7748 constant-time all-zero low-order shared secret rejection
        let mut acc = 0u8;
        for &b in &shared {
            acc |= b;
        }
        if acc == 0 {
            secure_zero(&mut shared);
            return Err("X25519 rejected low-order peer public key".to_string());
        }
        Ok(shared)
    }
}

// ---------------------------------------------------------------------------
// AES-256-GCM AEAD
// ---------------------------------------------------------------------------

pub fn aes256_gcm_decrypt(
    ciphertext: &[u8],
    key32: &[u8],
    iv12: &[u8],
    tag16: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if key32.len() != 32 || iv12.len() != 12 || tag16.len() != 16 {
        return Err("Invalid AES-256-GCM parameter sizes".to_string());
    }
    unsafe {
        let ctx = EVP_CIPHER_CTX_new();
        if ctx.is_null() {
            return Err("EVP_CIPHER_CTX_new failed".to_string());
        }
        let mut pt = vec![0u8; ciphertext.len()];
        let mut out_len: c_int = 0;
        let mut final_len: c_int = 0;
        let mut tag_copy = [0u8; 16];
        tag_copy.copy_from_slice(tag16);
        let dummy: u8 = 0;

        let ok = (|| -> bool {
            if EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), ptr::null_mut(), ptr::null(), ptr::null()) != 1 {
                return false;
            }
            if EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, ptr::null_mut()) != 1 {
                return false;
            }
            if EVP_DecryptInit_ex(ctx, ptr::null(), ptr::null_mut(), key32.as_ptr(), iv12.as_ptr()) != 1 {
                return false;
            }
            if !aad.is_empty() {
                let mut aad_out: c_int = 0;
                if EVP_DecryptUpdate(ctx, ptr::null_mut(), &mut aad_out, aad.as_ptr(), aad.len() as c_int) != 1 {
                    return false;
                }
            }
            if !ciphertext.is_empty() {
                if EVP_DecryptUpdate(
                    ctx,
                    pt.as_mut_ptr(),
                    &mut out_len,
                    ciphertext.as_ptr(),
                    ciphertext.len() as c_int,
                ) != 1
                {
                    return false;
                }
            }
            if EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_copy.as_mut_ptr() as *mut c_void) != 1 {
                return false;
            }
            let out_ptr = if pt.is_empty() {
                &dummy as *const u8 as *mut u8
            } else {
                pt.as_mut_ptr().add(out_len as usize)
            };
            EVP_DecryptFinal_ex(ctx, out_ptr, &mut final_len) == 1
        })();

        EVP_CIPHER_CTX_free(ctx);
        if !ok {
            secure_zero(&mut pt);
            ERR_clear_error();
            return Err("AES-256-GCM authentication tag verification failed".to_string());
        }
        pt.truncate((out_len + final_len) as usize);
        Ok(pt)
    }
}

// ---------------------------------------------------------------------------
// Crockford Base32 MOD-1021 license key canonicalizer & validator
// ---------------------------------------------------------------------------

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const UNIFIED_ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZILOU";

fn crockford_val(c: char) -> Option<u32> {
    let ch = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    CROCKFORD.iter().position(|&b| b as char == ch).map(|i| i as u32)
}

/// Validates and canonicalizes `<PREFIX>-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC`.
pub fn parse_and_validate_license_key(input: &str) -> Result<String, String> {
    let compact: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if compact.len() < 29 || compact.len() > 43 {
        return Err("Invalid license key length".to_string());
    }
    let prefix_len = compact.len() - 27;
    let prefix = &compact[..prefix_len];
    if prefix.len() < 2
        || prefix.len() > 16
        || !prefix.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err("Invalid license key prefix".to_string());
    }

    let mut body = String::with_capacity(25);
    for c in compact[prefix_len..prefix_len + 25].chars() {
        let v = crockford_val(c).ok_or_else(|| format!("Invalid Crockford Base32 character '{c}'"))?;
        body.push(CROCKFORD[v as usize] as char);
    }
    let mut check_norm = String::with_capacity(2);
    for c in compact[prefix_len + 25..].chars() {
        let v = crockford_val(c).ok_or_else(|| format!("Invalid checksum character '{c}'"))?;
        check_norm.push(CROCKFORD[v as usize] as char);
    }

    // Exact MOD-1021 polynomial checksum matching @sls/core and C++ SDK
    let mut acc: u32 = 1;
    for b in prefix.bytes().chain(body.bytes()) {
        let val = UNIFIED_ALPHABET
            .iter()
            .position(|&x| x == b)
            .ok_or_else(|| "Unsupported character in license key".to_string())? as u32;
        acc = (acc * 37 + val) % 1021;
    }
    acc = (acc * 37) % 1021;

    let expected = format!(
        "{}{}",
        CROCKFORD[((acc >> 5) & 31) as usize] as char,
        CROCKFORD[(acc & 31) as usize] as char
    );
    if !constant_time_eq(expected.as_bytes(), check_norm.as_bytes()) {
        return Err("License key MOD-1021 checksum mismatch".to_string());
    }
    Ok(format!(
        "{}-{}-{}-{}-{}-{}-{}",
        prefix,
        &body[0..5],
        &body[5..10],
        &body[10..15],
        &body[15..20],
        &body[20..25],
        check_norm
    ))
}

#[allow(dead_code)]
pub fn c_str_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned() }
}
