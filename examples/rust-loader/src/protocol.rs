//! Secure License System Protocol v2 Online Client
//!
//! Wire framing: 4-byte unsigned big-endian length prefix + UTF-8 JSON body.
//! Every server frame is Ed25519-signed over RFC 8785 canonical JSON, verified
//! against the pinned `Ed25519KeyRing` with canonical `S < L` enforcement,
//! nonce echo binding, and monotonic clock-skew rollback protection.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::crypto::{
    aes256_gcm_decrypt, base64_decode_strict, base64url_decode_strict, base64url_encode,
    constant_time_eq, derive_v2_session_key, ed25519_verify, hex_encode, random_bytes,
    secure_zero, x25519_derive_shared, x25519_generate_keypair, Ed25519KeyRing, SecretBytes,
    Sha256Hasher,
};
use crate::hwid::HardwareProfile;
use crate::json::{self, JsonValue};
use crate::tls::{TlsError, TlsOptions, TlsStream};

const MAX_OUTGOING_FRAME_BYTES: usize = 65_536; // 64 KiB
const MAX_INCOMING_FRAME_BYTES: usize = 524_288; // 512 KiB
const DEFAULT_CLOCK_SKEW_MS: i64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
#[allow(dead_code)]
pub enum ExitCode {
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
    ClockRollback = 10,
}

#[derive(Debug)]
pub struct ProtocolError {
    pub exit_code: ExitCode,
    pub code: String,
    pub message: String,
}

impl ProtocolError {
    pub fn new(exit_code: ExitCode, code: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            exit_code,
            code: code.into(),
            message: msg.into(),
        }
    }
}

pub struct ServerFrame {
    pub frame_type: String,
    #[allow(dead_code)]
    pub server_time: i64,
    pub nonce: String,
    pub payload: JsonValue,
}

pub struct AuthInfo {
    pub lease_id: String,
    pub license_id: String,
    #[allow(dead_code)]
    pub product_id: String,
    pub machine_id: String,
    pub expires_at: String,
    pub heartbeat_interval_seconds: i64,
    pub epoch: i64,
    pub session_encrypted: bool,
    pub entitlements: Vec<String>,
}

pub struct VariableInfo {
    pub encrypted: bool,
    pub found: bool,
    pub value: JsonValue,
}

pub struct DownloadInfo {
    pub fileid: String,
    pub filename: String,
    pub sha256: String,
    pub total_bytes: u64,
    pub total_chunks: u64,
    pub output_path: String,
}

pub struct ProtocolV2Client {
    stream: TlsStream,
    key_ring: Ed25519KeyRing,
    io_timeout_ms: i32,
    seq: u64,
    last_seen_server_time_ms: i64,
    server_nonce_raw: Vec<u8>,
    server_x25519_pub: [u8; 32],
    session_key: Option<SecretBytes>,
    product_id: String,
    lease_id: String,
    heartbeat_interval_secs: u64,
    pub revoked: bool,
    pub revoked_code: String,
    pub revoked_reason: String,
}

fn current_wall_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl ProtocolV2Client {
    pub fn connect(opts: &TlsOptions, key_ring: Ed25519KeyRing) -> Result<Self, ProtocolError> {
        let stream = TlsStream::connect(opts).map_err(|e| match e {
            TlsError::PinMismatch(m) => ProtocolError::new(ExitCode::PinMismatch, "PIN_MISMATCH", m),
            TlsError::Connection(m) => ProtocolError::new(ExitCode::TlsError, "TLS_CONNECT_FAILED", m),
            TlsError::Timeout => ProtocolError::new(ExitCode::TlsError, "TLS_TIMEOUT", "TLS handshake timed out"),
        })?;

        let mut client = Self {
            stream,
            key_ring,
            io_timeout_ms: opts.io_timeout_ms as i32,
            seq: 0,
            last_seen_server_time_ms: 0,
            server_nonce_raw: Vec::new(),
            server_x25519_pub: [0u8; 32],
            session_key: None,
            product_id: String::new(),
            lease_id: String::new(),
            heartbeat_interval_secs: 120,
            revoked: false,
            revoked_code: String::new(),
            revoked_reason: String::new(),
        };

        // Immediately receive & Ed25519-verify SERVER_HELLO
        let hello = client.receive_verified_frame(None, client.io_timeout_ms)?;
        if hello.frame_type != "SERVER_HELLO" {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "UNEXPECTED_FRAME",
                format!("Expected SERVER_HELLO, got {}", hello.frame_type),
            ));
        }
        let proto_ver = hello.payload.get_i64("protocol_version").unwrap_or(0);
        let s_nonce = hello
            .payload
            .get_str("server_nonce")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "INVALID_HELLO", "Missing server_nonce"))?;
        let s_x25519 = hello
            .payload
            .get_str("server_x25519_pub")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "INVALID_HELLO", "Missing server_x25519_pub"))?;

        if proto_ver != 2 || !constant_time_eq(s_nonce.as_bytes(), hello.nonce.as_bytes()) {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "INVALID_HELLO",
                "Protocol version or SERVER_HELLO nonce mismatch",
            ));
        }

        let s_nonce_raw = base64url_decode_strict(s_nonce)
            .filter(|v| v.len() >= 16 && v.len() <= 64)
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "INVALID_HELLO", "Invalid server_nonce encoding"))?;
        let s_pub_raw = base64url_decode_strict(s_x25519)
            .filter(|v| v.len() == 32)
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "INVALID_HELLO", "Invalid server_x25519_pub"))?;

        let mut server_pub = [0u8; 32];
        server_pub.copy_from_slice(&s_pub_raw);

        // Immediately probe server X25519 pubkey to reject low-order / all-zero points before auth
        let probe = x25519_generate_keypair()
            .map_err(|m| ProtocolError::new(ExitCode::GenericError, "KEYGEN_FAILED", m))?;
        let mut probe_shared = x25519_derive_shared(probe.private_key.as_slice(), &server_pub)
            .map_err(|m| ProtocolError::new(ExitCode::ProtocolError, "WEAK_SERVER_KEY", m))?;
        secure_zero(&mut probe_shared);

        client.server_nonce_raw = s_nonce_raw;
        client.server_x25519_pub = server_pub;
        Ok(client)
    }

    pub fn negotiated_tls_protocol(&self) -> &str {
        &self.stream.negotiated_protocol
    }

    pub fn peer_spki_sha256_hex(&self) -> &str {
        &self.stream.peer_spki_sha256_hex
    }

    fn send_frame(
        &mut self,
        frame_type: &str,
        payload: JsonValue,
        pre_nonce: Option<&str>,
    ) -> Result<(String, u64), ProtocolError> {
        let nonce = match pre_nonce {
            Some(n) => n.to_string(),
            None => {
                let raw = random_bytes(32)
                    .map_err(|m| ProtocolError::new(ExitCode::GenericError, "CSPRNG_ERROR", m))?;
                base64url_encode(&raw)
            }
        };

        self.seq += 1;
        let current_seq = self.seq;

        let mut frame = JsonValue::object();
        frame.insert("type", JsonValue::Str(frame_type.to_string()));
        frame.insert("seq", JsonValue::Int(current_seq as i64));
        frame.insert("timestamp", JsonValue::Int(current_wall_time_ms()));
        frame.insert("nonce", JsonValue::Str(nonce.clone()));
        frame.insert("payload", payload);

        let body = frame.to_canonical_string();
        if body.is_empty() || body.len() > MAX_OUTGOING_FRAME_BYTES {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "FRAME_TOO_LARGE",
                "Outgoing Protocol v2 frame exceeds 64 KiB cap",
            ));
        }

        let len = body.len() as u32;
        let mut wire = Vec::with_capacity(4 + body.len());
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(body.as_bytes());

        self.stream.write_all(&wire).map_err(|e| match e {
            TlsError::Connection(m) | TlsError::PinMismatch(m) => {
                ProtocolError::new(ExitCode::TlsError, "WRITE_FAILED", m)
            }
            TlsError::Timeout => ProtocolError::new(ExitCode::TlsError, "WRITE_TIMEOUT", "TLS write timed out"),
        })?;
        secure_zero(&mut wire);
        Ok((nonce, current_seq))
    }

    fn receive_verified_frame(
        &mut self,
        expected_nonce: Option<&str>,
        timeout_ms: i32,
    ) -> Result<ServerFrame, ProtocolError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf, timeout_ms).map_err(|e| match e {
            TlsError::Timeout => ProtocolError::new(ExitCode::ProtocolError, "READ_TIMEOUT", "TLS read timed out"),
            TlsError::Connection(m) | TlsError::PinMismatch(m) => {
                ProtocolError::new(ExitCode::TlsError, "READ_FAILED", m)
            }
        })?;

        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > MAX_INCOMING_FRAME_BYTES {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "INVALID_FRAME_LENGTH",
                format!("Server frame length {frame_len} out of bounds"),
            ));
        }

        let mut body_bytes = vec![0u8; frame_len];
        self.stream
            .read_exact(&mut body_bytes, timeout_ms)
            .map_err(|e| match e {
                TlsError::Timeout => ProtocolError::new(ExitCode::ProtocolError, "READ_TIMEOUT", "TLS frame body timed out"),
                TlsError::Connection(m) | TlsError::PinMismatch(m) => {
                    ProtocolError::new(ExitCode::TlsError, "READ_FAILED", m)
                }
            })?;

        let body_str = std::str::from_utf8(&body_bytes)
            .map_err(|_| ProtocolError::new(ExitCode::ProtocolError, "INVALID_UTF8", "Non-UTF-8 server frame"))?;
        let root = json::parse_strict(body_str)
            .map_err(|m| ProtocolError::new(ExitCode::ProtocolError, "INVALID_JSON", m))?;

        let frame_type = root
            .get_str("type")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_FRAME", "Missing type"))?
            .to_string();
        let server_time = root
            .get_i64("server_time")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_FRAME", "Missing server_time"))?;
        let nonce = root
            .get_str("nonce")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_FRAME", "Missing nonce"))?
            .to_string();
        let kid = root
            .get_str("kid")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_FRAME", "Missing kid"))?
            .to_string();
        let sig_b64 = root
            .get_str("signature")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_FRAME", "Missing signature"))?;
        let payload = root
            .get("payload")
            .filter(|v| v.as_object().is_some())
            .cloned()
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_FRAME", "Missing payload"))?;

        // 1. Verify Ed25519 signature over RFC 8785 canonical JSON of unsigned envelope
        let sig_bytes = base64_decode_strict(sig_b64).filter(|v| v.len() == 64).ok_or_else(|| {
            ProtocolError::new(ExitCode::SignatureInvalid, "MALFORMED_SIGNATURE", "Invalid base64 Ed25519 signature")
        })?;
        let pub_key = self.key_ring.resolve(&kid).ok_or_else(|| {
            ProtocolError::new(
                ExitCode::SignatureInvalid,
                "UNKNOWN_KID",
                format!("Unknown Ed25519 signing kid: {kid}"),
            )
        })?;

        let mut unsigned = JsonValue::object();
        unsigned.insert("type", JsonValue::Str(frame_type.clone()));
        unsigned.insert("server_time", JsonValue::Int(server_time));
        unsigned.insert("nonce", JsonValue::Str(nonce.clone()));
        unsigned.insert("kid", JsonValue::Str(kid));
        unsigned.insert("payload", payload.clone());
        let canonical = unsigned.to_canonical_string();

        if !ed25519_verify(canonical.as_bytes(), &sig_bytes, pub_key) {
            return Err(ProtocolError::new(
                ExitCode::SignatureInvalid,
                "SIGNATURE_INVALID",
                format!("Ed25519 signature verification failed for frame '{frame_type}'"),
            ));
        }

        // 2. Clock skew & monotonic server_time rollback guard
        let now_ms = current_wall_time_ms();
        if server_time <= 0
            || server_time < now_ms.saturating_sub(DEFAULT_CLOCK_SKEW_MS)
            || server_time > now_ms.saturating_add(DEFAULT_CLOCK_SKEW_MS)
        {
            return Err(ProtocolError::new(
                ExitCode::ClockRollback,
                "CLOCK_SKEW",
                "Server frame timestamp outside allowed clock skew window",
            ));
        }
        if self.last_seen_server_time_ms > 0 && server_time < self.last_seen_server_time_ms {
            return Err(ProtocolError::new(
                ExitCode::ClockRollback,
                "CLOCK_ROLLBACK",
                "Server timestamp moved backwards",
            ));
        }
        self.last_seen_server_time_ms = server_time;

        // 3. Handle asynchronous server-pushed SESSION_REVOKED immediately
        if frame_type == "SESSION_REVOKED" {
            self.revoked = true;
            self.revoked_code = payload
                .get_str("code")
                .unwrap_or("SESSION_REVOKED")
                .to_string();
            self.revoked_reason = payload
                .get_str("reason")
                .unwrap_or("Session revoked by server")
                .to_string();
            // Zeroize active session key immediately
            self.session_key = None;
            return Err(ProtocolError::new(
                ExitCode::SessionRevoked,
                self.revoked_code.clone(),
                self.revoked_reason.clone(),
            ));
        }

        // 4. Nonce binding check for request-response frames
        if let Some(exp) = expected_nonce {
            if !constant_time_eq(nonce.as_bytes(), exp.as_bytes()) {
                return Err(ProtocolError::new(
                    ExitCode::ProtocolError,
                    "NONCE_MISMATCH",
                    "Server response nonce did not match client request nonce",
                ));
            }
        }

        Ok(ServerFrame {
            frame_type,
            server_time,
            nonce,
            payload,
        })
    }

    pub fn authenticate(
        &mut self,
        product: &str,
        canonical_license_key: &str,
        hw: &HardwareProfile,
        client_version: &str,
        binary_sha256: Option<&str>,
    ) -> Result<AuthInfo, ProtocolError> {
        let client_x25519 = x25519_generate_keypair()
            .map_err(|m| ProtocolError::new(ExitCode::GenericError, "KEYGEN_FAILED", m))?;
        let mut shared = x25519_derive_shared(client_x25519.private_key.as_slice(), &self.server_x25519_pub)
            .map_err(|m| ProtocolError::new(ExitCode::ProtocolError, "WEAK_SHARED_SECRET", m))?;

        let mut req_nonce_raw = random_bytes(32)
            .map_err(|m| ProtocolError::new(ExitCode::GenericError, "CSPRNG_FAILED", m))?;
        let req_nonce_b64url = base64url_encode(&req_nonce_raw);

        let derived_key = derive_v2_session_key(&shared, &self.server_nonce_raw, &req_nonce_raw)
            .map_err(|m| ProtocolError::new(ExitCode::GenericError, "HKDF_FAILED", m))?;
        secure_zero(&mut shared);
        secure_zero(&mut req_nonce_raw);

        let mut payload = JsonValue::object();
        payload.insert("product", JsonValue::Str(product.to_string()));
        payload.insert("license_key", JsonValue::Str(canonical_license_key.to_string()));
        payload.insert("fingerprint", JsonValue::Str(hw.fingerprint.clone()));
        payload.insert("client_x25519_pub", JsonValue::Str(client_x25519.public_key_b64url));
        payload.insert("client_version", JsonValue::Str(client_version.to_string()));
        if let Some(hash) = binary_sha256 {
            payload.insert("binary_sha256", JsonValue::Str(hash.to_string()));
        }
        payload.insert("machine_name", JsonValue::Str(hw.machine_name.clone()));
        payload.insert("platform", JsonValue::Str(hw.platform.clone()));
        payload.insert("os_info", JsonValue::Str(hw.os_info.clone()));
        payload.insert("cores", JsonValue::Int(hw.cores));
        if hw.memory_bytes > 0 {
            payload.insert("memory_bytes", JsonValue::Int(hw.memory_bytes));
        }
        payload.insert("is_vm", JsonValue::Bool(hw.is_vm));

        let comps: Vec<JsonValue> = hw
            .components
            .iter()
            .map(|c| {
                let mut o = JsonValue::object();
                o.insert("type", JsonValue::Str(c.kind.clone()));
                o.insert("value", JsonValue::Str(c.value.clone()));
                o
            })
            .collect();
        payload.insert("components", JsonValue::Array(comps));

        let (sent_nonce, _) = self.send_frame("AUTH_REQUEST", payload, Some(&req_nonce_b64url))?;
        let resp = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;

        if resp.frame_type == "ERROR" {
            let code = resp.payload.get_str("code").unwrap_or("AUTH_ERROR");
            let msg = resp.payload.get_str("message").unwrap_or("Authentication failed");
            return Err(ProtocolError::new(ExitCode::AuthFailed, code, msg));
        }
        if resp.frame_type != "AUTH_RESPONSE" {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "UNEXPECTED_FRAME",
                format!("Expected AUTH_RESPONSE, got {}", resp.frame_type),
            ));
        }

        let valid = resp.payload.get_bool("valid").unwrap_or(false);
        if !valid {
            let code = resp.payload.get_str("code").unwrap_or("AUTH_FAILED");
            let msg = resp.payload.get_str("message").unwrap_or("License rejected");
            let ec = if code == "CHECKSUM_MISMATCH" {
                ExitCode::ChecksumMismatch
            } else {
                ExitCode::AuthFailed
            };
            return Err(ProtocolError::new(ec, code, msg));
        }

        let lease_id = resp.payload.get_str("lease_id").unwrap_or("").to_string();
        let license_id = resp.payload.get_str("license_id").unwrap_or("").to_string();
        let product_id = resp.payload.get_str("product_id").unwrap_or("").to_string();
        let machine_id = resp.payload.get_str("machine_id").unwrap_or("").to_string();
        let expires_at = resp.payload.get_str("expires_at").unwrap_or("").to_string();
        let hb_sec = resp.payload.get_i64("heartbeat_interval_seconds").unwrap_or(120);
        let epoch = resp.payload.get_i64("epoch").unwrap_or(0);
        let session_encrypted = resp.payload.get_bool("session_encrypted").unwrap_or(false);
        let entitlements = resp
            .payload
            .get("entitlements")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        self.session_key = Some(derived_key);
        self.product_id = product_id.clone();
        self.lease_id = lease_id.clone();
        self.heartbeat_interval_secs = hb_sec.max(5) as u64;

        Ok(AuthInfo {
            lease_id,
            license_id,
            product_id,
            machine_id,
            expires_at,
            heartbeat_interval_seconds: hb_sec,
            epoch,
            session_encrypted,
            entitlements,
        })
    }

    pub fn get_variable(&mut self, key: &str, encrypt: bool) -> Result<VariableInfo, ProtocolError> {
        let mut payload = JsonValue::object();
        payload.insert("key", JsonValue::Str(key.to_string()));
        let use_enc = encrypt && self.session_key.is_some();
        payload.insert("encrypt", JsonValue::Bool(use_enc));

        let (sent_nonce, req_seq) = self.send_frame("GET_VARIABLE", payload, None)?;
        let resp = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;

        if resp.frame_type == "ERROR" {
            let code = resp.payload.get_str("code").unwrap_or("VARIABLE_ERROR");
            let msg = resp.payload.get_str("message").unwrap_or("Variable request failed");
            return Err(ProtocolError::new(ExitCode::AuthFailed, code, msg));
        }
        if resp.frame_type != "VARIABLE_RESPONSE" {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "UNEXPECTED_FRAME",
                format!("Expected VARIABLE_RESPONSE, got {}", resp.frame_type),
            ));
        }

        let is_encrypted = resp.payload.get_bool("encrypted").unwrap_or(false);
        if is_encrypted {
            let sk = self.session_key.as_ref().ok_or_else(|| {
                ProtocolError::new(ExitCode::ProtocolError, "MISSING_KEY", "No session key active")
            })?;
            let expected_aad = format!("tls-var:{}:{}:{}", self.product_id, self.lease_id, req_seq);
            let aad = resp.payload.get_str("aad").unwrap_or("");
            if !constant_time_eq(aad.as_bytes(), expected_aad.as_bytes()) {
                return Err(ProtocolError::new(
                    ExitCode::ProtocolError,
                    "AAD_MISMATCH",
                    "Encrypted variable AAD mismatch",
                ));
            }
            let iv = resp
                .payload
                .get_str("iv")
                .and_then(base64_decode_strict)
                .filter(|v| v.len() == 12)
                .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "BAD_IV", "Malformed IV"))?;
            let tag = resp
                .payload
                .get_str("auth_tag")
                .and_then(base64_decode_strict)
                .filter(|v| v.len() == 16)
                .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "BAD_TAG", "Malformed auth_tag"))?;
            let ct = resp
                .payload
                .get_str("ciphertext")
                .and_then(base64_decode_strict)
                .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "BAD_CT", "Malformed ciphertext"))?;

            let pt = aes256_gcm_decrypt(&ct, sk.as_slice(), &iv, &tag, expected_aad.as_bytes())
                .map_err(|m| ProtocolError::new(ExitCode::SignatureInvalid, "DECRYPT_FAILED", m))?;
            let pt_str = std::str::from_utf8(&pt)
                .map_err(|_| ProtocolError::new(ExitCode::ProtocolError, "BAD_UTF8", "Decrypted payload not UTF-8"))?;
            let vars = json::parse_strict(pt_str)
                .map_err(|m| ProtocolError::new(ExitCode::ProtocolError, "BAD_JSON", m))?;
            let val = vars.get(key).cloned();
            Ok(VariableInfo {
                encrypted: true,
                found: val.is_some(),
                value: val.unwrap_or(JsonValue::Null),
            })
        } else {
            let found = resp.payload.get_bool("found").unwrap_or(false);
            let value = resp.payload.get("value").cloned().unwrap_or(JsonValue::Null);
            Ok(VariableInfo {
                encrypted: false,
                found,
                value,
            })
        }
    }

    pub fn download_file(
        &mut self,
        fileid: &str,
        output_path: &str,
        chunk_size: u32,
    ) -> Result<DownloadInfo, ProtocolError> {
        let sk_copy = self
            .session_key
            .as_ref()
            .ok_or_else(|| {
                ProtocolError::new(
                    ExitCode::AuthFailed,
                    "UNAUTHORIZED",
                    "Authenticated X25519 session required for download",
                )
            })?
            .as_slice()
            .to_vec();
        let session_key = SecretBytes::new(sk_copy);

        let mut payload = JsonValue::object();
        payload.insert("fileid", JsonValue::Str(fileid.to_string()));
        payload.insert("chunk_size", JsonValue::Int(chunk_size as i64));

        let (sent_nonce, _) = self.send_frame("DOWNLOAD_REQUEST", payload, None)?;

        // 1. DOWNLOAD_META
        let meta = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;
        if meta.frame_type == "ERROR" {
            let code = meta.payload.get_str("code").unwrap_or("DOWNLOAD_DENIED");
            let msg = meta.payload.get_str("message").unwrap_or("Download denied");
            return Err(ProtocolError::new(ExitCode::AuthFailed, code, msg));
        }
        if meta.frame_type != "DOWNLOAD_META" {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "UNEXPECTED_FRAME",
                format!("Expected DOWNLOAD_META, got {}", meta.frame_type),
            ));
        }

        let meta_fileid = meta.payload.get_str("fileid").unwrap_or("");
        let filename = meta.payload.get_str("filename").unwrap_or(fileid).to_string();
        let meta_sha256 = meta
            .payload
            .get_str("sha256")
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_META", "Missing sha256"))?
            .to_string();
        let expected_size = meta
            .payload
            .get_i64("file_size")
            .filter(|&v| v >= 0)
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_META", "Invalid file_size"))?
            as u64;
        let expected_chunks = meta
            .payload
            .get_i64("total_chunks")
            .filter(|&v| v >= 0)
            .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "MALFORMED_META", "Invalid total_chunks"))?
            as u64;
        if meta_fileid != fileid {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "MALFORMED_META",
                "DOWNLOAD_META fileid mismatch",
            ));
        }

        // 2. Stream decrypted chunks into `<output_path>.tmp` with cleanup on any error
        let tmp_path = format!("{output_path}.tmp");
        let mut tmp_file = File::create(&tmp_path).map_err(|e| {
            ProtocolError::new(
                ExitCode::GenericError,
                "IO_ERROR",
                format!("Failed to create '{tmp_path}': {e}"),
            )
        })?;
        let mut hasher = Sha256Hasher::new()
            .map_err(|m| ProtocolError::new(ExitCode::GenericError, "HASH_ERROR", m))?;
        let mut received_bytes = 0u64;

        let stream_result: Result<(), ProtocolError> = (|| {
            for idx in 0..expected_chunks {
                let chunk = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;
                if chunk.frame_type == "ERROR" {
                    let code = chunk.payload.get_str("code").unwrap_or("DOWNLOAD_FAILED");
                    let msg = chunk.payload.get_str("message").unwrap_or("Chunk stream failed");
                    return Err(ProtocolError::new(ExitCode::ProtocolError, code, msg));
                }
                if chunk.frame_type != "DOWNLOAD_CHUNK" {
                    return Err(ProtocolError::new(
                        ExitCode::ProtocolError,
                        "UNEXPECTED_FRAME",
                        format!("Expected DOWNLOAD_CHUNK, got {}", chunk.frame_type),
                    ));
                }
                let c_id = chunk.payload.get_str("fileid").unwrap_or("");
                let c_idx = chunk.payload.get_i64("chunk_index").unwrap_or(-1);
                let c_tot = chunk.payload.get_i64("total_chunks").unwrap_or(-1);
                if c_id != fileid || c_idx != idx as i64 || c_tot != expected_chunks as i64 {
                    return Err(ProtocolError::new(
                        ExitCode::ProtocolError,
                        "CHUNK_ORDER_ERROR",
                        format!("Out-of-order chunk at index {idx}"),
                    ));
                }
                let iv = chunk
                    .payload
                    .get_str("iv")
                    .and_then(base64_decode_strict)
                    .filter(|v| v.len() == 12)
                    .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "BAD_CHUNK_IV", "Invalid chunk IV"))?;
                let tag = chunk
                    .payload
                    .get_str("auth_tag")
                    .and_then(base64_decode_strict)
                    .filter(|v| v.len() == 16)
                    .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "BAD_CHUNK_TAG", "Invalid chunk tag"))?;
                let ct = chunk
                    .payload
                    .get_str("ciphertext")
                    .and_then(base64_decode_strict)
                    .ok_or_else(|| ProtocolError::new(ExitCode::ProtocolError, "BAD_CHUNK_CT", "Invalid chunk ct"))?;

                let aad = format!("{fileid}|{idx}|{expected_chunks}");
                let pt = aes256_gcm_decrypt(&ct, session_key.as_slice(), &iv, &tag, aad.as_bytes())
                    .map_err(|m| ProtocolError::new(ExitCode::ChecksumMismatch, "CHUNK_AUTH_FAILED", m))?;

                hasher
                    .update(&pt)
                    .map_err(|m| ProtocolError::new(ExitCode::GenericError, "HASH_ERROR", m))?;
                tmp_file.write_all(&pt).map_err(|e| {
                    ProtocolError::new(ExitCode::GenericError, "IO_ERROR", format!("Write failed: {e}"))
                })?;
                received_bytes += pt.len() as u64;
            }

            // 3. Expect DOWNLOAD_COMPLETE
            let done = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;
            if done.frame_type != "DOWNLOAD_COMPLETE" {
                return Err(ProtocolError::new(
                    ExitCode::ProtocolError,
                    "UNEXPECTED_FRAME",
                    format!("Expected DOWNLOAD_COMPLETE, got {}", done.frame_type),
                ));
            }
            let done_sha = done.payload.get_str("sha256").unwrap_or("");
            let digest = hasher
                .finalize()
                .map_err(|m| ProtocolError::new(ExitCode::GenericError, "HASH_ERROR", m))?;
            let actual_sha = hex_encode(&digest);

            if received_bytes != expected_size
                || !constant_time_eq(actual_sha.as_bytes(), meta_sha256.as_bytes())
                || !constant_time_eq(actual_sha.as_bytes(), done_sha.as_bytes())
            {
                return Err(ProtocolError::new(
                    ExitCode::ChecksumMismatch,
                    "CHECKSUM_MISMATCH",
                    format!(
                        "SHA-256 or byte count mismatch (expected {expected_size}B/{meta_sha256}, got {received_bytes}B/{actual_sha})"
                    ),
                ));
            }
            tmp_file.flush().map_err(|e| {
                ProtocolError::new(ExitCode::GenericError, "IO_ERROR", format!("Flush failed: {e}"))
            })?;
            Ok(())
        })();

        drop(tmp_file);
        if let Err(err) = stream_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if Path::new(output_path).exists() {
            let _ = fs::remove_file(output_path);
        }
        fs::rename(&tmp_path, output_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ProtocolError::new(
                ExitCode::GenericError,
                "IO_ERROR",
                format!("Atomic rename '{tmp_path}' -> '{output_path}' failed: {e}"),
            )
        })?;

        Ok(DownloadInfo {
            fileid: fileid.to_string(),
            filename,
            sha256: meta_sha256,
            total_bytes: received_bytes,
            total_chunks: expected_chunks,
            output_path: output_path.to_string(),
        })
    }

    pub fn heartbeat(&mut self, client_version: &str) -> Result<(), ProtocolError> {
        let mut payload = JsonValue::object();
        payload.insert("rotate_token", JsonValue::Bool(false));
        if !client_version.is_empty() {
            payload.insert("client_version", JsonValue::Str(client_version.to_string()));
        }
        let (sent_nonce, _) = self.send_frame("HEARTBEAT", payload, None)?;
        let resp = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;
        if resp.frame_type == "ERROR" {
            let code = resp.payload.get_str("code").unwrap_or("HEARTBEAT_ERROR");
            let msg = resp.payload.get_str("message").unwrap_or("Heartbeat rejected");
            return Err(ProtocolError::new(ExitCode::AuthFailed, code, msg));
        }
        if resp.frame_type != "HEARTBEAT_RESPONSE" {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "UNEXPECTED_FRAME",
                format!("Expected HEARTBEAT_RESPONSE, got {}", resp.frame_type),
            ));
        }
        if !resp.payload.get_bool("valid").unwrap_or(false) {
            self.revoked = true;
            self.revoked_code = resp.payload.get_str("code").unwrap_or("SESSION_REVOKED").to_string();
            self.revoked_reason = resp
                .payload
                .get_str("message")
                .unwrap_or("Session revoked by server")
                .to_string();
            self.session_key = None;
            return Err(ProtocolError::new(
                ExitCode::SessionRevoked,
                self.revoked_code.clone(),
                self.revoked_reason.clone(),
            ));
        }
        Ok(())
    }

    /// Monitors the live TLS 1.3 socket for `seconds`, sending heartbeats when due
    /// and reacting within <50 ms if the server pushes `SESSION_REVOKED`.
    pub fn wait_and_monitor(&mut self, seconds: f64, client_version: &str) -> Result<(), ProtocolError> {
        let deadline = Instant::now() + Duration::from_secs_f64(seconds.max(0.0));
        let hb_period = Duration::from_secs(self.heartbeat_interval_secs.max(5));
        let mut next_hb = Instant::now() + hb_period;

        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let poll_ms = remaining.as_millis().min(50) as i32;
            let readable = self.stream.wait_readable(poll_ms).map_err(|e| match e {
                TlsError::Connection(m) | TlsError::PinMismatch(m) => {
                    ProtocolError::new(ExitCode::TlsError, "POLL_ERROR", m)
                }
                TlsError::Timeout => ProtocolError::new(ExitCode::ProtocolError, "TIMEOUT", "Poll timeout"),
            })?;

            if readable {
                // Server pushed an asynchronous frame (e.g., SESSION_REVOKED)
                let frame = self.receive_verified_frame(None, self.io_timeout_ms)?;
                return Err(ProtocolError::new(
                    ExitCode::ProtocolError,
                    "UNEXPECTED_ASYNC_FRAME",
                    format!("Unexpected unsolicited server frame '{}'", frame.frame_type),
                ));
            }

            if Instant::now() >= next_hb {
                self.heartbeat(client_version)?;
                next_hb = Instant::now() + hb_period;
            }
        }
        Ok(())
    }

    pub fn logout(&mut self) -> Result<(), ProtocolError> {
        let (sent_nonce, _) = self.send_frame("LOGOUT", JsonValue::object(), None)?;
        let resp = self.receive_verified_frame(Some(&sent_nonce), self.io_timeout_ms)?;
        self.session_key = None;
        if resp.frame_type != "LOGOUT_RESPONSE" {
            return Err(ProtocolError::new(
                ExitCode::ProtocolError,
                "UNEXPECTED_FRAME",
                format!("Expected LOGOUT_RESPONSE, got {}", resp.frame_type),
            ));
        }
        Ok(())
    }
}
