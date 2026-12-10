//! TLS 1.3 + SPKI SHA-256 Certificate Pinning stream backed by system OpenSSL 3 (`libssl`).
//!
//! Enforces:
//! - TLS 1.3 (or AEAD-only TLS 1.2 when explicitly allowed)
//! - RFC 6066 SNI for DNS hostnames (never for IP literals)
//! - X.509 certificate validity window, hostname/IP SAN verification, CA chain trust
//! - Optional SHA-256 SPKI certificate pinning (`--pin-spki`)
//! - Timeout-aware polling so server-pushed `SESSION_REVOKED` frames arrive in <50 ms

use std::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void, CStr, CString};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::os::unix::io::AsRawFd;
use std::ptr;
use std::time::Duration;

use crate::crypto::{constant_time_eq, hex_decode_strict, hex_encode, sha256};

const TLS1_3_VERSION: c_long = 0x0304;
const TLS1_2_VERSION: c_long = 0x0303;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
const SSL_VERIFY_PEER: c_int = 1;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;
const SSL_ERROR_ZERO_RETURN: c_int = 6;
const X509_V_FLAG_PARTIAL_CHAIN: c_ulong = 0x80000;
const X509_V_OK: c_long = 0;

const POLLIN: i16 = 0x0001;

#[repr(C)]
struct SSL_METHOD {
    _private: [u8; 0],
}
#[repr(C)]
struct SSL_CTX {
    _private: [u8; 0],
}
#[repr(C)]
struct SSL {
    _private: [u8; 0],
}
#[repr(C)]
struct X509 {
    _private: [u8; 0],
}
#[repr(C)]
struct X509_PUBKEY {
    _private: [u8; 0],
}
#[repr(C)]
struct X509_VERIFY_PARAM {
    _private: [u8; 0],
}
#[repr(C)]
struct ASN1_TIME {
    _private: [u8; 0],
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;

    fn TLS_client_method() -> *const SSL_METHOD;
    fn SSL_CTX_new(method: *const SSL_METHOD) -> *mut SSL_CTX;
    fn SSL_CTX_free(ctx: *mut SSL_CTX);
    fn SSL_CTX_ctrl(ctx: *mut SSL_CTX, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn SSL_CTX_set_ciphersuites(ctx: *mut SSL_CTX, str: *const c_char) -> c_int;
    fn SSL_CTX_set_cipher_list(ctx: *mut SSL_CTX, str: *const c_char) -> c_int;
    fn SSL_CTX_load_verify_locations(
        ctx: *mut SSL_CTX,
        ca_file: *const c_char,
        ca_path: *const c_char,
    ) -> c_int;
    fn SSL_CTX_set_default_verify_paths(ctx: *mut SSL_CTX) -> c_int;
    fn SSL_CTX_set_verify(ctx: *mut SSL_CTX, mode: c_int, cb: *const c_void);

    fn SSL_new(ctx: *mut SSL_CTX) -> *mut SSL;
    fn SSL_free(ssl: *mut SSL);
    fn SSL_ctrl(ssl: *mut SSL, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn SSL_set_fd(ssl: *mut SSL, fd: c_int) -> c_int;
    fn SSL_connect(ssl: *mut SSL) -> c_int;
    fn SSL_read(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int;
    fn SSL_write(ssl: *mut SSL, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut SSL) -> c_int;
    fn SSL_get_error(ssl: *const SSL, ret: c_int) -> c_int;
    fn SSL_pending(ssl: *const SSL) -> c_int;
    fn SSL_get_version(ssl: *const SSL) -> *const c_char;
    fn SSL_get_verify_result(ssl: *const SSL) -> c_long;
    fn SSL_get1_peer_certificate(ssl: *const SSL) -> *mut X509;
    fn SSL_get0_param(ssl: *mut SSL) -> *mut X509_VERIFY_PARAM;

    fn X509_free(cert: *mut X509);
    fn X509_get_X509_PUBKEY(cert: *const X509) -> *mut X509_PUBKEY;
    fn i2d_X509_PUBKEY(pubkey: *const X509_PUBKEY, pp: *mut *mut c_uchar) -> c_int;
    fn X509_get0_notBefore(cert: *const X509) -> *const ASN1_TIME;
    fn X509_get0_notAfter(cert: *const X509) -> *const ASN1_TIME;
    fn X509_cmp_current_time(t: *const ASN1_TIME) -> c_int;
    fn X509_check_ip_asc(cert: *mut X509, ipasc: *const c_char, flags: u32) -> c_int;
    fn X509_check_host(
        cert: *mut X509,
        chk: *const c_char,
        chklen: usize,
        flags: u32,
        peername: *mut *mut c_char,
    ) -> c_int;
    fn X509_VERIFY_PARAM_set_flags(param: *mut X509_VERIFY_PARAM, flags: c_ulong) -> c_int;
    fn X509_VERIFY_PARAM_set1_host(
        param: *mut X509_VERIFY_PARAM,
        name: *const c_char,
        namelen: usize,
    ) -> c_int;
    fn X509_VERIFY_PARAM_set1_ip_asc(param: *mut X509_VERIFY_PARAM, ipasc: *const c_char) -> c_int;

    fn ERR_get_error() -> c_ulong;
    fn ERR_clear_error();
    fn ERR_error_string_n(e: c_ulong, buf: *mut c_char, len: usize);
}

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub host: String,
    pub port: u16,
    pub ca_cert_path: Option<String>,
    pub pin_spki_sha256_hex: Option<String>,
    pub tls13_only: bool,
    pub connect_timeout_ms: u64,
    pub io_timeout_ms: u64,
}

#[derive(Debug)]
pub enum TlsError {
    PinMismatch(String),
    Connection(String),
    Timeout,
}

pub struct TlsStream {
    _tcp: TcpStream,
    fd: c_int,
    ctx: *mut SSL_CTX,
    ssl: *mut SSL,
    pub negotiated_protocol: String,
    pub peer_spki_sha256_hex: String,
}

fn openssl_error_string() -> String {
    unsafe {
        let code = ERR_get_error();
        if code == 0 {
            return "TLS error".to_string();
        }
        let mut buf = [0u8; 256];
        ERR_error_string_n(code, buf.as_mut_ptr() as *mut c_char, buf.len());
        ERR_clear_error();
        CStr::from_ptr(buf.as_ptr() as *const c_char)
            .to_string_lossy()
            .into_owned()
    }
}

fn compute_cert_spki_sha256(cert: *const X509) -> Result<[u8; 32], TlsError> {
    unsafe {
        let pubkey = X509_get_X509_PUBKEY(cert);
        if pubkey.is_null() {
            return Err(TlsError::Connection("Missing peer SPKI".to_string()));
        }
        let len = i2d_X509_PUBKEY(pubkey, ptr::null_mut());
        if len <= 0 {
            ERR_clear_error();
            return Err(TlsError::Connection("Failed to encode peer SPKI DER".to_string()));
        }
        let mut der = vec![0u8; len as usize];
        let mut out_ptr = der.as_mut_ptr();
        if i2d_X509_PUBKEY(pubkey, &mut out_ptr) != len {
            ERR_clear_error();
            return Err(TlsError::Connection("SPKI DER encoding length mismatch".to_string()));
        }
        Ok(sha256(&der))
    }
}

impl TlsStream {
    pub fn connect(opts: &TlsOptions) -> Result<Self, TlsError> {
        let expected_pin = match &opts.pin_spki_sha256_hex {
            Some(hex) => {
                let raw = hex_decode_strict(hex).filter(|v| v.len() == 32).ok_or_else(|| {
                    TlsError::Connection("--pin-spki must be a valid 64-char SHA-256 hex digest".to_string())
                })?;
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                Some(arr)
            }
            None => None,
        };

        let addr = format!("{}:{}", opts.host, opts.port)
            .to_socket_addrs()
            .map_err(|e| TlsError::Connection(format!("DNS/address resolution failed: {e}")))?
            .next()
            .ok_or_else(|| TlsError::Connection("No socket address resolved".to_string()))?;

        let tcp = TcpStream::connect_timeout(&addr, Duration::from_millis(opts.connect_timeout_ms))
            .map_err(|e| TlsError::Connection(format!("TCP connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(opts.io_timeout_ms)));
        let _ = tcp.set_write_timeout(Some(Duration::from_millis(opts.io_timeout_ms)));
        let fd = tcp.as_raw_fd();

        unsafe {
            let ctx = SSL_CTX_new(TLS_client_method());
            if ctx.is_null() {
                return Err(TlsError::Connection(format!(
                    "SSL_CTX_new failed: {}",
                    openssl_error_string()
                )));
            }

            let min_ver = if opts.tls13_only {
                TLS1_3_VERSION
            } else {
                TLS1_2_VERSION
            };
            if SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, min_ver, ptr::null_mut()) != 1 {
                SSL_CTX_free(ctx);
                return Err(TlsError::Connection("Failed to set minimum TLS version".to_string()));
            }

            let c13 = CString::new(
                "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
            )
            .unwrap();
            let c12 = CString::new(
                "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
                 ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
                 !aNULL:!eNULL:!CBC:!RC4:!3DES:!MD5:!SHA1",
            )
            .unwrap();
            let _ = SSL_CTX_set_ciphersuites(ctx, c13.as_ptr());
            let _ = SSL_CTX_set_cipher_list(ctx, c12.as_ptr());

            if let Some(ca_path) = &opts.ca_cert_path {
                let c_ca = CString::new(ca_path.as_str())
                    .map_err(|_| TlsError::Connection("Invalid CA path".to_string()))?;
                if SSL_CTX_load_verify_locations(ctx, c_ca.as_ptr(), ptr::null()) != 1 {
                    let msg = openssl_error_string();
                    SSL_CTX_free(ctx);
                    return Err(TlsError::Connection(format!(
                        "Failed to load CA certificate '{ca_path}': {msg}"
                    )));
                }
            } else {
                let _ = SSL_CTX_set_default_verify_paths(ctx);
            }

            // Require peer certificate verification when CA is provided (or no direct SPKI pin).
            // When pinning SPKI directly on self-signed certs without --ca, we still validate
            // cert dates, SAN/hostname, and exact SPKI SHA-256 digest immediately post-handshake.
            let verify_ca = opts.ca_cert_path.is_some() || expected_pin.is_none();
            if verify_ca {
                SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ptr::null());
            }

            let ssl = SSL_new(ctx);
            if ssl.is_null() {
                SSL_CTX_free(ctx);
                return Err(TlsError::Connection("SSL_new failed".to_string()));
            }

            let is_ip = opts.host.parse::<IpAddr>().is_ok();
            let c_host = CString::new(opts.host.as_str()).unwrap();
            if !is_ip {
                SSL_ctrl(
                    ssl,
                    SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    TLSEXT_NAMETYPE_HOST_NAME,
                    c_host.as_ptr() as *mut c_void,
                );
            }

            let param = SSL_get0_param(ssl);
            if !param.is_null() {
                let _ = X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN);
                if is_ip {
                    let _ = X509_VERIFY_PARAM_set1_ip_asc(param, c_host.as_ptr());
                } else {
                    let _ = X509_VERIFY_PARAM_set1_host(param, c_host.as_ptr(), opts.host.len());
                }
            }

            SSL_set_fd(ssl, fd);
            ERR_clear_error();
            let rc = SSL_connect(ssl);
            if rc != 1 {
                let msg = openssl_error_string();
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(TlsError::Connection(format!("TLS handshake failed: {msg}")));
            }

            if verify_ca {
                let vres = SSL_get_verify_result(ssl);
                if vres != X509_V_OK {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    return Err(TlsError::Connection(format!(
                        "X.509 certificate verification failed (code={vres})"
                    )));
                }
            }

            let cert = SSL_get1_peer_certificate(ssl);
            if cert.is_null() {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(TlsError::Connection("Server presented no certificate".to_string()));
            }

            // Always enforce validity window + hostname/IP SAN match
            let valid_dates = X509_cmp_current_time(X509_get0_notBefore(cert)) < 0
                && X509_cmp_current_time(X509_get0_notAfter(cert)) > 0;
            let host_ok = if is_ip {
                X509_check_ip_asc(cert, c_host.as_ptr(), 0) == 1
            } else {
                X509_check_host(cert, c_host.as_ptr(), opts.host.len(), 0, ptr::null_mut()) == 1
            };
            let observed_spki = compute_cert_spki_sha256(cert);
            X509_free(cert);

            if !valid_dates {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(TlsError::Connection("Peer certificate is expired or not yet valid".to_string()));
            }
            if !host_ok {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(TlsError::Connection(format!(
                    "Peer certificate hostname/SAN mismatch for '{}'",
                    opts.host
                )));
            }

            let spki_bytes = match observed_spki {
                Ok(b) => b,
                Err(e) => {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    return Err(e);
                }
            };
            let spki_hex = hex_encode(&spki_bytes);

            if let Some(pin) = expected_pin {
                if !constant_time_eq(&spki_bytes, &pin) {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    return Err(TlsError::PinMismatch(format!(
                        "SPKI pin mismatch: observed {spki_hex}"
                    )));
                }
            }

            let ver_ptr = SSL_get_version(ssl);
            let negotiated_protocol = if ver_ptr.is_null() {
                "TLS".to_string()
            } else {
                CStr::from_ptr(ver_ptr).to_string_lossy().into_owned()
            };

            Ok(Self {
                _tcp: tcp,
                fd,
                ctx,
                ssl,
                negotiated_protocol,
                peer_spki_sha256_hex: spki_hex,
            })
        }
    }

    /// Waits up to `timeout_ms` for readable TLS data (returns `Ok(true)` if readable, `Ok(false)` on timeout).
    pub fn wait_readable(&self, timeout_ms: i32) -> Result<bool, TlsError> {
        unsafe {
            if SSL_pending(self.ssl) > 0 {
                return Ok(true);
            }
            let mut pfd = PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            };
            let rc = poll(&mut pfd, 1, timeout_ms);
            if rc < 0 {
                return Err(TlsError::Connection("Socket poll failed".to_string()));
            }
            Ok(rc > 0)
        }
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
        let mut offset = 0;
        while offset < data.len() {
            unsafe {
                ERR_clear_error();
                let n = SSL_write(
                    self.ssl,
                    data[offset..].as_ptr() as *const c_void,
                    (data.len() - offset) as c_int,
                );
                if n > 0 {
                    offset += n as usize;
                    continue;
                }
                let err = SSL_get_error(self.ssl, n);
                if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                    continue;
                }
                return Err(TlsError::Connection(format!(
                    "TLS write failed: {}",
                    openssl_error_string()
                )));
            }
        }
        Ok(())
    }

    pub fn read_exact(&mut self, buf: &mut [u8], timeout_ms: i32) -> Result<(), TlsError> {
        let mut offset = 0;
        while offset < buf.len() {
            if !self.wait_readable(timeout_ms)? {
                return Err(TlsError::Timeout);
            }
            unsafe {
                ERR_clear_error();
                let n = SSL_read(
                    self.ssl,
                    buf[offset..].as_mut_ptr() as *mut c_void,
                    (buf.len() - offset) as c_int,
                );
                if n > 0 {
                    offset += n as usize;
                    continue;
                }
                let err = SSL_get_error(self.ssl, n);
                if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                    continue;
                }
                if err == SSL_ERROR_ZERO_RETURN || n == 0 {
                    return Err(TlsError::Connection("TLS connection closed by peer".to_string()));
                }
                return Err(TlsError::Connection(format!(
                    "TLS read failed: {}",
                    openssl_error_string()
                )));
            }
        }
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        unsafe {
            if !self.ssl.is_null() {
                let _ = SSL_shutdown(self.ssl);
                SSL_free(self.ssl);
                self.ssl = ptr::null_mut();
            }
            if !self.ctx.is_null() {
                SSL_CTX_free(self.ctx);
                self.ctx = ptr::null_mut();
            }
        }
    }
}
