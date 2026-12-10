//! Secure License System — Enterprise Rust Online Loader Example
//!
//! Zero external crates (links system OpenSSL 3 `libssl` + `libcrypto`).
//! Demonstrates the complete online-only server-side security workflow:
//!   1. Hardware fingerprinting (HWID + hardware component hashes)
//!   2. TLS 1.3 + optional SPKI SHA-256 certificate pinning + Ed25519 SERVER_HELLO verify
//!   3. Online authentication via X25519 ECDH + HKDF-SHA256 session key derivation
//!   4. AES-256-GCM encrypted server-held runtime variable retrieval
//!   5. Entitlement-gated, AEAD-streamed File Vault payload download + SHA-256 verification
//!   6. Live persistent TLS session monitoring with instant (<50 ms) server-side revocation handling
//!   7. Clean graceful lease release on exit (no offline login)

mod crypto;
mod hwid;
mod json;
mod protocol;
mod tls;

use std::env;
use std::process;

use crypto::{parse_and_validate_license_key, Ed25519KeyRing};
use hwid::{collect_hardware_profile, HardwareProfile};
use json::JsonValue;
use protocol::{AuthInfo, ExitCode, ProtocolV2Client};
use tls::TlsOptions;

struct LoaderConfig {
    host: String,
    port: u16,
    product: String,
    license_key: String,
    pubkey_source: String,
    ca_cert_path: Option<String>,
    spki_pin_hex: Option<String>,
    client_version: String,
    binary_sha256: Option<String>,
    fetch_var_key: Option<String>,
    download_file_id: Option<String>,
    download_out_path: Option<String>,
    monitor_seconds: f64,
    tls13_only: bool,
    json_output: bool,
}

fn print_usage(argv0: &str) {
    println!(
        "SLS Enterprise Rust Online Loader v2.0.0\n\n\
         Usage:\n  \
         {argv0} --host <host> --port <port> --product <slug> --key <license_key>\n                 \
         --pubkey <jwks_file|pem|hex|b64url>\n                 \
         [--ca <ca.pem>] [--pin-spki <64-hex>]\n                 \
         [--version <semver>] [--binary-sha256 <64-hex>]\n                 \
         [--var <key>] [--download <fileid> --out <path>]\n                 \
         [--monitor <seconds>] [--allow-tls12] [--json]"
    );
}

fn parse_args() -> Result<LoaderConfig, String> {
    let args: Vec<String> = env::args().collect();
    let argv0 = args.first().map(String::as_str).unwrap_or("sls-rust-loader");

    let mut cfg = LoaderConfig {
        host: "127.0.0.1".to_string(),
        port: 8443,
        product: String::new(),
        license_key: String::new(),
        pubkey_source: String::new(),
        ca_cert_path: None,
        spki_pin_hex: None,
        client_version: "2.0.0".to_string(),
        binary_sha256: None,
        fetch_var_key: None,
        download_file_id: None,
        download_out_path: None,
        monitor_seconds: 0.0,
        tls13_only: true,
        json_output: false,
    };

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("Missing value for {arg}"))
        };

        match arg {
            "-h" | "--help" => {
                print_usage(argv0);
                process::exit(0);
            }
            "--host" => cfg.host = next(&mut i)?,
            "--port" => {
                let v = next(&mut i)?;
                cfg.port = v
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| format!("Invalid --port: {v}"))?;
            }
            "--product" | "--app" => cfg.product = next(&mut i)?,
            "--key" => cfg.license_key = next(&mut i)?,
            "--pubkey" => cfg.pubkey_source = next(&mut i)?,
            "--ca" => cfg.ca_cert_path = Some(next(&mut i)?),
            "--pin-spki" => cfg.spki_pin_hex = Some(next(&mut i)?),
            "--version" => cfg.client_version = next(&mut i)?,
            "--binary-sha256" => cfg.binary_sha256 = Some(next(&mut i)?),
            "--var" => cfg.fetch_var_key = Some(next(&mut i)?),
            "--download" => cfg.download_file_id = Some(next(&mut i)?),
            "--out" => cfg.download_out_path = Some(next(&mut i)?),
            "--monitor" => {
                let v = next(&mut i)?;
                cfg.monitor_seconds = v
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite() && *f >= 0.0 && *f <= 86400.0)
                    .ok_or_else(|| format!("Invalid --monitor seconds: {v}"))?;
            }
            "--allow-tls12" => cfg.tls13_only = false,
            "--json" => cfg.json_output = true,
            _ => return Err(format!("Unknown argument: {arg}")),
        }
        i += 1;
    }

    if cfg.product.is_empty() || cfg.license_key.is_empty() || cfg.pubkey_source.is_empty() {
        return Err("--product, --key, and --pubkey are required.".to_string());
    }
    if cfg.download_file_id.is_some() && cfg.download_out_path.is_none() {
        return Err("--out <path> is required when --download <fileid> is set.".to_string());
    }
    Ok(cfg)
}

fn print_protected_banner(auth: &AuthInfo, hw: &HardwareProfile) {
    println!("\n============================================================");
    println!("  PROTECTED WORKLOAD AUTHORIZED (RUST ONLINE TLS 1.3)");
    println!("============================================================");
    println!("  License ID   : {}", auth.license_id);
    println!("  Lease ID     : {}", auth.lease_id);
    println!("  Machine ID   : {}", auth.machine_id);
    println!("  HWID         : {}...", &hw.fingerprint[..16]);
    println!(
        "  Expires At   : {}",
        if auth.expires_at.is_empty() {
            "perpetual"
        } else {
            &auth.expires_at
        }
    );
    println!("  Heartbeat    : every {}s", auth.heartbeat_interval_seconds);
    println!(
        "  Session AEAD : {}",
        if auth.session_encrypted {
            "X25519 + HKDF-SHA256 + AES-256-GCM"
        } else {
            "TLS"
        }
    );
    println!(
        "  Entitlements : {}",
        if auth.entitlements.is_empty() {
            "(none)".to_string()
        } else {
            auth.entitlements.join(", ")
        }
    );
    println!("============================================================\n");
}

fn run() -> Result<(), (ExitCode, String, String, bool)> {
    let cfg = parse_args().map_err(|m| (ExitCode::UsageError, "USAGE_ERROR".to_string(), m, false))?;

    // 1. Local Crockford Base32 MOD-1021 checksum validation before dialing
    let canonical_key = parse_and_validate_license_key(&cfg.license_key).map_err(|m| {
        (
            ExitCode::UsageError,
            "INVALID_LICENSE_KEY_FORMAT".to_string(),
            m,
            cfg.json_output,
        )
    })?;

    // 2. Load pinned Ed25519 signing key(s)
    let key_ring = Ed25519KeyRing::load_from_source(&cfg.pubkey_source).map_err(|m| {
        (
            ExitCode::UsageError,
            "INVALID_PUBKEY".to_string(),
            m,
            cfg.json_output,
        )
    })?;
    let loaded_keys = key_ring.len();

    // 3. Collect real hardware fingerprint & host telemetry
    let hw = collect_hardware_profile();
    if !cfg.json_output {
        println!(
            "[1/5] Hardware profile collected: {} ({}, {} cores, hwid={}..., {} pinned Ed25519 key(s))",
            hw.machine_name,
            hw.platform,
            hw.cores,
            &hw.fingerprint[..16],
            loaded_keys
        );
    }

    // 4. Connect over TLS 1.3 + optional SPKI pin and Ed25519-verify SERVER_HELLO
    let tls_opts = TlsOptions {
        host: cfg.host.clone(),
        port: cfg.port,
        ca_cert_path: cfg.ca_cert_path.clone(),
        pin_spki_sha256_hex: cfg.spki_pin_hex.clone(),
        tls13_only: cfg.tls13_only,
        connect_timeout_ms: 10_000,
        io_timeout_ms: 15_000,
    };
    let mut client = ProtocolV2Client::connect(&tls_opts, key_ring)
        .map_err(|e| (e.exit_code, e.code, e.message, cfg.json_output))?;

    if !cfg.json_output {
        println!(
            "[2/5] Connected via {} (peer SPKI={}..., SERVER_HELLO Ed25519 verified)",
            client.negotiated_tls_protocol(),
            &client.peer_spki_sha256_hex()[..16]
        );
    }

    // 5. Authenticate online via X25519 + HKDF-SHA256
    let auth = client
        .authenticate(
            &cfg.product,
            &canonical_key,
            &hw,
            &cfg.client_version,
            cfg.binary_sha256.as_deref(),
        )
        .map_err(|e| (e.exit_code, e.code, e.message, cfg.json_output))?;

    if !cfg.json_output {
        println!(
            "[3/5] Authenticated online! Lease={} (epoch={})",
            auth.lease_id, auth.epoch
        );
    }

    let mut summary = JsonValue::object();
    summary.insert("ok", JsonValue::Bool(true));
    summary.insert(
        "tlsProtocol",
        JsonValue::Str(client.negotiated_tls_protocol().to_string()),
    );
    summary.insert(
        "peerSpkiSha256",
        JsonValue::Str(client.peer_spki_sha256_hex().to_string()),
    );
    summary.insert("licenseId", JsonValue::Str(auth.license_id.clone()));
    summary.insert("leaseId", JsonValue::Str(auth.lease_id.clone()));
    summary.insert("machineId", JsonValue::Str(auth.machine_id.clone()));
    summary.insert("hwid", JsonValue::Str(hw.fingerprint.clone()));
    summary.insert("epoch", JsonValue::Int(auth.epoch));
    summary.insert("sessionEncrypted", JsonValue::Bool(auth.session_encrypted));

    // 6. Optional encrypted runtime variable fetch (AES-256-GCM + AAD)
    if let Some(var_key) = &cfg.fetch_var_key {
        let var_res = client
            .get_variable(var_key, true)
            .map_err(|e| (e.exit_code, e.code, e.message, cfg.json_output))?;
        summary.insert("variableKey", JsonValue::Str(var_key.clone()));
        summary.insert("variableEncrypted", JsonValue::Bool(var_res.encrypted));
        summary.insert("variableFound", JsonValue::Bool(var_res.found));
        summary.insert("variableValue", var_res.value.clone());
        if !cfg.json_output {
            println!(
                "[4/5] Runtime variable '{}' fetched (AES-256-GCM={}, found={}, value={})",
                var_key,
                if var_res.encrypted { "yes" } else { "no" },
                if var_res.found { "yes" } else { "no" },
                var_res.value.to_canonical_string()
            );
        }
    } else if !cfg.json_output {
        println!("[4/5] No runtime variable requested (skipping --var)");
    }

    // 7. Optional encrypted File Vault streaming payload download + SHA-256 verify
    if let (Some(fileid), Some(out_path)) = (&cfg.download_file_id, &cfg.download_out_path) {
        let dl = client
            .download_file(fileid, out_path, 65_536)
            .map_err(|e| (e.exit_code, e.code, e.message, cfg.json_output))?;
        let mut dl_obj = JsonValue::object();
        dl_obj.insert("fileid", JsonValue::Str(dl.fileid.clone()));
        dl_obj.insert("filename", JsonValue::Str(dl.filename.clone()));
        dl_obj.insert("bytes", JsonValue::Int(dl.total_bytes as i64));
        dl_obj.insert("chunks", JsonValue::Int(dl.total_chunks as i64));
        dl_obj.insert("sha256", JsonValue::Str(dl.sha256.clone()));
        dl_obj.insert("outputPath", JsonValue::Str(dl.output_path.clone()));
        summary.insert("download", dl_obj);

        if !cfg.json_output {
            println!(
                "[5/5] Encrypted payload '{}' downloaded ({} bytes, {} AEAD chunks, SHA-256={}...) -> {}",
                dl.filename,
                dl.total_bytes,
                dl.total_chunks,
                &dl.sha256[..16],
                dl.output_path
            );
        }
    } else if !cfg.json_output {
        println!("[5/5] No vault payload requested (skipping --download)");
    }

    if !cfg.json_output {
        print_protected_banner(&auth, &hw);
    }

    // 8. Live heartbeat check + optional real-time revocation monitor
    client
        .heartbeat(&cfg.client_version)
        .map_err(|e| (e.exit_code, e.code, e.message, cfg.json_output))?;
    summary.insert("heartbeatOk", JsonValue::Bool(true));

    if cfg.monitor_seconds > 0.0 {
        if !cfg.json_output {
            println!(
                "[MONITOR] Holding live TLS 1.3 session for {:.1}s (listening for instant server revocation)...",
                cfg.monitor_seconds
            );
        }
        if let Err(e) = client.wait_and_monitor(cfg.monitor_seconds, &cfg.client_version) {
            if client.revoked && !cfg.json_output {
                eprintln!(
                    "\n[SECURITY] INSTANT SESSION REVOCATION RECEIVED: {} — {}",
                    client.revoked_code, client.revoked_reason
                );
                eprintln!("[SECURITY] Session key zeroized; terminating workload immediately.");
            }
            return Err((e.exit_code, e.code, e.message, cfg.json_output));
        }
    }

    // 9. Graceful lease release
    let logged_out = client.logout().is_ok();
    summary.insert("loggedOut", JsonValue::Bool(logged_out));

    if cfg.json_output {
        println!("{}", summary.to_canonical_string());
    } else {
        println!("[DONE] Session closed cleanly (lease released).");
    }
    Ok(())
}

fn main() {
    if let Err((exit_code, code, message, json_output)) = run() {
        if json_output {
            let mut out = JsonValue::object();
            out.insert("ok", JsonValue::Bool(false));
            out.insert("revoked", JsonValue::Bool(exit_code == ExitCode::SessionRevoked));
            out.insert("code", JsonValue::Str(code));
            out.insert("message", JsonValue::Str(message));
            println!("{}", out.to_canonical_string());
        } else {
            eprintln!("[FAIL] [{code}] {message}");
        }
        process::exit(exit_code as i32);
    }
}
