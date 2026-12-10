//! Hardware fingerprint & host telemetry collector (Linux / macOS / Unix).
//!
//! Produces a deterministic 64-char SHA-256 hardware fingerprint plus typed
//! hardware components (`os_machine_id`, `motherboard`, `cpu_id`, `mac`) compatible
//! with the server's fuzzy & weighted HWID matching strategies.

use std::fs;
use std::process::Command;

use crate::crypto::sha256_hex;

#[derive(Debug, Clone)]
pub struct HwidComponent {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct HardwareProfile {
    pub fingerprint: String,
    pub components: Vec<HwidComponent>,
    pub cores: i64,
    pub memory_bytes: i64,
    pub machine_name: String,
    pub platform: String,
    pub os_info: String,
    pub is_vm: bool,
}

fn read_trimmed(path: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let cleaned = raw.trim().to_string();
    if cleaned.is_empty() || is_placeholder(&cleaned) {
        None
    } else {
        Some(cleaned)
    }
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "unknown"
            | "none"
            | "default"
            | "n/a"
            | "to be filled by o.e.m."
            | "00000000-0000-0000-0000-000000000000"
            | "ffffffff-ffff-ffff-ffff-ffffffffffff"
            | "00:00:00:00:00:00"
    )
}

fn read_hostname() -> String {
    if let Some(h) = read_trimmed("/etc/hostname") {
        return h;
    }
    if let Ok(out) = Command::new("hostname").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "workstation".to_string()
}

fn read_cpu_info() -> (Option<String>, bool) {
    let mut model: Option<String> = None;
    let mut is_vm = false;
    if let Ok(text) = fs::read_to_string("/proc/cpuinfo") {
        for line in text.lines() {
            if model.is_none() && (line.starts_with("model name") || line.starts_with("Hardware")) {
                if let Some((_, val)) = line.split_once(':') {
                    let v = val.trim();
                    if !is_placeholder(v) {
                        model = Some(v.to_string());
                    }
                }
            }
            if line.starts_with("flags") && line.contains("hypervisor") {
                is_vm = true;
            }
        }
    }
    if !is_vm {
        if let Some(vendor) = read_trimmed("/sys/class/dmi/id/sys_vendor") {
            let low = vendor.to_ascii_lowercase();
            if low.contains("qemu")
                || low.contains("vmware")
                || low.contains("virtualbox")
                || low.contains("kvm")
                || low.contains("xen")
                || low.contains("google")
                || low.contains("amazon")
                || low.contains("microsoft corporation")
            {
                is_vm = true;
            }
        }
    }
    (model, is_vm)
}

fn read_memory_bytes() -> i64 {
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                return kb.saturating_mul(1024);
            }
        }
    }
    0
}

fn read_primary_mac() -> Option<String> {
    let entries = fs::read_dir("/sys/class/net").ok()?;
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "lo")
        .collect();
    names.sort();
    for iface in names {
        let path = format!("/sys/class/net/{iface}/address");
        if let Some(mac) = read_trimmed(&path) {
            return Some(mac.to_ascii_lowercase());
        }
    }
    None
}

fn read_os_info() -> String {
    if let Ok(out) = Command::new("uname").args(["-s", "-r", "-m"]).output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn collect_hardware_profile() -> HardwareProfile {
    let mut components = Vec::new();

    if let Some(mid) = read_trimmed("/etc/machine-id")
        .or_else(|| read_trimmed("/var/lib/dbus/machine-id"))
    {
        components.push(HwidComponent {
            kind: "os_machine_id".to_string(),
            value: mid,
        });
    }

    if let Some(mb) = read_trimmed("/sys/class/dmi/id/board_serial")
        .or_else(|| read_trimmed("/sys/class/dmi/id/product_uuid"))
    {
        components.push(HwidComponent {
            kind: "motherboard".to_string(),
            value: mb,
        });
    }

    let (cpu_model, is_vm) = read_cpu_info();
    if let Some(cpu) = cpu_model {
        components.push(HwidComponent {
            kind: "cpu_id".to_string(),
            value: cpu,
        });
    }

    if let Some(mac) = read_primary_mac() {
        components.push(HwidComponent {
            kind: "mac".to_string(),
            value: mac,
        });
    }

    let machine_name = read_hostname();
    let os_info = read_os_info();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as i64)
        .unwrap_or(1);
    let memory_bytes = read_memory_bytes();
    let platform = std::env::consts::OS.to_string();

    // Ensure deterministic non-empty material even inside minimal containers
    if components.is_empty() {
        components.push(HwidComponent {
            kind: "custom".to_string(),
            value: format!("{machine_name}:{os_info}:{cores}:{memory_bytes}"),
        });
    }

    let mut canonical = String::new();
    for comp in &components {
        canonical.push_str(&comp.kind);
        canonical.push(':');
        canonical.push_str(&comp.value);
        canonical.push('\n');
    }
    let fingerprint = sha256_hex(canonical.as_bytes());

    HardwareProfile {
        fingerprint,
        components,
        cores,
        memory_bytes,
        machine_name,
        platform,
        os_info,
        is_vm,
    }
}
