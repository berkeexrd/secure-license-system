use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Discover OpenSSL 3 library paths via pkg-config when available,
    // falling back to standard system library search paths.
    if let Ok(output) = Command::new("pkg-config")
        .args(["--libs-only-L", "openssl"])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for token in stdout.split_whitespace() {
                if let Some(dir) = token.strip_prefix("-L") {
                    println!("cargo:rustc-link-search=native={dir}");
                }
            }
        }
    }

    println!("cargo:rustc-link-lib=ssl");
    println!("cargo:rustc-link-lib=crypto");
}
