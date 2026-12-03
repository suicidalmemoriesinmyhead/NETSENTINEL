use std::env;
use std::path::PathBuf;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let arch_dir = if env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default() == "x86_64" {
        "x64"
    } else {
        "x86"
    };

    let candidates = [
        manifest_dir.join("lib").join(arch_dir),
        manifest_dir.join("Lib").join(arch_dir),
        manifest_dir.join("npcap-sdk").join("Lib").join(arch_dir),
        manifest_dir.join("lib"),
    ];

    for dir in &candidates {
        if dir.join("Packet.lib").exists() {
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!(
                "cargo:rerun-if-changed={}",
                dir.join("Packet.lib").display()
            );
        }
    }
}
