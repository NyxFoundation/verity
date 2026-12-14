//! Assembles the vendored asm-ssz core for the target's ISA and OS.
//!
//! asm-ssz calls asm-crypto's `crypto_sha256`; `verity-crypto` assembles that.

use std::{env, path::Path};

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets CARGO_CFG_TARGET_ARCH");
    let os = env::var("CARGO_CFG_TARGET_OS").expect("cargo sets CARGO_CFG_TARGET_OS");

    let isa = match arch.as_str() {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        other => panic!("verity-ssz: asm-ssz has no vendored core for the `{other}` architecture"),
    };
    let platform = match os.as_str() {
        "linux" => "linux",
        "macos" => "macos",
        other => panic!("verity-ssz: asm-ssz has no vendored platform file for `{other}`"),
    };

    let ssz = Path::new("vendor").join("asm-ssz");
    cc::Build::new()
        .file(ssz.join("asm/core").join(isa).join("ssz.s"))
        .include(ssz.join("include"))
        .include(ssz.join("platform").join(platform))
        .compile("asm_ssz");

    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-changed=build.rs");
}
