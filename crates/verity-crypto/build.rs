//! Assembles the vendored asm-crypto routines for the target's ISA and OS.

use std::{env, path::Path};

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets CARGO_CFG_TARGET_ARCH");
    let os = env::var("CARGO_CFG_TARGET_OS").expect("cargo sets CARGO_CFG_TARGET_OS");

    let isa = match arch.as_str() {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        other => panic!("verity-crypto: asm-crypto has no vendored core for `{other}`"),
    };
    let platform = match os.as_str() {
        "linux" => "linux",
        "macos" => "macos",
        other => panic!("verity-crypto: asm-crypto has no vendored platform file for `{other}`"),
    };

    let crypto = Path::new("vendor").join("asm-crypto");
    cc::Build::new()
        .file(crypto.join("asm/core").join(isa).join("sha256.s"))
        .file(crypto.join("asm/core").join(isa).join("keccak.s"))
        // BLS12-381 and, in the same object, KZG.
        .file(crypto.join("asm/core").join(isa).join("bls12381.s"))
        .include(crypto.join("include"))
        .include(crypto.join("platform").join(platform))
        .compile("asm_crypto");

    println!("cargo:rerun-if-changed=vendor");
    println!("cargo:rerun-if-changed=build.rs");
}
