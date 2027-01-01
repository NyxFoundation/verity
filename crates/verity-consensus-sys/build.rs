fn main() {
    let target = std::env::var("TARGET").expect("Cargo provides TARGET");
    assert_eq!(
        target, "x86_64-unknown-linux-gnu",
        "the proven WOOF backend supports Linux GNU x86-64 only"
    );
    let assembly = "vendor/nyx_woof_v1_compute_proof_chunks.s";
    println!("cargo:rerun-if-changed={assembly}");
    cc::Build::new().file(assembly).compile("nyx_woof_v1");
}
