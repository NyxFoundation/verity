fn main() {
    let target = std::env::var("TARGET").expect("Cargo provides TARGET");
    assert_eq!(
        target, "x86_64-unknown-linux-gnu",
        "the proven p2p backend supports Linux GNU x86-64 only"
    );
    let assembly = "vendor/nyx_p2p_v1_decode_varint.s";
    println!("cargo:rerun-if-changed={assembly}");
    cc::Build::new().file(assembly).compile("nyx_p2p_v1");
}
