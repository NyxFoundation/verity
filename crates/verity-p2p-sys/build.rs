fn main() {
    let target = std::env::var("TARGET").expect("Cargo provides TARGET");
    assert_eq!(
        target, "x86_64-unknown-linux-gnu",
        "the proven p2p backend supports Linux GNU x86-64 only"
    );
    let assemblies = [
        "vendor/nyx_p2p_v1_decode_varint.s",
        "vendor/nyx_p2p_v1_encode_varint.s",
    ];
    for assembly in assemblies {
        println!("cargo:rerun-if-changed={assembly}");
    }
    cc::Build::new().files(assemblies).compile("nyx_p2p_v1");
}
