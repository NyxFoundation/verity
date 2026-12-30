fn main() {
    let target = std::env::var("TARGET").expect("Cargo provides TARGET");
    assert_eq!(
        target, "x86_64-unknown-linux-gnu",
        "the proven WOOF backend supports Linux GNU x86-64 only"
    );
    let sources = [
        "vendor/nyx_woof_v1_compute_proof_chunks.s",
        "vendor/nyx_woof_v1_decode_topic_subscription.s",
        "vendor/nyx_woof_v1_encode_topic_subscription.s",
        "vendor/nyx_woof_v1_decode_object_pieces.s",
        "vendor/nyx_woof_v1_encode_object_pieces.s",
    ];
    for source in sources {
        println!("cargo:rerun-if-changed={source}");
    }
    cc::Build::new().files(sources).compile("nyx_woof_v1");
}
