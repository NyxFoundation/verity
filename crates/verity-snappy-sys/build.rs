fn main() {
    let target = std::env::var("TARGET").expect("Cargo provides TARGET");
    assert_eq!(
        target, "x86_64-unknown-linux-gnu",
        "the proven Snappy backend supports Linux GNU x86-64 only"
    );
    let assemblies = [
        "vendor/read-u24.s",
        "vendor/write-u24.s",
        "vendor/masked-crc32c.s",
        "vendor/block-length.s",
        "vendor/decompress-block.s",
    ];
    for assembly in assemblies {
        println!("cargo:rerun-if-changed={assembly}");
    }
    cc::Build::new().files(assemblies).compile("nyx_snappy_v1");
}
