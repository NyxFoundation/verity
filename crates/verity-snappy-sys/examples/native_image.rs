//! Forces the actual Cargo consumer's CRC routine into a linked ELF image.
fn main() {
    let input = std::hint::black_box(b"123456789");
    assert_eq!(verity_snappy_sys::masked_crc32c(input).unwrap(), 0xc78ab0e5);
}
