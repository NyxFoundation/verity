//! That this build holds leanVM's prover compiled for the CPU it runs on.
//!
//! Without `scripts/tier-rustc` everything still works, and proves some 25 times slower.

#[test]
fn should_hold_the_prover_compiled_for_this_cpu() {
    assert!(
        verity_crypto::xmss::set_up(),
        "the prover was built without its CPU tiers: is RUSTC_WRAPPER set over .cargo/config.toml?"
    );
}
