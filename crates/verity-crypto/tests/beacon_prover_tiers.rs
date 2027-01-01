//! That this build holds leanVM's prover compiled for the CPU it runs on.
//!
//! Without `scripts/tier-rustc` everything still works, and proves some 25 times slower.

use std::process::Command;

/// The one of leanVM's tiers that every x86-64 machine of the last ten years runs.
const TIER: &str = "x86avx2";

#[test]
fn should_hold_the_prover_compiled_for_this_cpu() {
    let on_cpu = is_x86_feature_detected!("avx2") && is_x86_feature_detected!("pclmulqdq");
    // A build for such a CPU alone has no need of the tier.
    if !on_cpu || cfg!(target_feature = "avx2") {
        return;
    }
    // leanVM reads the tier once a process, and stops when it was not compiled.
    let output = Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", "set_up_the_prover", "--ignored"])
        .env("LEANVM_TIER", TIER)
        .output()
        .expect("this test runs itself");
    assert!(
        output.status.success(),
        "the prover was built without its CPU tiers: is RUSTC_WRAPPER set over .cargo/config.toml?\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
#[ignore = "run by the test above, in a process of its own"]
fn set_up_the_prover() {
    lean_vm::setup(0).expect("the prover starts");
}
