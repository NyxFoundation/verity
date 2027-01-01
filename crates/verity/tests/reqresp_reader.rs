//! What the binary says at startup about the reader of req/resp messages.

use std::process::Command;

/// Runs the binary up to its first error, a file that does not exist, and returns what it
/// logged.
fn log_of_a_start(arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_verity"))
        .args(arguments)
        .env_remove("RUST_LOG")
        .output()
        .expect("the binary runs");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn should_name_the_reader_of_this_machine_when_either_node_starts() {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    let proved = std::arch::is_x86_feature_detected!("pclmulqdq");
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
    let proved = false;
    let line = if proved {
        "req/resp reader: proved"
    } else {
        "req/resp reader: rust"
    };
    for arguments in [
        &["--genesis", "no-such-genesis.yaml"][..],
        &[
            "beacon",
            "--network-config",
            "no-such-config.yaml",
            "--checkpoint-sync-url",
            "http://127.0.0.1:1",
        ],
    ] {
        let log = log_of_a_start(arguments);
        assert!(log.contains(line), "{log}");
        assert!(log.contains("verity stopped with an error"), "{log}");
    }
}
