//! What the binary says at startup about `SSLKEYLOGFILE`.

use std::process::Command;

/// Runs the binary up to its first error, a genesis file that does not exist, and returns
/// what it logged.
fn log_of_a_start(key_log: Option<&str>) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_verity"));
    command
        .args(["--genesis", "no-such-genesis.yaml"])
        .env_remove("RUST_LOG")
        .env_remove("SSLKEYLOGFILE");
    if let Some(file) = key_log {
        command.env("SSLKEYLOGFILE", file);
    }
    let output = command.output().expect("the binary runs");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn should_warn_when_the_environment_names_a_key_log_file() {
    let log = log_of_a_start(Some("/tmp/verity-keys.log"));
    assert!(log.contains("SSLKEYLOGFILE is set"), "{log}");
    assert!(log.contains("/tmp/verity-keys.log"), "{log}");
}

#[test]
fn should_say_nothing_when_it_does_not() {
    let log = log_of_a_start(None);
    assert!(log.contains("verity stopped with an error"), "{log}");
    assert!(!log.contains("SSLKEYLOGFILE"), "{log}");
}
