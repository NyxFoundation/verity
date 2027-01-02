//! A key directory with real keys in it: who may load them, and what is written back.
//!
//! Gated on `VERITY_TEST_KEYS` like the signing tests: a secret key that loads is 33.5 MB.

mod common;

use std::fs;
use std::path::Path;

use verity_crypto::keystore::{MANIFEST_FILE_NAME, load};
use verity_crypto::{KeyLoadError, Role, SecretKey};
use verity_types::ValidatorIndex;

use common::TestKey;

const VALIDATOR: [ValidatorIndex; 1] = [ValidatorIndex(0)];

fn write_directory(directory: &Path, keys: &[TestKey]) {
    let hex = |key: &TestKey| -> String {
        let bytes = key.public.to_bytes52();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let manifest = format!(
        "validators:\n  - attester_key_pubkey_hex: \"{}\"\n    proposer_key_pubkey_hex: \"{}\"\n",
        hex(&keys[0]),
        hex(&keys[1]),
    );
    fs::write(directory.join(MANIFEST_FILE_NAME), manifest).expect("the manifest");
    for (role, key) in [("attester", &keys[0]), ("proposer", &keys[1])] {
        let file = |half| directory.join(format!("validator_0_{role}_key_{half}.ssz"));
        fs::write(file("pk"), key.public.to_bytes52()).expect("the public key");
        fs::write(file("sk"), key.secret.to_ssz_bytes()).expect("the secret key");
    }
}

#[test]
fn should_keep_keys_to_one_holder_until_what_writes_them_back_is_done() {
    let Some(keys) = common::test_keys(2) else {
        eprintln!("skipping: set VERITY_TEST_KEYS to run the key directory tests");
        return;
    };
    let directory = tempfile::tempdir().expect("temporary directory");
    write_directory(directory.path(), &keys);
    let locked = || {
        matches!(
            load(directory.path(), &VALIDATOR),
            Err(KeyLoadError::Locked(_))
        )
    };

    let mut loaded = load(directory.path(), &VALIDATOR).expect("the first");
    assert!(locked());

    // What a worker that advances a key has when the node that started it is gone.
    let keys = loaded.pop().expect("one validator").attestation;
    let (file, secret) = (keys.file.clone(), keys.secret);
    drop(keys.file);
    assert!(locked());
    file.replace(&secret).expect("written back");
    assert!(locked());

    drop(file);
    load(directory.path(), &VALIDATOR).expect("free, and what was written back loads");
}

#[test]
fn should_not_write_a_key_back_over_those_of_a_new_genesis() {
    let Some(keys) = common::test_keys(3) else {
        return;
    };
    let directory = tempfile::tempdir().expect("temporary directory");
    write_directory(directory.path(), &keys);
    let loaded = load(directory.path(), &VALIDATOR).expect("the first genesis");

    write_directory(directory.path(), &keys[1..]);
    for role in Role::ALL {
        let keys = loaded[0].role(role);
        assert!(matches!(
            keys.file.replace(&keys.secret),
            Err(KeyLoadError::Superseded { .. })
        ));
    }

    let kept = fs::read(directory.path().join("validator_0_attester_key_sk.ssz"));
    let kept = SecretKey::from_ssz_bytes(&kept.expect("there")).expect("a key");
    assert_eq!(kept.to_ssz_bytes(), keys[1].secret.to_ssz_bytes());
}
