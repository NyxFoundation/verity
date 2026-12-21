//! The one consensus-spec `ssz_static` container that is a req/resp shape and so lives
//! in this crate: `DataColumnsByRootIdentifier`. The rest are checked beside the
//! transition, in `verity-chain`'s `beacon_spec_ssz`.
//!
//! Source: `ethereum/consensus-specs` release `v1.7.0-beta.5`, `mainnet.tar.gz`. Set
//! `VERITY_CONSENSUS_SPEC_TESTS` to the directory the archive was extracted into; without
//! it the test passes vacuously.

use std::path::PathBuf;

use libssz::{SszDecode, SszEncode};
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use verity_p2p::beacon::ColumnsByRootIdentifier;

#[test]
fn should_match_the_spec_for_data_columns_by_root_identifier() {
    let Some(root) = std::env::var_os("VERITY_CONSENSUS_SPEC_TESTS") else {
        return;
    };
    let dir = PathBuf::from(root)
        .join("tests/mainnet/gloas/ssz_static/DataColumnsByRootIdentifier/ssz_random");
    let cases: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert!(!cases.is_empty(), "no case");
    for case in cases {
        let compressed = std::fs::read(case.join("serialized.ssz_snappy")).expect("serialized");
        let bytes = snap::raw::Decoder::new()
            .decompress_vec(&compressed)
            .expect("snappy");
        let value = ColumnsByRootIdentifier::from_ssz_bytes(&bytes).expect("decodes");
        assert_eq!(value.to_ssz(), bytes, "{}", case.display());

        let digits: String = value
            .hash_tree_root(&Sha2Hasher)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let roots = std::fs::read_to_string(case.join("roots.yaml")).expect("roots.yaml");
        assert!(
            roots.contains(&digits),
            "{}: the root differs",
            case.display()
        );
    }
}
