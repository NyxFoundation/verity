//! The validator keys a beacon node signs with, and the record that keeps them unslashable.
//!
//! # Keys
//!
//! One BLS secret key per line, 32 bytes of hex, in a file the operator points at. There is
//! no EIP-2335 keystore and no remote signer: this is a devnet's key handling, stated as
//! such (`docs/design/gloas-interop.md`). A key is bound to its validator index by looking
//! its public key up in the anchor state; a key the registry does not hold yet signs
//! nothing.
//!
//! # Slashing protection
//!
//! The lean chain has no slashing, and its node persists no signing state
//! (`docs/design/key-management.md`). The beacon chain does, so this node keeps, per
//! validator, the highest slot it proposed in and the highest source and target epochs it
//! attested with, and signs only above them: never a second block for a slot, never a
//! second attestation for a target, never an attestation that surrounds or is surrounded by
//! an earlier one. That is stricter than the slashing conditions and needs no history.
//!
//! The record is written and synced to disk *before* the signature it covers leaves this
//! module's caller; a record that cannot be written means nothing is signed.
//!
//! A validator the record has never seen starts at the slot and epoch of first sight:
//! whatever another signer did with the key earlier in that epoch cannot be contradicted,
//! because nothing is signed for it. The file is not an EIP-3076 interchange and imports
//! none — a key that signed elsewhere must have stopped there before it is loaded here.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use verity_crypto::bls::SecretKey;
use verity_types::Slot;
use verity_types::beacon::{BeaconState, Epoch};

use crate::error::ConfigError;

/// The highest a validator has signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    block_slot: u64,
    source_epoch: u64,
    target_epoch: u64,
}

/// The validators this node signs for.
#[derive(Debug)]
pub struct Signer {
    keys: HashMap<u64, SecretKey>,
    records: HashMap<u64, Record>,
    path: PathBuf,
}

impl Signer {
    /// Loads the keys in `keys_path`, binds each to its index in `state`, and opens the
    /// slashing-protection record at `protection_path`. `current_slot` is where a validator
    /// the record has never seen starts.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when either file is unreadable or malformed, or the record cannot be
    /// written.
    pub fn load(
        keys_path: &Path,
        protection_path: &Path,
        state: &BeaconState,
        current_slot: Slot,
    ) -> Result<Self, ConfigError> {
        let malformed = |path: &Path, reason: String| ConfigError::Malformed {
            path: path.to_path_buf(),
            reason,
        };
        let unreadable = |path: &Path, error: std::io::Error| ConfigError::Unreadable {
            path: path.to_path_buf(),
            reason: error.to_string(),
        };

        let text =
            std::fs::read_to_string(keys_path).map_err(|error| unreadable(keys_path, error))?;
        let mut keys = HashMap::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key = hex::decode(line.trim_start_matches("0x"))
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .and_then(|bytes| SecretKey::from_bytes(&bytes))
                .ok_or_else(|| {
                    malformed(
                        keys_path,
                        format!("line {} is not a BLS secret key", number + 1),
                    )
                })?;
            let public = key.public_key();
            match state
                .validators
                .iter()
                .position(|validator| validator.pubkey == public)
            {
                Some(index) => {
                    keys.insert(index as u64, key);
                }
                None => tracing::warn!(?key, "a key is not in the validator registry; unused"),
            }
        }

        let mut records = HashMap::new();
        match std::fs::read_to_string(protection_path) {
            Ok(text) => {
                for line in text.lines() {
                    let fields: Vec<u64> = line
                        .split_whitespace()
                        .map(str::parse)
                        .collect::<Result<_, _>>()
                        .map_err(|_| malformed(protection_path, format!("not a record: {line}")))?;
                    let [index, block_slot, source_epoch, target_epoch] = fields[..] else {
                        return Err(malformed(protection_path, format!("not a record: {line}")));
                    };
                    records.insert(
                        index,
                        Record {
                            block_slot,
                            source_epoch,
                            target_epoch,
                        },
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(unreadable(protection_path, error)),
        }
        let floor = Record {
            block_slot: current_slot.0,
            source_epoch: 0,
            target_epoch: super::config::epoch_of(current_slot),
        };
        for index in keys.keys() {
            records.entry(*index).or_insert(floor);
        }

        let signer = Self {
            keys,
            records,
            path: protection_path.to_path_buf(),
        };
        signer
            .persist()
            .map_err(|error| unreadable(protection_path, error))?;
        Ok(signer)
    }

    /// The indices signed for, in ascending order.
    #[must_use]
    pub fn indices(&self) -> Vec<u64> {
        let mut indices: Vec<u64> = self.keys.keys().copied().collect();
        indices.sort_unstable();
        indices
    }

    /// The key of `validator`, for a message that cannot slash: a RANDAO reveal, a PTC
    /// vote, a sync-committee message, a payload envelope.
    #[must_use]
    pub fn key(&self, validator: u64) -> Option<&SecretKey> {
        self.keys.get(&validator)
    }

    /// The key of `validator` for the block of `slot` — once per slot, and only upward.
    /// `None` when the record forbids it or could not be written.
    pub fn key_for_block(&mut self, validator: u64, slot: Slot) -> Option<&SecretKey> {
        let record = self.records.get_mut(&validator)?;
        if slot.0 <= record.block_slot {
            return None;
        }
        let before = *record;
        record.block_slot = slot.0;
        self.commit(validator, before)
    }

    /// The key of `validator` for an attestation with these epochs — one per target, and
    /// neither surrounding nor surrounded by an earlier one. `None` when the record forbids
    /// it or could not be written.
    pub fn key_for_attestation(
        &mut self,
        validator: u64,
        source: Epoch,
        target: Epoch,
    ) -> Option<&SecretKey> {
        let record = self.records.get_mut(&validator)?;
        if target <= record.target_epoch || source < record.source_epoch {
            return None;
        }
        let before = *record;
        record.source_epoch = source;
        record.target_epoch = target;
        self.commit(validator, before)
    }

    /// Writes the record; on failure puts `validator`'s back and hands out no key.
    fn commit(&mut self, validator: u64, before: Record) -> Option<&SecretKey> {
        if let Err(error) = self.persist() {
            tracing::error!(%error, path = %self.path.display(), "slashing protection not written; not signing");
            self.records.insert(validator, before);
            return None;
        }
        self.keys.get(&validator)
    }

    /// Replaces the file with the records held: written beside it, synced, renamed over it.
    fn persist(&self) -> std::io::Result<()> {
        let mut lines: Vec<(u64, Record)> = self
            .records
            .iter()
            .map(|(index, record)| (*index, *record))
            .collect();
        lines.sort_unstable_by_key(|(index, _)| *index);
        let mut text = String::new();
        for (index, record) in lines {
            text.push_str(&format!(
                "{index} {} {} {}\n",
                record.block_slot, record.source_epoch, record.target_epoch
            ));
        }
        let temporary = self.path.with_extension("tmp");
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(directory: &Path, records: &[(u64, Record)]) -> Signer {
        let key = || SecretKey::from_bytes(&[7; 32]).expect("a valid scalar");
        Signer {
            keys: records.iter().map(|(index, _)| (*index, key())).collect(),
            records: records.iter().copied().collect(),
            path: directory.join("protection"),
        }
    }

    const START: Record = Record {
        block_slot: 100,
        source_epoch: 0,
        target_epoch: 3,
    };

    #[test]
    fn should_sign_one_block_per_slot_and_only_upward() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut signer = signer(directory.path(), &[(5, START)]);
        // The slot of first sight is never signed for.
        assert!(signer.key_for_block(5, Slot(100)).is_none());
        assert!(signer.key_for_block(5, Slot(101)).is_some());
        assert!(signer.key_for_block(5, Slot(101)).is_none());
        assert!(signer.key_for_block(5, Slot(99)).is_none());
        // A validator without a record signs nothing.
        assert!(signer.key_for_block(6, Slot(200)).is_none());
    }

    #[test]
    fn should_sign_one_attestation_per_target_and_never_a_surround() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut signer = signer(directory.path(), &[(5, START)]);
        // The epoch of first sight is never signed for.
        assert!(signer.key_for_attestation(5, 2, 3).is_none());
        assert!(signer.key_for_attestation(5, 3, 4).is_some());
        // A second vote for the target: a double vote.
        assert!(signer.key_for_attestation(5, 3, 4).is_none());
        // An older source with a newer target would surround the vote just signed.
        assert!(signer.key_for_attestation(5, 2, 6).is_none());
        assert!(signer.key_for_attestation(5, 4, 5).is_some());
    }

    #[test]
    fn should_remember_across_a_restart_and_refuse_when_it_cannot_write() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut first = signer(directory.path(), &[(5, START)]);
        assert!(first.key_for_block(5, Slot(140)).is_some());
        assert!(first.key_for_attestation(5, 3, 4).is_some());

        let text = std::fs::read_to_string(directory.path().join("protection")).expect("record");
        assert_eq!(text, "5 140 3 4\n");

        // A record that cannot be written hands out no key, and stays where it was.
        let mut lost = signer(&directory.path().join("missing"), &[(5, START)]);
        assert!(lost.key_for_block(5, Slot(500)).is_none());
        assert_eq!(lost.records[&5], START);
    }
}
