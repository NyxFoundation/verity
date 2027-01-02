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
//! From the fork that replaces BLS (EIP-8530) a line is two seeds instead, the leanXMSS
//! seed and the VRF seed: the validator's key and the tree its RANDAO reveals open
//! (`docs/design/xmss.md`). Both are built over a range — of leaves, of slots — that is the
//! network's and that the public key and the VRF root depend on, so the operator names
//! both ranges ([`KeyRanges`]).
//!
//! # Leaves
//!
//! A leanXMSS leaf signs once: a second message at the same leaf lets anyone forge at it.
//! The record below therefore also holds, per validator, the next unused leaf, and every
//! signature takes one — written and synced before the signature exists. A key that
//! signed elsewhere is taken over by naming the first leaf nothing was signed at
//! ([`KeyRanges::first_leaf`]); nothing here can find that out.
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
//! The record is on the disk *before* the signature it covers exists, its name in the
//! directory included ([`durable::replace`]): a power cut does not bring the one before back.
//! A record that cannot be written means nothing is signed.
//!
//! What the record keeps from happening twice, a second process with the same keys would do
//! again. So both files are locked before the record is read, and stay locked until the
//! process ends ([`FileLock`]): the keys because two records can be given for them, and the
//! record, through a file beside it, because the keys can be given from a copy.
//!
//! A block's payload is signed after the block went out, and only for the block the record has
//! last ([`Signer::sign_payload`]). Two payloads for one slot would take two blocks.
//!
//! A validator the record has never seen starts at the slot and epoch of first sight:
//! whatever another signer did with the key earlier in that epoch cannot be contradicted,
//! because nothing is signed for it. The file is not an EIP-3076 interchange and imports
//! none — a key that signed elsewhere must have stopped there before it is loaded here.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use core::ops::RangeInclusive;

use verity_chain::beacon::xmss::message;
use verity_crypto::bls::SecretKey;
use verity_crypto::durable::{self, Disk, Outlasts};
use verity_crypto::lock::FileLock;
use verity_crypto::{vrf, xmss};
use verity_types::beacon::xmss::deposit_pubkey;
use verity_types::beacon::{
    BeaconState, BlsSignature, DepositData, Epoch, VrfProof, XmssSignature,
};
use verity_types::{Bytes32, Slot};

use crate::error::ConfigError;

/// The highest a validator has signed, and the next leaf of its leanXMSS key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    block_slot: u64,
    source_epoch: u64,
    target_epoch: u64,
    /// The first leaf nothing was signed at. Zero and unused for a BLS key.
    leaf: u64,
}

/// What the keys of the fork that replaces BLS are built over.
#[derive(Debug, Clone, Default)]
pub struct KeyRanges {
    /// The leaves the network's leanXMSS keys were made over, both included.
    pub xmss_leaves: Option<RangeInclusive<u32>>,
    /// The slots the network's VRF trees were made over, both included.
    pub vrf_slots: Option<RangeInclusive<u32>>,
    /// The first leaf no signer of these keys has used: where a validator the record has
    /// never seen starts, and what one it has seen is moved up to. Absent means the first
    /// leaf of the range — keys nothing has signed with.
    pub first_leaf: Option<u32>,
}

/// What one validator signs with.
#[derive(Debug)]
enum Key {
    Bls(SecretKey),
    /// [New in PQ:EIP8530] The leanXMSS key and the VRF tree.
    Xmss(Box<(xmss::SecretKey, vrf::Key)>),
}

/// A signature in the scheme of the validator's key, as the two fields a signed container
/// holds it in: one is the signature, the other its default.
#[derive(Debug, Clone)]
pub struct Signature {
    /// The BLS signature; all zero from the fork that replaces BLS.
    pub bls: BlsSignature,
    /// [New in PQ:EIP8530] The leanXMSS signature.
    pub xmss: Option<XmssSignature>,
}

/// The validators this node signs for.
#[derive(Debug)]
pub struct Signer {
    keys: HashMap<u64, Key>,
    records: HashMap<u64, Record>,
    path: PathBuf,
    disk: Box<dyn Disk>,
    /// On the keys and on the record, for as long as anything can be signed.
    _locks: Vec<FileLock>,
}

impl Signer {
    /// Loads the keys in `keys_path`, binds each to its index in `state`, and opens the
    /// slashing-protection record at `protection_path`. `current_slot` is where a validator
    /// the record has never seen starts. `ranges` are what a line of two seeds is built
    /// over.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when either file is unreadable, malformed or another process's, or the
    /// record cannot be written.
    pub fn load(
        keys_path: &Path,
        protection_path: &Path,
        state: &BeaconState,
        current_slot: Slot,
        ranges: &KeyRanges,
    ) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(keys_path).map_err(|error| unreadable(keys_path, error))?;
        let protection_path = &resolved(protection_path)?;
        let locks = vec![
            FileLock::of(keys_path).map_err(ConfigError::Locked)?,
            FileLock::beside(protection_path).map_err(ConfigError::Locked)?,
        ];
        let mut keys = HashMap::new();
        let mut seeds = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // [New in PQ:EIP8530] Two seeds: a leanXMSS key and a VRF tree.
            if let Some((xmss_seed, vrf_seed)) = line.split_once(char::is_whitespace) {
                let seed = |text: &str| {
                    hex::decode(text.trim().trim_start_matches("0x"))
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                };
                let (Some(xmss_seed), Some(vrf_seed)) = (seed(xmss_seed), seed(vrf_seed)) else {
                    return Err(malformed(
                        keys_path,
                        format!("line {} is not a leanXMSS seed and a VRF seed", number + 1),
                    ));
                };
                seeds.push((xmss_seed, vrf_seed));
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
                    keys.insert(index as u64, Key::Bls(key));
                }
                None => tracing::warn!(?key, "a key is not in the validator registry; unused"),
            }
        }
        if !seeds.is_empty() {
            let (Some(leaves), Some(slots)) = (&ranges.xmss_leaves, &ranges.vrf_slots) else {
                return Err(malformed(
                    keys_path,
                    "seeds need the ranges their keys are built over: --xmss-leaves and \
                     --vrf-slots"
                        .to_string(),
                ));
            };
            tracing::info!(
                count = seeds.len(),
                "building the leanXMSS keys and VRF trees"
            );
            for (number, built) in build(&seeds, leaves, slots).into_iter().enumerate() {
                let Some((key, tree)) = built else {
                    return Err(malformed(
                        keys_path,
                        format!("no key can be built from seed pair {}", number + 1),
                    ));
                };
                let public = deposit_pubkey(&key.public_key());
                match state
                    .validators
                    .iter()
                    .position(|validator| validator.pubkey == public)
                {
                    // A tree over other slots has another root, and its reveals would
                    // make every block of this validator invalid.
                    Some(index) if state.validators[index].vrf_root != tree.root() => {
                        return Err(malformed(
                            keys_path,
                            format!(
                                "seed pair {}: the VRF tree over --vrf-slots is not the one \
                                 validator {index} registered",
                                number + 1
                            ),
                        ));
                    }
                    Some(index) => {
                        keys.insert(index as u64, Key::Xmss(Box::new((key, tree))));
                    }
                    None => tracing::warn!(
                        pair = number + 1,
                        "a leanXMSS key over --xmss-leaves is not in the validator registry; unused"
                    ),
                }
            }
        }

        let mut records = read_records(protection_path)?;
        let unrecorded = keys
            .iter()
            .filter(|(index, key)| matches!(key, Key::Xmss(_)) && !records.contains_key(index))
            .count();
        // Either is right for keys that never signed, and nothing here can tell.
        if unrecorded > 0 && ranges.first_leaf.is_none() {
            tracing::warn!(
                validators = unrecorded,
                record = %protection_path.display(),
                "the record has nothing of these leanXMSS keys: they sign from their first \
                 leaf on. If they have signed before, a leaf is used twice: stop the node, and \
                 bring the newest record or name the first unused leaf with --xmss-first-leaf"
            );
        }
        let floor = Record {
            block_slot: current_slot.0,
            source_epoch: 0,
            target_epoch: super::config::epoch_of(current_slot),
            leaf: 0,
        };
        for (index, key) in &keys {
            let record = records.entry(*index).or_insert(floor);
            if let Key::Xmss(key) = key {
                let first = ranges.first_leaf.unwrap_or(*key.0.leaves().start());
                record.leaf = record.leaf.max(u64::from(first));
            }
        }

        let signer = Self {
            keys,
            records,
            path: protection_path.clone(),
            disk: Box::new(durable::Os),
            _locks: locks,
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

    /// Whether the keys are of the fork that replaces BLS.
    #[must_use]
    pub fn is_xmss(&self) -> bool {
        self.keys.values().any(|key| matches!(key, Key::Xmss(_)))
    }

    /// `validator`'s signature over `root`, for a message that cannot slash: a PTC vote, a
    /// sync-committee message, proposer preferences. `None` when the
    /// key is not held, has no leaf left, or the record could not be written.
    pub fn sign(&mut self, validator: u64, root: &Bytes32) -> Option<Signature> {
        let before = *self.records.get(&validator)?;
        self.commit(validator, before, root)
    }

    /// `validator`'s signature over `root`, the payload of its block of `slot`: only behind
    /// the block the record says it signed last. That block commits to its payload, and is the
    /// only one of its slot, so there is one payload to sign for it. `None` when it is
    /// another slot's, or for [`Self::sign`]'s reasons.
    pub fn sign_payload(
        &mut self,
        validator: u64,
        slot: Slot,
        root: &Bytes32,
    ) -> Option<Signature> {
        let record = self.records.get(&validator)?;
        if record.block_slot != slot.0 {
            return None;
        }
        self.sign(validator, root)
    }

    /// `validator`'s RANDAO reveal for a block of `slot`: its BLS signature over `root`, or
    /// from the fork that replaces BLS the VRF proof of the slot, which is no signature
    /// and takes no leaf.
    pub fn reveal(
        &mut self,
        validator: u64,
        slot: Slot,
        root: &Bytes32,
    ) -> Option<(BlsSignature, Option<VrfProof>)> {
        if let Key::Xmss(key) = self.keys.get(&validator)? {
            let proof = VrfProof::try_from(key.1.proof(slot.0)?.to_vec()).ok()?;
            return Some(([0; 96], Some(proof)));
        }
        Some((self.sign(validator, root)?.bls, None))
    }

    /// `validator`'s signature over `root`, the block of `slot` — once per slot, and only
    /// upward. `None` when the record forbids it or could not be written.
    pub fn sign_block(&mut self, validator: u64, slot: Slot, root: &Bytes32) -> Option<Signature> {
        let record = self.records.get_mut(&validator)?;
        if slot.0 <= record.block_slot {
            return None;
        }
        let before = *record;
        record.block_slot = slot.0;
        self.commit(validator, before, root)
    }

    /// `validator`'s signature over `root`, an attestation with these epochs — one per
    /// target, and neither surrounding nor surrounded by an earlier one. `None` when the
    /// record forbids it or could not be written.
    pub fn sign_attestation(
        &mut self,
        validator: u64,
        source: Epoch,
        target: Epoch,
        root: &Bytes32,
    ) -> Option<Signature> {
        let record = self.records.get_mut(&validator)?;
        if target <= record.target_epoch || source < record.source_epoch {
            return None;
        }
        let before = *record;
        record.source_epoch = source;
        record.target_epoch = target;
        self.commit(validator, before, root)
    }

    /// Takes the leaf a leanXMSS signature needs, writes the record, and signs; on a
    /// failed write puts `validator`'s record back to `before` and signs nothing.
    fn commit(&mut self, validator: u64, before: Record, root: &Bytes32) -> Option<Signature> {
        let leaf = match self.keys.get(&validator)? {
            Key::Bls(_) => None,
            Key::Xmss(key) => {
                let record = self.records.get_mut(&validator)?;
                let leaf = u32::try_from(record.leaf).ok();
                let Some(leaf) = leaf.filter(|leaf| key.0.leaves().contains(leaf)) else {
                    tracing::error!(
                        validator,
                        "no unused leaf is left in the leanXMSS key; not signing"
                    );
                    self.records.insert(validator, before);
                    return None;
                };
                record.leaf += 1;
                Some(leaf)
            }
        };
        if self.records.get(&validator) != Some(&before)
            && let Err(error) = self.persist()
        {
            tracing::error!(%error, path = %self.path.display(), "slashing protection not written; not signing");
            self.records.insert(validator, before);
            return None;
        }
        match (self.keys.get(&validator)?, leaf) {
            (Key::Xmss(key), Some(leaf)) => Some(Signature {
                bls: [0; 96],
                xmss: Some(XmssSignature(Box::new(key.0.sign(&message(root), leaf)?))),
            }),
            (Key::Bls(key), _) => Some(Signature {
                bls: key.sign(root),
                xmss: None,
            }),
            (Key::Xmss(_), None) => None,
        }
    }

    /// Replaces the file with the records held. Not even a power cut takes them back when this
    /// returns, and nothing is signed before it does.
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
                "{index} {} {} {} {}\n",
                record.block_slot, record.source_epoch, record.target_epoch, record.leaf
            ));
        }
        let (disk, text) = (self.disk.as_ref(), text.as_bytes());
        durable::replace(disk, &self.path, text, Outlasts::PowerCut)
    }
}

fn malformed(path: &Path, reason: String) -> ConfigError {
    ConfigError::Malformed {
        path: path.to_path_buf(),
        reason,
    }
}

fn unreadable(path: &Path, error: std::io::Error) -> ConfigError {
    ConfigError::Unreadable {
        path: path.to_path_buf(),
        reason: error.to_string(),
    }
}

/// The file `path` links to, or `path` when it is no link. A record replaced through a link
/// would take the link's place, and who reads the file it linked to would find leaves unused
/// that have signed.
fn resolved(path: &Path) -> Result<PathBuf, ConfigError> {
    match path.canonicalize() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => {
            Ok(path.to_path_buf())
        }
        found => found.map_err(|error| unreadable(path, error)),
    }
}

/// The records in the file at `path`; none when there is no file.
fn read_records(path: &Path) -> Result<HashMap<u64, Record>, ConfigError> {
    let mut records = HashMap::new();
    match std::fs::read_to_string(path) {
        Ok(text) => {
            for line in text.lines() {
                let fields: Vec<u64> = line
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .map_err(|_| malformed(path, format!("not a record: {line}")))?;
                // The leaf is absent from a record written before leaves were kept.
                let (index, block_slot, source_epoch, target_epoch, leaf) = match fields[..] {
                    [index, block_slot, source_epoch, target_epoch] => {
                        (index, block_slot, source_epoch, target_epoch, 0)
                    }
                    [index, block_slot, source_epoch, target_epoch, leaf] => {
                        (index, block_slot, source_epoch, target_epoch, leaf)
                    }
                    _ => {
                        return Err(malformed(path, format!("not a record: {line}")));
                    }
                };
                records.insert(
                    index,
                    Record {
                        block_slot,
                        source_epoch,
                        target_epoch,
                        leaf,
                    },
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(unreadable(path, error)),
    }
    Ok(records)
}

/// "Submit deposit" (EIP-8530): what each seed pair of `keys_path` deposits `amount` Gwei
/// with, and the root the deposit contract is given with it. A deposit carries no
/// signature from this fork on: its `pubkey` is `XMSS_DEPOSIT_PREFIX` and the leanXMSS
/// key, its `signature` the VRF root and 56 zero bytes. Lines that are not seed pairs are
/// passed over.
///
/// The deposit is good only after the key's preregistration is in the state
/// (`validator_preregistrations`) with these withdrawal credentials and this root: the
/// preregistration, and the transaction that carries a deposit, are not made here.
///
/// # Errors
///
/// [`ConfigError`] when the file is unreadable or a pair gives no key over `leaves` and
/// `slots`.
pub fn deposit_data(
    keys_path: &Path,
    leaves: &RangeInclusive<u32>,
    slots: &RangeInclusive<u32>,
    withdrawal_credentials: Bytes32,
    amount: u64,
) -> Result<Vec<(DepositData, Bytes32)>, ConfigError> {
    let text = std::fs::read_to_string(keys_path).map_err(|error| ConfigError::Unreadable {
        path: keys_path.to_path_buf(),
        reason: error.to_string(),
    })?;
    let seed = |text: &str| {
        hex::decode(text.trim().trim_start_matches("0x"))
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    };
    let seeds: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(char::is_whitespace))
        .filter_map(|(xmss_seed, vrf_seed)| Some((seed(xmss_seed)?, seed(vrf_seed)?)))
        .collect();
    build(&seeds, leaves, slots)
        .into_iter()
        .enumerate()
        .map(|(number, built)| {
            let (key, tree) = built.ok_or_else(|| ConfigError::Malformed {
                path: keys_path.to_path_buf(),
                reason: format!("no key can be built from seed pair {}", number + 1),
            })?;
            let mut signature = [0u8; 96];
            signature[..40].copy_from_slice(&tree.root());
            let data = DepositData {
                pubkey: deposit_pubkey(&key.public_key()),
                withdrawal_credentials,
                amount,
                signature,
            };
            let root = verity_chain::beacon::helpers::root(&data);
            Ok((data, root))
        })
        .collect()
}

/// The key and the tree of each seed pair, built on every core: a key over 2^16 leaves and
/// a tree over 2^20 slots take seconds each.
fn build(
    seeds: &[([u8; 32], [u8; 32])],
    leaves: &RangeInclusive<u32>,
    slots: &RangeInclusive<u32>,
) -> Vec<Option<(xmss::SecretKey, vrf::Key)>> {
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let per_worker = seeds.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = seeds
            .chunks(per_worker)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|(xmss_seed, vrf_seed)| {
                            Some((
                                xmss::SecretKey::pruned(*xmss_seed, leaves.clone())?,
                                vrf::Key::pruned(*vrf_seed, slots.clone())?,
                            ))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap_or_default())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use verity_chain::beacon::helpers::Edit as _;
    use verity_crypto::lock::LockError;

    use super::*;

    fn signer(directory: &Path, records: &[(u64, Record)]) -> Signer {
        let key = || Key::Bls(SecretKey::from_bytes(&[7; 32]).expect("a valid scalar"));
        Signer {
            keys: records.iter().map(|(index, _)| (*index, key())).collect(),
            records: records.iter().copied().collect(),
            path: directory.join("protection"),
            disk: Box::new(durable::Os),
            _locks: Vec::new(),
        }
    }

    const START: Record = Record {
        block_slot: 100,
        source_epoch: 0,
        target_epoch: 3,
        leaf: 0,
    };
    const ROOT: Bytes32 = [9; 32];

    #[test]
    fn should_sign_one_block_per_slot_and_only_upward() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut signer = signer(directory.path(), &[(5, START)]);
        // The slot of first sight is never signed for.
        assert!(signer.sign_block(5, Slot(100), &ROOT).is_none());
        assert!(signer.sign_block(5, Slot(101), &ROOT).is_some());
        assert!(signer.sign_block(5, Slot(101), &ROOT).is_none());
        assert!(signer.sign_block(5, Slot(99), &ROOT).is_none());
        // A validator without a record signs nothing.
        assert!(signer.sign_block(6, Slot(200), &ROOT).is_none());
    }

    #[test]
    fn should_sign_one_attestation_per_target_and_never_a_surround() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut signer = signer(directory.path(), &[(5, START)]);
        // The epoch of first sight is never signed for.
        assert!(signer.sign_attestation(5, 2, 3, &ROOT).is_none());
        assert!(signer.sign_attestation(5, 3, 4, &ROOT).is_some());
        // A second vote for the target: a double vote.
        assert!(signer.sign_attestation(5, 3, 4, &ROOT).is_none());
        // An older source with a newer target would surround the vote just signed.
        assert!(signer.sign_attestation(5, 2, 6, &ROOT).is_none());
        assert!(signer.sign_attestation(5, 4, 5, &ROOT).is_some());
    }

    #[test]
    fn should_sign_each_leanxmss_message_at_a_new_leaf_and_stop_when_none_is_left() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key = xmss::SecretKey::pruned([1; 32], 4..=5).expect("a key over two leaves");
        let public = key.public_key();
        let tree = vrf::Key::pruned([2; 32], 0..=7).expect("a tree over eight slots");
        let root = tree.root();
        let mut signer = Signer {
            keys: HashMap::from([(5, Key::Xmss(Box::new((key, tree))))]),
            records: HashMap::from([(5, Record { leaf: 4, ..START })]),
            path: directory.path().join("protection"),
            disk: Box::new(durable::Os),
            _locks: Vec::new(),
        };

        // A reveal is the slot's VRF proof and takes no leaf.
        let (_, reveal) = signer.reveal(5, Slot(3), &ROOT).expect("a reveal");
        let reveal: Vec<[u8; 40]> = reveal.expect("a VRF proof").iter().copied().collect();
        let reveal: vrf::Proof = reveal.try_into().expect("33 nodes");
        assert!(vrf::verify(&root, 3, &reveal));
        assert!(signer.reveal(5, Slot(8), &ROOT).is_none());
        assert_eq!(signer.records[&5].leaf, 4);

        // Two leaves, two signatures, each verifying; the record is ahead of both.
        for leaf in [5, 6] {
            let signature = signer.sign(5, &ROOT).expect("a leaf is left");
            let xmss_signature = signature.xmss.expect("a leanXMSS signature");
            assert!(xmss::verify(
                &public,
                &message(&ROOT),
                xmss_signature.as_bytes()
            ));
            let text = std::fs::read_to_string(&signer.path).expect("record");
            assert_eq!(text, format!("5 100 0 3 {leaf}\n"));
        }
        assert!(signer.sign(5, &ROOT).is_none());
        // A refused block leaves the slot it was for unsigned in the record too.
        assert!(signer.sign_block(5, Slot(101), &ROOT).is_none());
        assert_eq!(signer.records[&5].block_slot, 100);
    }

    #[test]
    fn should_sign_a_payload_only_behind_the_block_signed_last() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut first = signer(directory.path(), &[(5, START)]);
        // Of first sight, and nothing was signed for it here; and of a slot without a block.
        assert!(first.sign_payload(5, Slot(101), &ROOT).is_none());
        assert!(first.sign_block(5, Slot(101), &ROOT).is_some());
        assert!(first.sign_payload(5, Slot(100), &ROOT).is_none());
        assert!(first.sign_payload(5, Slot(101), &ROOT).is_some());
        assert!(first.sign_block(5, Slot(103), &ROOT).is_some());
        assert!(first.sign_payload(5, Slot(101), &ROOT).is_none());
        assert!(first.sign_payload(6, Slot(103), &ROOT).is_none());
    }

    #[test]
    fn should_sign_for_a_slot_again_only_when_the_record_before_it_was_cut_short() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let record = directory.path().join("protection");
        let read = || std::fs::read_to_string(&record).expect("record");
        let mut stopped = signer(directory.path(), &[(5, START)]);
        stopped.persist().expect("written");
        // Stopped while the next record was being written: nothing was signed by it, and the
        // one before is whole.
        std::fs::write(directory.path().join("protection.tmp"), "5 10").expect("written");
        assert_eq!(read(), "5 100 0 3 0\n");
        assert!(stopped.sign_block(5, Slot(101), &ROOT).is_some());
        // Stopped after it: the slot is taken, whether or not the block got out.
        assert_eq!(read(), "5 101 0 3 0\n");
    }

    #[test]
    fn should_remember_across_a_restart_and_refuse_when_it_cannot_write() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut first = signer(directory.path(), &[(5, START)]);
        assert!(first.sign_block(5, Slot(140), &ROOT).is_some());
        assert!(first.sign_attestation(5, 3, 4, &ROOT).is_some());

        let text = std::fs::read_to_string(directory.path().join("protection")).expect("record");
        assert_eq!(text, "5 140 3 4 0\n");

        // A record that cannot be written hands out no key, and stays where it was.
        let mut lost = signer(&directory.path().join("missing"), &[(5, START)]);
        assert!(lost.sign_block(5, Slot(500), &ROOT).is_none());
        assert_eq!(lost.records[&5], START);
    }

    /// As a node starts, with keys the registry does not know.
    fn load(keys: &Path, record: &Path) -> Result<Signer, ConfigError> {
        let state = crate::beacon::chain::genesis(0, [0; 48]);
        Signer::load(keys, record, &state, Slot(1), &KeyRanges::default())
    }

    #[test]
    fn should_not_start_on_the_keys_or_the_record_of_a_node_that_runs() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let file = |name: &str| directory.path().join(name);
        std::fs::write(file("keys"), hex::encode([7; 32])).expect("keys");
        std::fs::write(file("copy"), hex::encode([7; 32])).expect("keys");
        std::os::unix::fs::symlink(file("record"), file("link")).expect("a link");
        let refused = |keys: &str, record: &str| {
            matches!(
                load(&file(keys), &file(record)),
                Err(ConfigError::Locked(LockError::InUse { .. }))
            )
        };

        let first = load(&file("keys"), &file("record")).expect("the first");
        assert!(refused("keys", "record"));
        assert!(refused("keys", "another"));
        assert!(refused("copy", "record"));
        assert!(refused("copy", "link"));

        drop(first);
        load(&file("keys"), &file("record")).expect("the first is gone");
    }

    /// What `work` logs.
    fn logged(work: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("one thread").write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, work);
        let bytes = log.0.lock().expect("one thread").clone();
        String::from_utf8(bytes).expect("text")
    }

    #[test]
    fn should_warn_at_the_start_when_the_record_does_not_know_a_one_time_key() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let file = |name: &str| directory.path().join(name);
        let seeds = format!("{} {}", hex::encode([1; 32]), hex::encode([2; 32]));
        std::fs::write(file("keys"), seeds).expect("keys");
        let key = xmss::SecretKey::pruned([1; 32], 0..=7).expect("a key");
        let tree = vrf::Key::pruned([2; 32], 0..=7).expect("a tree");
        let mut state = crate::beacon::chain::genesis(0, deposit_pubkey(&key.public_key()));
        state
            .validators
            .edit(|validators| validators[0].vrf_root = tree.root());
        let warned = |record: &str, first_leaf: Option<u32>| {
            let ranges = KeyRanges {
                xmss_leaves: Some(0..=7),
                vrf_slots: Some(0..=7),
                first_leaf,
            };
            let log = logged(|| {
                let loaded = Signer::load(&file("keys"), &file(record), &state, Slot(1), &ranges);
                assert_eq!(loaded.expect("it starts").indices(), [0]);
            });
            let path = file(record).display().to_string();
            let about = |line: &&str| line.contains("WARN") && line.contains(&path);
            log.lines().filter(about).count()
        };

        assert_eq!(warned("record", None), 1);
        assert_eq!(warned("record", None), 0, "there is a record now");
        // Of another validator, and one that was emptied.
        std::fs::write(file("other"), "5 140 3 4 9\n").expect("a record");
        assert_eq!(warned("other", None), 1);
        std::fs::write(file("empty"), "").expect("a record");
        assert_eq!(warned("empty", None), 1);
        // The operator has said where the keys stand.
        assert_eq!(warned("moved", Some(4)), 0);
    }

    #[test]
    fn should_replace_the_record_a_link_leads_to_and_not_the_link() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let file = |name: &str| directory.path().join(name);
        std::fs::write(file("keys"), "").expect("keys");
        std::fs::write(file("record"), "5 140 3 4\n").expect("a record");
        std::os::unix::fs::symlink(file("record"), file("link")).expect("a link");

        load(&file("keys"), &file("link")).expect("it starts");
        assert!(file("link").is_symlink());
        let text = std::fs::read_to_string(file("record")).expect("a record");
        assert_eq!(text, "5 140 3 4 0\n");

        // One that leads nowhere has lost its record.
        std::fs::remove_file(file("record")).expect("there");
        assert!(load(&file("keys"), &file("link")).is_err());
    }

    /// A file system that loses the power after so many steps, or refuses one of them. What
    /// was not synced is lost then: the bytes of a file, and a name that was given to one.
    #[derive(Debug, Clone, Default)]
    struct FaultyDisk(Arc<Mutex<Faulty>>);

    #[derive(Debug, Default)]
    struct Faulty {
        steps: usize,
        /// Nothing is done from this step on.
        power_goes_at: Option<usize>,
        /// This step is refused, and the ones behind it are not.
        refuses: Option<usize>,
        /// What is in the files, and whether it is on the disk.
        files: Vec<(Vec<u8>, bool)>,
        names: HashMap<PathBuf, usize>,
        names_on_disk: HashMap<PathBuf, usize>,
    }

    impl FaultyDisk {
        fn step(&self, work: impl FnOnce(&mut Faulty)) -> std::io::Result<()> {
            let mut disk = self.0.lock().expect("one thread");
            disk.steps += 1;
            let gone = disk.power_goes_at.is_some_and(|step| disk.steps >= step);
            if gone || disk.refuses == Some(disk.steps) {
                return Err(std::io::Error::other("injected"));
            }
            work(&mut disk);
            Ok(())
        }

        /// What a file holds once the power is back. Of bytes that were not synced half are.
        fn after_the_cut(&self, path: &Path) -> Option<Vec<u8>> {
            let disk = self.0.lock().expect("one thread");
            let (bytes, synced) = &disk.files[*disk.names_on_disk.get(path)?];
            let length = if *synced {
                bytes.len()
            } else {
                bytes.len() / 2
            };
            Some(bytes[..length].to_vec())
        }
    }

    impl Disk for FaultyDisk {
        fn write(&self, file: &Path, bytes: &[u8]) -> std::io::Result<()> {
            self.step(|disk| {
                disk.files.push((bytes.to_vec(), false));
                disk.names.insert(file.to_owned(), disk.files.len() - 1);
            })
        }
        fn sync(&self, path: &Path) -> std::io::Result<()> {
            self.step(|disk| match disk.names.get(path) {
                Some(file) => disk.files[*file].1 = true,
                // A directory.
                None => disk.names_on_disk = disk.names.clone(),
            })
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            self.step(|disk| {
                let file = disk.names.remove(from).expect("it was written");
                disk.names.insert(to.to_owned(), file);
            })
        }
    }

    /// The signatures a node has given out, whatever became of it after.
    #[derive(Default)]
    struct GivenOut {
        leaves: Vec<u32>,
        blocks: Vec<u64>,
        targets: Vec<u64>,
    }

    impl GivenOut {
        /// Signs what the proposer and attester of two slots signs, as far as `signer` does.
        fn by(&mut self, signer: &mut Signer, key: &xmss::SecretKey) {
            let mut given = |signature: Option<Signature>, root: &Bytes32| {
                let signature = signature?.xmss?;
                // The leaf is not in the signature: it is the one whose signature this is.
                let leaf = key.leaves().find(|leaf| {
                    key.sign(&message(root), *leaf).as_ref() == Some(signature.as_bytes())
                });
                self.leaves.push(leaf.expect("one of the key's"));
                Some(())
            };
            for slot in [101, 102] {
                // Another block each time: a node that starts again builds another.
                let root = [self.blocks.len() as u8 + 1; 32];
                if given(signer.sign_block(5, Slot(slot), &root), &root).is_some() {
                    self.blocks.push(slot);
                }
                given(signer.sign_payload(5, Slot(slot), &ROOT), &ROOT);
            }
            for target in [4, 5] {
                if given(signer.sign_attestation(5, 3, target, &ROOT), &ROOT).is_some() {
                    self.targets.push(target);
                }
            }
            given(signer.sign(5, &ROOT), &ROOT);
        }

        fn assert_nothing_twice(&self, when: &str) {
            for (what, mut given) in [
                (
                    "leaf",
                    self.leaves.iter().map(|leaf| u64::from(*leaf)).collect(),
                ),
                ("block", self.blocks.clone()),
                ("target", self.targets.clone()),
            ] {
                let all: Vec<u64> = core::mem::take(&mut given);
                let mut once = all.clone();
                once.sort_unstable();
                once.dedup();
                assert_eq!(once.len(), all.len(), "{when}: a {what} twice in {all:?}");
            }
        }
    }

    /// A node with one leanXMSS key that finds `records` at its start, and what it writes to.
    fn xmss_signer(records: HashMap<u64, Record>, disk: &FaultyDisk) -> (Signer, xmss::SecretKey) {
        let key = || xmss::SecretKey::pruned([1; 32], 0..=15).expect("a key");
        let tree = vrf::Key::pruned([2; 32], 0..=7).expect("a tree");
        let signer = Signer {
            keys: HashMap::from([(5, Key::Xmss(Box::new((key(), tree))))]),
            records,
            path: PathBuf::from("keys/protection"),
            disk: Box::new(disk.clone()),
            _locks: Vec::new(),
        };
        // As loading the keys does.
        signer.persist().ok();
        (signer, key())
    }

    /// Steps of writing one record.
    const RECORD: usize = 4;
    /// Records written by a run of [`GivenOut::by`] and the start before it.
    const RECORDS: usize = 8;

    #[test]
    fn should_sign_nothing_twice_wherever_the_power_goes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        // Past the first record: before it there is no signature, and no record either.
        for step in RECORD + 1..=RECORD * RECORDS + 1 {
            let mut given_out = GivenOut::default();
            let disk = FaultyDisk::default();
            disk.0.lock().expect("one thread").power_goes_at = Some(step);
            let (mut signer, key) = xmss_signer(HashMap::from([(5, START)]), &disk);
            given_out.by(&mut signer, &key);

            let path = directory.path().join("protection");
            let kept = disk.after_the_cut(Path::new("keys/protection"));
            std::fs::write(&path, kept.expect("a record")).expect("written");
            let records = read_records(&path).expect("a whole record");
            let before = given_out.leaves.len();
            let (mut signer, key) = xmss_signer(records, &FaultyDisk::default());
            given_out.by(&mut signer, &key);
            given_out.assert_nothing_twice(&format!("the power went at step {step}"));
            assert!(given_out.leaves.len() > before, "it signs again");
        }
    }

    #[test]
    fn should_sign_nothing_twice_and_nothing_unrecorded_whichever_step_fails() {
        for step in RECORD + 1..=RECORD * RECORDS {
            let mut given_out = GivenOut::default();
            let disk = FaultyDisk::default();
            disk.0.lock().expect("one thread").refuses = Some(step);
            let (mut signer, key) = xmss_signer(HashMap::from([(5, START)]), &disk);
            given_out.by(&mut signer, &key);
            // Once more, as the next duties would.
            given_out.by(&mut signer, &key);
            given_out.assert_nothing_twice(&format!("step {step} failed"));
            // Every signature given out is behind what the disk has for good.
            let kept = disk.after_the_cut(Path::new("keys/protection"));
            let kept = String::from_utf8(kept.expect("a record")).expect("text");
            let next_leaf: u32 = kept
                .trim()
                .rsplit(' ')
                .next()
                .expect("a leaf")
                .parse()
                .expect("a number");
            assert!(given_out.leaves.iter().all(|leaf| *leaf < next_leaf));
        }
    }
}
