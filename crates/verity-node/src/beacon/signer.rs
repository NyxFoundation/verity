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
//! In Izar (EIP-8530) a line is two seeds instead, the leanXMSS seed and the VRF seed: the
//! validator's key and the tree its RANDAO reveals open (`docs/design/izar.md`). Both are
//! built over a range — of leaves, of slots — that is the network's and that the public
//! key and the VRF root depend on, so the operator names both ranges ([`KeyRanges`]).
//!
//! Or the path is a directory of ERC-8519 keystores ([`super::keystore`]), as the key
//! tool of the devnets lays them out: `<name>/voting-keystore.json` — or `<name>.json` —
//! with the password in a file `<name>` of a second directory ([`Keystores`]). A keystore
//! says its own ranges; the operator's, when given, must be the same. Beside a keystore
//! may lie its caches, `.xmsscache` and `.vrfcache` in place of `.json`: the nodes of one
//! level of each tree, which spare the start the hashing of every leaf and slot. A cache
//! is only a hint — what is built from it must be the key the keystore names, and one
//! that is not read is replaced by building from the seed. A cache is written where none
//! lies.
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

use core::ops::RangeInclusive;

use verity_crypto::bls::SecretKey;
use verity_crypto::{vrf, xmss};
use verity_types::beacon::xmss::deposit_pubkey;
use verity_types::beacon::{BeaconState, BlsSignature, Epoch, VrfProof, XmssSignature};
use verity_types::{Bytes32, Slot};

use super::keystore;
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

/// What Izar's keys are built over.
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

/// What a directory of keystores is opened with.
#[derive(Debug, Clone, Default)]
pub struct Keystores {
    /// The directory holding each keystore's password, in a file named as the keystore.
    pub secrets: Option<PathBuf>,
    /// The network's `DEPOSIT_CHAIN_ID`: a keystore of another network is refused.
    pub chain_id: Option<u64>,
}

/// What one validator signs with.
#[derive(Debug)]
enum Key {
    Bls(SecretKey),
    /// `[New in Izar:EIP8530]` The leanXMSS key and the VRF tree.
    Xmss(Box<(xmss::SecretKey, vrf::Key)>),
}

/// A signature in the scheme of the validator's key, as the two fields a signed container
/// holds it in: one is the signature, the other absent or zero.
#[derive(Debug, Clone)]
pub struct Signature {
    /// The BLS signature; all zero in Izar.
    pub bls: BlsSignature,
    /// `[New in Izar:EIP8530]` The leanXMSS signature.
    pub xmss: Option<XmssSignature>,
}

/// The validators this node signs for.
#[derive(Debug)]
pub struct Signer {
    keys: HashMap<u64, Key>,
    records: HashMap<u64, Record>,
    path: PathBuf,
}

impl Signer {
    /// Loads the keys in `keys_path`, binds each to its index in `state`, and opens the
    /// slashing-protection record at `protection_path`. `current_slot` is where a validator
    /// the record has never seen starts. `ranges` are what a line of two seeds is built
    /// over. A `keys_path` that is a directory holds keystores, opened with `keystores`.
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
        ranges: &KeyRanges,
        keystores: &Keystores,
    ) -> Result<Self, ConfigError> {
        let malformed = |path: &Path, reason: String| ConfigError::Malformed {
            path: path.to_path_buf(),
            reason,
        };
        let unreadable = |path: &Path, error: std::io::Error| ConfigError::Unreadable {
            path: path.to_path_buf(),
            reason: error.to_string(),
        };

        let mut keys = HashMap::new();
        let mut seeds = Vec::new();
        // [New in Izar:EIP8530] A directory of ERC-8519 keystores.
        let text = if keys_path.is_dir() {
            let files = keystore_files(keys_path, keystores.secrets.as_deref())
                .map_err(|reason| malformed(keys_path, reason))?;
            let Some(chain_id) = keystores.chain_id else {
                return Err(malformed(
                    keys_path,
                    "keystores are of one network, and the network's configuration names no \
                     DEPOSIT_CHAIN_ID"
                        .to_string(),
                ));
            };
            tracing::info!(count = files.len(), "opening the keystores");
            for (file, built) in files.iter().zip(open_keystores(&files, chain_id, ranges)) {
                let (key, tree) = built.map_err(|reason| malformed(&file.keystore, reason))?;
                let public = deposit_pubkey(&key.public_key());
                match state
                    .validators
                    .iter()
                    .position(|validator| validator.pubkey == public)
                {
                    // The keystore's root is its tree's; the registry's must be it too.
                    Some(index) if state.validators[index].vrf_root != tree.root() => {
                        return Err(malformed(
                            &file.keystore,
                            format!(
                                "the VRF root of the keystore is not the one validator \
                                 {index} registered"
                            ),
                        ));
                    }
                    Some(index) => {
                        keys.insert(index as u64, Key::Xmss(Box::new((key, tree))));
                    }
                    None => tracing::warn!(
                        keystore = %file.keystore.display(),
                        "a keystore's leanXMSS key is not in the validator registry; unused"
                    ),
                }
            }
            String::new()
        } else {
            std::fs::read_to_string(keys_path).map_err(|error| unreadable(keys_path, error))?
        };
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // [New in Izar:EIP8530] Two seeds: a leanXMSS key and a VRF tree.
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

        let mut records = HashMap::new();
        match std::fs::read_to_string(protection_path) {
            Ok(text) => {
                for line in text.lines() {
                    let fields: Vec<u64> = line
                        .split_whitespace()
                        .map(str::parse)
                        .collect::<Result<_, _>>()
                        .map_err(|_| malformed(protection_path, format!("not a record: {line}")))?;
                    // The leaf is absent from a record written before leaves were kept.
                    let (index, block_slot, source_epoch, target_epoch, leaf) = match fields[..] {
                        [index, block_slot, source_epoch, target_epoch] => {
                            (index, block_slot, source_epoch, target_epoch, 0)
                        }
                        [index, block_slot, source_epoch, target_epoch, leaf] => {
                            (index, block_slot, source_epoch, target_epoch, leaf)
                        }
                        _ => {
                            return Err(malformed(
                                protection_path,
                                format!("not a record: {line}"),
                            ));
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
            Err(error) => return Err(unreadable(protection_path, error)),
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

    /// `validator`'s signature over `root`, for a message that cannot slash: a PTC vote, a
    /// sync-committee message, a payload envelope, proposer preferences. `None` when the
    /// key is not held, has no leaf left, or the record could not be written.
    pub fn sign(&mut self, validator: u64, root: &Bytes32) -> Option<Signature> {
        let before = *self.records.get(&validator)?;
        self.commit(validator, before, root)
    }

    /// `validator`'s RANDAO reveal for a block of `slot`: its BLS signature over `root`,
    /// or in Izar the VRF proof of the slot, which is no signature and takes no leaf.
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
            (Key::Xmss(key), Some(leaf)) => {
                // `compute_signing_root` in Izar: the root, padded to the 40 bytes signed.
                let mut message = [0u8; 40];
                message[..32].copy_from_slice(root);
                Some(Signature {
                    bls: [0; 96],
                    xmss: Some(XmssSignature(Box::new(key.0.sign(&message, leaf)?))),
                })
            }
            (Key::Bls(key), _) => Some(Signature {
                bls: key.sign(root),
                xmss: None,
            }),
            (Key::Xmss(_), None) => None,
        }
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
                "{index} {} {} {} {}\n",
                record.block_slot, record.source_epoch, record.target_epoch, record.leaf
            ));
        }
        let temporary = self.path.with_extension("tmp");
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, &self.path)
    }
}

/// A keystore of a directory, and where its password is.
#[derive(Debug)]
struct KeystoreFile {
    keystore: PathBuf,
    password: PathBuf,
}

/// The keystores of `directory`, in the order of their names: `<name>.json`, or the one
/// `.json` file of a directory `<name>`, each with the password file `<name>` — or
/// `<name>.txt` — of `secrets`.
fn keystore_files(directory: &Path, secrets: Option<&Path>) -> Result<Vec<KeystoreFile>, String> {
    let Some(secrets) = secrets else {
        return Err(
            "a directory of keystores needs the directory of their passwords: \
             --validator-secrets"
                .to_string(),
        );
    };
    let is_keystore = |path: &Path| {
        path.extension()
            .is_some_and(|extension| extension == "json")
    };
    let listed = |path: &Path| -> Result<Vec<PathBuf>, String> {
        let mut entries = std::fs::read_dir(path)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(|error| format!("cannot list {}: {error}", path.display()))?;
        entries.sort();
        Ok(entries)
    };
    let mut files = Vec::new();
    for entry in listed(directory)? {
        let keystore = if entry.is_dir() {
            let mut inside = listed(&entry)?;
            inside.retain(|path| is_keystore(path));
            match inside.len() {
                0 => continue,
                1 => inside.remove(0),
                _ => return Err(format!("{} holds more than one keystore", entry.display())),
            }
        } else if is_keystore(&entry) {
            entry.clone()
        } else {
            continue;
        };
        let name = if entry.is_dir() {
            entry.file_name()
        } else {
            entry.file_stem()
        };
        let Some(name) = name else { continue };
        let password = [secrets.join(name), secrets.join(name).with_extension("txt")]
            .into_iter()
            .find(|path| path.is_file())
            .ok_or_else(|| {
                format!(
                    "no password for {} in {}",
                    keystore.display(),
                    secrets.display()
                )
            })?;
        files.push(KeystoreFile { keystore, password });
    }
    if files.is_empty() {
        return Err("the directory holds no keystore".to_string());
    }
    Ok(files)
}

/// The key and the tree of each keystore, opened and built on every core: a password
/// alone takes a second to verify.
fn open_keystores(
    files: &[KeystoreFile],
    chain_id: u64,
    ranges: &KeyRanges,
) -> Vec<Result<(xmss::SecretKey, vrf::Key), String>> {
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let per_worker = files.len().div_ceil(workers).max(1);
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(per_worker)
            .map(|chunk| {
                let worker = scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|file| open_keystore(file, chain_id, ranges))
                        .collect::<Vec<_>>()
                });
                (chunk.len(), worker)
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|(count, worker)| {
                // A worker that did not return: its keystores are refused, not left out.
                worker.join().unwrap_or_else(|_| {
                    (0..count)
                        .map(|_| Err("it could not be opened".to_string()))
                        .collect()
                })
            })
            .collect()
    })
}

/// Opens one keystore as ERC-8519's "Loading" has a signer do, and builds its key and its
/// tree — from the caches beside it when they are the trees the keystore names, from the
/// seeds otherwise.
fn open_keystore(
    file: &KeystoreFile,
    chain_id: u64,
    ranges: &KeyRanges,
) -> Result<(xmss::SecretKey, vrf::Key), String> {
    let text = std::fs::read_to_string(&file.keystore).map_err(|error| error.to_string())?;
    let password = std::fs::read_to_string(&file.password)
        .map_err(|error| format!("its password {}: {error}", file.password.display()))?;
    // Naming a range is what asks for pruned keys: the ranges of a development network.
    let pruning = ranges.xmss_leaves.is_some() || ranges.vrf_slots.is_some();
    let opened = keystore::open(
        &text,
        password.trim_end_matches(['\r', '\n']),
        chain_id,
        pruning,
    )?;
    for (named, log_lifetime, flag) in [
        (
            &ranges.xmss_leaves,
            opened.xmss_log_lifetime,
            "--xmss-leaves",
        ),
        (&ranges.vrf_slots, opened.vrf_log_lifetime, "--vrf-slots"),
    ] {
        if let Some(named) = named
            && xmss::log_lifetime(named) != Some(log_lifetime)
        {
            return Err(format!(
                "its range is 0:{}, which is not {flag}",
                (1u64 << log_lifetime) - 1
            ));
        }
    }

    let cache = file.keystore.with_extension("xmsscache");
    let key = read_cache(
        &cache,
        opened.xmss_log_lifetime,
        xmss::CACHE_LEVEL,
        xmss::NODE_LENGTH,
    )
    .and_then(|nodes| {
        let key = xmss::SecretKey::from_cache(opened.xmss_seed, &opened.pubkey, &nodes);
        if key.is_none() {
            tracing::warn!(cache = %cache.display(), "not the cache of the keystore's key; building the key");
        }
        key
    });
    let key = match key {
        Some(key) => key,
        None => {
            let key = xmss::SecretKey::from_seed(opened.xmss_seed, opened.xmss_log_lifetime)
                .ok_or("no leanXMSS key can be built over its leaves")?;
            // The public parameter and the root, both: a seed of another key, or of
            // another range, gives another.
            if key.public_key() != opened.pubkey {
                return Err("its pubkey is not the leanXMSS key of its seed".to_string());
            }
            write_cache(&cache, xmss::CACHE_LEVEL, &key.cache());
            key
        }
    };

    let cache = file.keystore.with_extension("vrfcache");
    let level = vrf::cache_level(opened.vrf_log_lifetime);
    let tree = read_cache(&cache, opened.vrf_log_lifetime, level, vrf::NODE_LENGTH).and_then(
        |nodes| {
            let tree = vrf::Key::from_cache(opened.vrf_seed, &opened.vrf_root, &nodes);
            if tree.is_none() {
                tracing::warn!(cache = %cache.display(), "not the cache of the keystore's VRF tree; building the tree");
            }
            tree
        },
    );
    let tree = match tree {
        Some(tree) => tree,
        None => {
            let last = u32::try_from((1u64 << opened.vrf_log_lifetime) - 1)
                .map_err(|_| "no VRF tree can be built over its slots")?;
            let tree = vrf::Key::pruned(opened.vrf_seed, 0..=last)
                .ok_or("no VRF tree can be built over its slots")?;
            if tree.root() != opened.vrf_root {
                return Err("its vrf_root is not the root of its seed's VRF tree".to_string());
            }
            write_cache(&cache, level, &tree.cache());
            tree
        }
    };
    Ok((key, tree))
}

/// The nodes of the cache at `path`, when there is one and its header is that of the
/// keystore's tree. A cache that is refused is said so: the start is then minutes longer.
fn read_cache(path: &Path, log_lifetime: u32, level: u32, node: usize) -> Option<Vec<u8>> {
    let file = std::fs::read(path).ok()?;
    match keystore::cache_nodes(&file, log_lifetime, level, node) {
        Ok(nodes) => Some(nodes.to_vec()),
        Err(reason) => {
            tracing::warn!(cache = %path.display(), %reason, "a cache is not read; building from the seed");
            None
        }
    }
}

/// Writes the cache of a tree built from its seed where no file lies, so that the next
/// start reads it. A cache that was refused is another tool's, and is left as it is.
fn write_cache(path: &Path, level: u32, nodes: &[u8]) {
    if path.exists() {
        return;
    }
    if let Err(error) = std::fs::write(path, keystore::cache_file(level, nodes)) {
        tracing::warn!(cache = %path.display(), %error, "a cache could not be written");
    }
}

/// The key and the tree of each seed pair, built on every core: each takes seconds.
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
    use super::*;

    fn signer(directory: &Path, records: &[(u64, Record)]) -> Signer {
        let key = || Key::Bls(SecretKey::from_bytes(&[7; 32]).expect("a valid scalar"));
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

    /// The pruned validator of ERC-8519 as the key tool lays a keystore out: four leaves,
    /// eight slots, chain 12345.
    fn keystore_directory(caches: bool) -> (tempfile::TempDir, KeyRanges) {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key = directory.path().join("keys/0xe286");
        std::fs::create_dir_all(&key).expect("keys");
        std::fs::create_dir_all(directory.path().join("secrets")).expect("secrets");
        std::fs::write(key.join("voting-keystore.json"), keystore::tests::pruned())
            .expect("keystore");
        std::fs::write(
            directory.path().join("secrets/0xe286"),
            format!("{}\n", keystore::tests::PASSWORD),
        )
        .expect("password");
        if caches {
            std::fs::write(key.join("voting-keystore.xmsscache"), xmss_cache()).expect("cache");
            std::fs::write(key.join("voting-keystore.vrfcache"), vrf_cache()).expect("cache");
        }
        let ranges = KeyRanges {
            xmss_leaves: Some(0..=3),
            vrf_slots: Some(0..=7),
            first_leaf: None,
        };
        (directory, ranges)
    }

    /// "Pruned cache test vectors" of ERC-8519.
    fn xmss_cache() -> Vec<u8> {
        hex::decode("010d0000000003000000de475bc0e98c313618e30e17cb34f32e5701ae3e").expect("hex")
    }

    fn vrf_cache() -> Vec<u8> {
        hex::decode(
            "010200000000070000001260209ae35a612583aae5a9c8e70c6b928980ccab93c138cc6250df03b00d54\
             f36f5e877f89ddc69c022e58f5ea471f40b8419894546f44f43ff52a889a27db4ed738c88643c3ff\
             125b3fbd5aa4bab5",
        )
        .expect("hex")
    }

    fn files(directory: &Path) -> Vec<KeystoreFile> {
        keystore_files(&directory.join("keys"), Some(&directory.join("secrets")))
            .expect("one keystore and its password")
    }

    const PRUNED_PUBKEY: &str =
        "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54";
    const PRUNED_VRF_ROOT: &str =
        "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654";

    #[test]
    fn should_open_a_keystore_from_its_caches_and_sign_with_it() {
        let (directory, ranges) = keystore_directory(true);
        let files = files(directory.path());
        assert_eq!(files.len(), 1);

        let (key, tree) = open_keystore(&files[0], 12345, &ranges).expect("the keystore");

        assert_eq!(hex::encode(key.public_key()), PRUNED_PUBKEY);
        assert_eq!(hex::encode(tree.root()), PRUNED_VRF_ROOT);
        assert_eq!(key.leaves(), 0..=3);
        let signature = key.sign(&[9; 40], 3).expect("a leaf of the range");
        assert!(xmss::verify(&key.public_key(), &[9; 40], &signature));
        let reveal = tree.proof(7).expect("a slot of the range");
        assert!(vrf::verify(&tree.root(), 7, &reveal));
    }

    #[test]
    fn should_build_a_keystore_s_key_from_its_seed_and_write_the_caches() {
        let (directory, ranges) = keystore_directory(false);
        let files = files(directory.path());

        let (key, tree) = open_keystore(&files[0], 12345, &ranges).expect("the keystore");

        assert_eq!(hex::encode(key.public_key()), PRUNED_PUBKEY);
        assert_eq!(hex::encode(tree.root()), PRUNED_VRF_ROOT);
        // What was written is the cache the standard gives for this key, byte for byte.
        let written = |extension: &str| {
            std::fs::read(files[0].keystore.with_extension(extension)).expect("a cache")
        };
        assert_eq!(written("xmsscache"), xmss_cache());
        assert_eq!(written("vrfcache"), vrf_cache());
    }

    #[test]
    fn should_build_from_the_seed_when_a_cache_is_not_the_key_s_and_leave_it() {
        let (directory, ranges) = keystore_directory(true);
        let files = files(directory.path());
        // A cache of a level that is not read, and one whose node is another tree's.
        let mut level_ten = xmss_cache();
        level_ten[1] = 10;
        let mut forged = vrf_cache();
        forged[20] ^= 1;
        let xmss_path = files[0].keystore.with_extension("xmsscache");
        let vrf_path = files[0].keystore.with_extension("vrfcache");
        std::fs::write(&xmss_path, &level_ten).expect("cache");
        std::fs::write(&vrf_path, &forged).expect("cache");

        let (key, tree) = open_keystore(&files[0], 12345, &ranges).expect("the keystore");

        assert_eq!(hex::encode(key.public_key()), PRUNED_PUBKEY);
        assert_eq!(hex::encode(tree.root()), PRUNED_VRF_ROOT);
        assert_eq!(std::fs::read(&xmss_path).expect("cache"), level_ten);
        assert_eq!(std::fs::read(&vrf_path).expect("cache"), forged);
    }

    #[test]
    fn should_refuse_a_keystore_of_other_ranges_or_of_another_network() {
        let (directory, ranges) = keystore_directory(true);
        let files = files(directory.path());
        let refused = |chain_id: u64, ranges: &KeyRanges| {
            open_keystore(&files[0], chain_id, ranges).expect_err("a refused keystore")
        };

        // Pruned, and no range was named: pruning was not asked for.
        assert!(refused(12345, &KeyRanges::default()).contains("pruned"));
        let other_leaves = KeyRanges {
            xmss_leaves: Some(0..=7),
            ..ranges.clone()
        };
        assert!(refused(12345, &other_leaves).contains("--xmss-leaves"));
        let other_slots = KeyRanges {
            vrf_slots: Some(0..=3),
            ..ranges.clone()
        };
        assert!(refused(12345, &other_slots).contains("--vrf-slots"));
        assert!(refused(1, &ranges).contains("DEPOSIT_CHAIN_ID"));
    }

    #[test]
    fn should_need_a_password_for_every_keystore_of_a_directory() {
        let (directory, _) = keystore_directory(true);
        let keys = directory.path().join("keys");

        let none = keystore_files(&keys, None).expect_err("no secrets directory");
        assert!(none.contains("--validator-secrets"), "{none}");
        std::fs::remove_file(directory.path().join("secrets/0xe286")).expect("password");
        let missing = keystore_files(&keys, Some(&directory.path().join("secrets")))
            .expect_err("no password");
        assert!(missing.contains("no password"), "{missing}");
        // A keystore beside the directory form, with its password as `<name>.txt`.
        std::fs::rename(
            keys.join("0xe286/voting-keystore.json"),
            keys.join("flat.json"),
        )
        .expect("keystore");
        std::fs::write(directory.path().join("secrets/flat.txt"), "password").expect("password");
        let flat = keystore_files(&keys, Some(&directory.path().join("secrets")))
            .expect("the flat keystore");
        assert_eq!(flat.len(), 1);
        assert!(flat[0].keystore.ends_with("flat.json"));
    }

    #[test]
    fn should_sign_each_leanxmss_message_at_a_new_leaf_and_stop_when_none_is_left() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let key = xmss::SecretKey::pruned([1; 32], 0..=7).expect("a key over eight leaves");
        let public = key.public_key();
        let tree = vrf::Key::pruned([2; 32], 0..=7).expect("a tree over eight slots");
        let root = tree.root();
        let mut signer = Signer {
            keys: HashMap::from([(5, Key::Xmss(Box::new((key, tree))))]),
            records: HashMap::from([(5, Record { leaf: 6, ..START })]),
            path: directory.path().join("protection"),
        };

        // A reveal is the slot's VRF proof and takes no leaf.
        let (_, reveal) = signer.reveal(5, Slot(3), &ROOT).expect("a reveal");
        let reveal: Vec<[u8; 40]> = reveal.expect("a VRF proof").iter().copied().collect();
        let reveal: vrf::Proof = reveal.try_into().expect("33 nodes");
        assert!(vrf::verify(&root, 3, &reveal));
        assert!(signer.reveal(5, Slot(8), &ROOT).is_none());
        assert_eq!(signer.records[&5].leaf, 6);

        // Two leaves, two signatures, each verifying; the record is ahead of both.
        let mut message = [0u8; 40];
        message[..32].copy_from_slice(&ROOT);
        for leaf in [7, 8] {
            let signature = signer.sign(5, &ROOT).expect("a leaf is left");
            let xmss_signature = signature.xmss.expect("a leanXMSS signature");
            assert!(xmss::verify(&public, &message, xmss_signature.as_bytes()));
            let text = std::fs::read_to_string(&signer.path).expect("record");
            assert_eq!(text, format!("5 100 0 3 {leaf}\n"));
        }
        assert!(signer.sign(5, &ROOT).is_none());
        // A refused block leaves the slot it was for unsigned in the record too.
        assert!(signer.sign_block(5, Slot(101), &ROOT).is_none());
        assert_eq!(signer.records[&5].block_slot, 100);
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
}
