//! The keystore a validator's Izar keys are kept in: ERC-8519 version 5, holding the
//! account seed of ERC-8517.
//!
//! Transcribed from `ERCS/erc-8519.md` at `ethereum/ERCs@6604c3ba` and
//! `ERCS/erc-8517.md` at `ethereum/ERCs@7bfb4399`, the revisions the devnet names
//! (`docs/design/izar.md`). A keystore is an ERC-2335 one with a 64-byte decryption key,
//! AES-256 in counter mode, and a checksum that also covers what the file says in clear:
//! the public key, the VRF root, the network, the role and the two lifetimes.
//!
//! This module opens a keystore and reads the header of a cache; building the key and
//! the tree, from the seeds or from a cache, is [`super::signer`]'s. A mnemonic is never
//! seen here: the tool that wrote the keystore walked ERC-8517's path, and what is
//! encrypted is the account seed at its end.

use aes::cipher::{KeyIvInit as _, StreamCipher as _};
use hmac::{Hmac, Mac as _};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};
use unicode_normalization::UnicodeNormalization as _;

/// `version`.
const VERSION: u64 = 5;
/// `scheme`, for both roles.
const SCHEME: &str = "leanxmss";
/// `ROLE_VALIDATOR`: the only role this node signs for.
const ROLE_VALIDATOR: u64 = 0;
/// `ROLE_BUILDER`.
const ROLE_BUILDER: u64 = 1;
/// `HARDENED_OFFSET`: what every index of a path, and a `chain_id`, stays below.
const HARDENED_OFFSET: u64 = 1 << 31;
/// `PQ_PURPOSE` and `COIN_TYPE`: what a path starts with.
const PATH_PREFIX: [u64; 2] = [5326, 3600];
/// `XMSS_SEED_INFO`.
const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
/// `VRF_SEED_INFO`.
const VRF_SEED_INFO: &[u8] = b"VRF key";
/// The lifetime of a tree nothing was pruned from, and of a field the file leaves out.
pub const FULL_LOG_LIFETIME: u32 = 32;
/// `version` of the cache format.
const CACHE_VERSION: u8 = 1;
/// The length of a cache's header: version, level, first, last.
const CACHE_HEADER: usize = 10;

/// A validator's keystore, its password verified and its secret decrypted.
pub struct Opened {
    /// The leanXMSS seed of the account seed.
    pub xmss_seed: [u8; 32],
    /// The VRF seed of the account seed.
    pub vrf_seed: [u8; 32],
    /// The key is over leaves `0..=2^xmss_log_lifetime - 1`.
    pub xmss_log_lifetime: u32,
    /// The tree is over slots `0..=2^vrf_log_lifetime - 1`.
    pub vrf_log_lifetime: u32,
    /// `pubkey`: what the key built from the seed must be.
    pub pubkey: [u8; 40],
    /// `vrf_root`: what the root of the tree built from the seed must be.
    pub vrf_root: [u8; 40],
}

// The seeds are the validator's secret: never printed.
impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("xmss_log_lifetime", &self.xmss_log_lifetime)
            .field("vrf_log_lifetime", &self.vrf_log_lifetime)
            .field("pubkey", &hex::encode(self.pubkey))
            .field("vrf_root", &hex::encode(self.vrf_root))
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct File<'a> {
    crypto: Crypto,
    scheme: String,
    chain_id: u64,
    role: u64,
    pubkey: String,
    vrf_root: Option<String>,
    path: String,
    version: u64,
    #[serde(borrow, default)]
    xmss_log_lifetime: Option<&'a RawValue>,
    #[serde(borrow, default)]
    vrf_log_lifetime: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Crypto {
    kdf: Module<Kdf>,
    checksum: Module<IgnoredAny>,
    cipher: Module<Cipher>,
}

#[derive(Deserialize)]
struct Module<P> {
    function: String,
    params: P,
    message: String,
}

#[derive(Deserialize)]
struct Kdf {
    dklen: u64,
    salt: String,
    n: Option<u64>,
    r: Option<u32>,
    p: Option<u32>,
    c: Option<u32>,
    prf: Option<String>,
}

#[derive(Deserialize)]
struct Cipher {
    iv: String,
}

/// Opens the keystore `text` with `password`, as ERC-8519's "Loading" orders it: the
/// password first, then the network and the role against what this node is — a validator
/// of the network whose `DEPOSIT_CHAIN_ID` is `chain_id` — then whether a pruned key is
/// wanted at all (`pruning`), and only then the secret.
///
/// What it returns is not yet checked against the seed: the caller builds the key and
/// the tree and compares them with `pubkey` and `vrf_root`.
///
/// # Errors
///
/// What the keystore was refused for.
pub fn open(text: &str, password: &str, chain_id: u64, pruning: bool) -> Result<Opened, String> {
    let file: File<'_> =
        serde_json::from_str(text).map_err(|error| format!("not a keystore: {error}"))?;
    if file.version != VERSION {
        return Err(format!("version {} is not version {VERSION}", file.version));
    }
    if file.scheme != SCHEME {
        return Err(format!("the scheme {:?} is not known", file.scheme));
    }
    if file.chain_id == 0 || file.chain_id >= HARDENED_OFFSET {
        return Err(format!("chain_id {} is out of range", file.chain_id));
    }
    let xmss_log_lifetime = log_lifetime(file.xmss_log_lifetime, "xmss_log_lifetime")?;
    // A builder has no VRF tree: neither field may be there.
    let vrf = match file.role {
        ROLE_VALIDATOR => {
            let root = file
                .vrf_root
                .as_deref()
                .ok_or("a validator keystore without vrf_root")?;
            Some((
                bytes::<40>(root, "vrf_root")?,
                log_lifetime(file.vrf_log_lifetime, "vrf_log_lifetime")?,
            ))
        }
        ROLE_BUILDER if file.vrf_root.is_some() || file.vrf_log_lifetime.is_some() => {
            return Err("a builder keystore with a VRF tree".to_string());
        }
        ROLE_BUILDER => None,
        role => return Err(format!("the role {role} is not supported")),
    };
    let pubkey = bytes::<40>(&file.pubkey, "pubkey")?;
    let iv = bytes::<16>(&file.crypto.cipher.params.iv, "crypto.cipher.params.iv")?;
    let mut secret = bytes::<32>(&file.crypto.cipher.message, "crypto.cipher.message")?;
    let checksum = bytes::<32>(&file.crypto.checksum.message, "crypto.checksum.message")?;
    if file.crypto.checksum.function != "sha256" {
        return Err(format!(
            "the checksum function {:?} is not sha256",
            file.crypto.checksum.function
        ));
    }
    if file.crypto.cipher.function != "aes-256-ctr" {
        return Err(format!(
            "the cipher {:?} is not aes-256-ctr",
            file.crypto.cipher.function
        ));
    }

    // 1. The password.
    let key = decryption_key(&file.crypto.kdf, password)?;
    let mut hasher = Sha256::new();
    hasher.update(&key[32..]);
    hasher.update(iv);
    hasher.update(secret);
    hasher.update(pubkey);
    if let Some((root, _)) = &vrf {
        hasher.update(root);
    }
    hasher.update(be32(file.chain_id));
    hasher.update(be32(file.role));
    hasher.update(xmss_log_lifetime.to_be_bytes());
    if let Some((_, vrf_log_lifetime)) = &vrf {
        hasher.update(vrf_log_lifetime.to_be_bytes());
    }
    if hasher.finalize()[..] != checksum {
        return Err("the password is wrong or the keystore was modified".to_string());
    }

    // 2. The network and the role, which the file says and the path repeats.
    if file.chain_id != chain_id {
        return Err(format!(
            "the key is of chain {}, and this network's DEPOSIT_CHAIN_ID is {chain_id}",
            file.chain_id
        ));
    }
    let Some((vrf_root, vrf_log_lifetime)) = vrf else {
        return Err("a builder's key, and this node is a validator".to_string());
    };
    if !file.path.is_empty() {
        let indices: Option<Vec<u64>> = file
            .path
            .strip_prefix("m/")
            .map(|rest| rest.split('/').map(|index| index.parse().ok()).collect())
            .unwrap_or_default();
        match indices.as_deref() {
            Some([purpose, coin, chain, role, account, generation])
                if [*purpose, *coin] == PATH_PREFIX
                    && *account < HARDENED_OFFSET
                    && *generation < HARDENED_OFFSET =>
            {
                if *chain != file.chain_id || *role != file.role {
                    return Err(format!(
                        "the path {} names another network or role than the keystore",
                        file.path
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "the path {} is not an ERC-8517 account path with its generation",
                    file.path
                ));
            }
        }
    }

    // 3. A pruned key is a development network's.
    if !pruning && (xmss_log_lifetime != FULL_LOG_LIFETIME || vrf_log_lifetime != FULL_LOG_LIFETIME)
    {
        return Err(format!(
            "a pruned key (2^{xmss_log_lifetime} leaves, 2^{vrf_log_lifetime} slots), and \
             pruning was not asked for"
        ));
    }

    // 4. The account seed, and the two seeds expanded from it.
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&key[..32], &iv)
        .map_err(|error| format!("the cipher's key or counter block: {error}"))?;
    cipher.apply_keystream(&mut secret);
    Ok(Opened {
        xmss_seed: expand(&secret, XMSS_SEED_INFO),
        vrf_seed: expand(&secret, VRF_SEED_INFO),
        xmss_log_lifetime,
        vrf_log_lifetime,
        pubkey,
        vrf_root,
    })
}

/// The nodes of the cache `file`, with the range before them, when its header is the one
/// a tree over `2^log_lifetime` leaves or slots has at `level`, and it is as long as that
/// many nodes of `node` bytes: what ERC-8519 has checked before any node is hashed. The
/// lifetime is the keystore's — a cache never says what the range is.
///
/// # Errors
///
/// What the cache was refused for.
pub fn cache_nodes(
    file: &[u8],
    log_lifetime: u32,
    level: u32,
    node: usize,
) -> Result<&[u8], String> {
    let Some(([version, found, first @ .., l0, l1, l2, l3], _)) =
        file.split_first_chunk::<CACHE_HEADER>()
    else {
        return Err("shorter than its header".to_string());
    };
    if *version != CACHE_VERSION {
        return Err(format!("version {version} is not version {CACHE_VERSION}"));
    }
    if u32::from(*found) != level {
        return Err(format!("level {found} is not read, only level {level} is"));
    }
    let last = (1u64 << log_lifetime) - 1;
    if *first != [0; 4] || u64::from(u32::from_le_bytes([*l0, *l1, *l2, *l3])) != last {
        return Err(format!("its range is not the keystore's, 0 to {last}"));
    }
    let nodes = 1usize << log_lifetime.saturating_sub(level);
    if file.len() != CACHE_HEADER + node * nodes {
        return Err(format!(
            "{} bytes long where {nodes} nodes make {}",
            file.len(),
            CACHE_HEADER + node * nodes
        ));
    }
    Ok(&file[2..])
}

/// The cache file of a tree over `2^log_lifetime` leaves or slots whose nodes at `level`,
/// with the range before them, are `nodes`.
#[must_use]
pub fn cache_file(level: u32, nodes: &[u8]) -> Vec<u8> {
    let mut file = vec![CACHE_VERSION, level as u8];
    file.extend_from_slice(nodes);
    file
}

/// The 64-byte decryption key of `password` under the keystore's `kdf` module.
fn decryption_key(kdf: &Module<Kdf>, password: &str) -> Result<[u8; 64], String> {
    // ERC-2335: NFKD, then without the C0 and C1 control codes and Delete.
    let password: String = password
        .nfkd()
        .filter(|character| !matches!(u32::from(*character), 0x00..=0x1f | 0x7f..=0x9f))
        .collect();
    let salt = hex::decode(&kdf.params.salt)
        .map_err(|_| "crypto.kdf.params.salt is not hex".to_string())?;
    if kdf.params.dklen != 64 {
        return Err(format!("dklen is {}, not 64", kdf.params.dklen));
    }
    let mut key = [0u8; 64];
    match (kdf.function.as_str(), &kdf.params) {
        (
            "scrypt",
            Kdf {
                n: Some(n),
                r: Some(r),
                p: Some(p),
                ..
            },
        ) if n.is_power_of_two() => {
            let params = scrypt::Params::new(n.trailing_zeros() as u8, *r, *p, key.len())
                .map_err(|error| format!("the scrypt parameters: {error}"))?;
            scrypt::scrypt(password.as_bytes(), &salt, &params, &mut key)
                .map_err(|error| format!("scrypt: {error}"))?;
        }
        (
            "pbkdf2",
            Kdf {
                c: Some(c),
                prf: Some(prf),
                ..
            },
        ) if prf == "hmac-sha256" => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, *c, &mut key);
        }
        (function, _) => {
            return Err(format!(
                "the key derivation {function:?}, or its parameters, is not supported"
            ));
        }
    }
    Ok(key)
}

/// `HKDF-Expand(prk, info, 32)` with SHA-256: one block, so one HMAC.
fn expand(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(prk)
        .unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
    mac.update(info);
    mac.update(&[1]);
    mac.finalize().into_bytes().into()
}

/// `BE32` of a field already known to be below 2^31.
fn be32(value: u64) -> [u8; 4] {
    (value as u32).to_be_bytes()
}

/// `N` bytes of unprefixed hex.
fn bytes<const N: usize>(text: &str, field: &str) -> Result<[u8; N], String> {
    hex::decode(text)
        .ok()
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or_else(|| format!("{field} is not {N} bytes of hex"))
}

/// A lifetime field: absent is 32, and present it is a JSON number whose exact value is
/// an integer from 0 through 32 — `32.0` and `3.2e1` are, `31.9999999999999999` is not,
/// which is why the literal is read and not the float a parser makes of it.
fn log_lifetime(literal: Option<&RawValue>, field: &str) -> Result<u32, String> {
    let Some(literal) = literal else {
        return Ok(FULL_LOG_LIFETIME);
    };
    let invalid = || {
        format!(
            "{field} is {}, not an integer from 0 through 32",
            literal.get()
        )
    };
    let (mantissa, exponent) = match literal.get().split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().map_err(|_| invalid())?),
        None => (literal.get(), 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    // The value is `digits * 10^scale`.
    let digits = format!("{whole}{fraction}");
    let mut digits = digits.trim_start_matches('0');
    let mut scale = exponent - fraction.len() as i64;
    while scale < 0 && digits.ends_with('0') {
        digits = &digits[..digits.len() - 1];
        scale += 1;
    }
    if digits.is_empty() {
        return Ok(0);
    }
    if !(0..=1).contains(&scale) || digits.len() > 2 {
        return Err(invalid());
    }
    let value = digits.parse::<u32>().map_err(|_| invalid())? * 10u32.pow(scale as u32);
    if value > FULL_LOG_LIFETIME {
        return Err(invalid());
    }
    Ok(value)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// `"𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑"`, the password of every vector of the standard.
    pub(in crate::beacon) const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";

    /// "Scrypt Test Vector".
    const SCRYPT: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "scrypt",
                "params": {
                    "dklen": 64,
                    "n": 262144,
                    "p": 1,
                    "r": 8,
                    "salt": "cf891b609508bcbb105fd9147f881d9c9e195e1bbd5817b7185be614015de811"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256",
                "params": {},
                "message": "65b3997a19b966955ccbcbc6ceacb60c8cd0aaddb85d3bc9b19de0d5f4c74bbb"
            },
            "cipher": {
                "function": "aes-256-ctr",
                "params": {
                    "iv": "757fb40f98a9654c92ac2497f32d3e46"
                },
                "message": "1eff6e1449779c95f5d2c99d3eb9d6a9a741fdbb8b0cb5a8cec360a4ebf343e1"
            }
        },
        "description": "This is a test keystore that uses scrypt to secure the secret.",
        "scheme": "leanxmss",
        "chain_id": 1,
        "role": 0,
        "pubkey": "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
        "vrf_root": "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
        "path": "m/5326/3600/1/0/0/0",
        "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
        "version": 5
    }"#;

    /// "PBKDF2 Test Vector".
    const PBKDF2: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "pbkdf2",
                "params": {
                    "dklen": 64,
                    "c": 262144,
                    "prf": "hmac-sha256",
                    "salt": "794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256",
                "params": {},
                "message": "ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f"
            },
            "cipher": {
                "function": "aes-256-ctr",
                "params": {
                    "iv": "9e52c11a7896584fcb7adced787c1b07"
                },
                "message": "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb"
            }
        },
        "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
        "scheme": "leanxmss",
        "chain_id": 1,
        "role": 0,
        "pubkey": "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
        "vrf_root": "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
        "path": "m/5326/3600/1/0/0/0",
        "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
        "version": 5
    }"#;

    /// "Builder Test Vector".
    const BUILDER: &str = r#"{
        "crypto": {
            "kdf": {
                "function": "pbkdf2",
                "params": {
                    "dklen": 64,
                    "c": 262144,
                    "prf": "hmac-sha256",
                    "salt": "e1c1abd3a7d8834ed4cbc2a3fc06c25c069b436d8ec3245ced8ebba9c2ba7288"
                },
                "message": ""
            },
            "checksum": {
                "function": "sha256",
                "params": {},
                "message": "ac27fcb66a942c3a144363b55a168e6cb68b0e98c70a24d930eb87f18df44190"
            },
            "cipher": {
                "function": "aes-256-ctr",
                "params": {
                    "iv": "8464b4ab65957a6ff69e6f86664e876f"
                },
                "message": "67d50f570d7397a9248f459ec6fedc95befca08af74fa59bc73bdddf09dcaa7a"
            }
        },
        "description": "This is a test keystore for a builder that uses PBKDF2 to secure the secret.",
        "scheme": "leanxmss",
        "chain_id": 1,
        "role": 1,
        "pubkey": "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c",
        "path": "m/5326/3600/1/1/0/0",
        "uuid": "4cd4b4de-6875-4032-95e6-0c0920d4ea32",
        "version": 5
    }"#;

    /// "Pruned keys": the PBKDF2 vector with the validator column of the table.
    pub(in crate::beacon) fn pruned() -> String {
        PBKDF2
            .replace(
                "794c69e6325692f74cfa6c9c5ec9c9675e5d6027a02acf6152fffc5924cec4eb",
                &"12".repeat(32),
            )
            .replace("9e52c11a7896584fcb7adced787c1b07", &"13".repeat(16))
            .replace(
                "1351dd9ec0b3b38451fb2873e62caea09e200ec01c9f2fb8243dd27c6ada90bb",
                "07bd9f1d5e28ee0b3bc1ec6865b5ef2e6320361067cfdeab6e332c20cdf03ff2",
            )
            .replace(
                "ad26a4489b8010e3bfe4f102e2686fe16f6a4a9e3efdcbc4a26836723e8cb30f",
                "68769b65992a311387fa0bc46feba4349910523be351662223691c6e280974b1",
            )
            .replace(
                "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f",
                "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54",
            )
            .replace(
                "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f",
                "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654",
            )
            .replace("\"chain_id\": 1,", "\"chain_id\": 12345,")
            .replace("\"path\": \"m/5326/3600/1/0/0/0\"", "\"path\": \"\"")
            .replace(
                "\"version\": 5",
                "\"xmss_log_lifetime\": 2, \"vrf_log_lifetime\": 3, \"version\": 5",
            )
    }

    fn with(keystore: &str, from: &str, to: &str) -> String {
        assert!(keystore.contains(from), "{from} is in the vector");
        keystore.replace(from, to)
    }

    const PATH: &str = "\"path\": \"m/5326/3600/1/0/0/0\"";

    #[test]
    fn should_open_the_keystores_of_the_standard_with_either_derivation() {
        for keystore in [SCRYPT, PBKDF2] {
            let opened = open(keystore, PASSWORD, 1, false).expect("the standard's vector");

            // The seeds of ERC-8517's test case 0.
            assert_eq!(
                hex::encode(opened.xmss_seed),
                "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143"
            );
            assert_eq!(
                hex::encode(opened.vrf_seed),
                "e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12"
            );
            assert_eq!(opened.xmss_log_lifetime, 32);
            assert_eq!(opened.vrf_log_lifetime, 32);
            assert_eq!(
                hex::encode(opened.pubkey),
                &keystore[keystore.find("a0269a").unwrap()..][..80]
            );
        }
    }

    #[test]
    fn should_refuse_a_wrong_password() {
        let refused = open(PBKDF2, "testpassword", 1, false).expect_err("another password");

        assert!(refused.contains("password"), "{refused}");
    }

    /// "Checksum and context checks": each change alone, the checksum left as it is.
    #[test]
    fn should_follow_the_checks_of_the_standard() {
        let opens = |keystore: &str| open(keystore, PASSWORD, 1, false);
        let password_fails = |keystore: &str| {
            let refused = opens(keystore).expect_err("a modified keystore");
            assert!(refused.contains("password"), "{refused}");
        };
        let refused_for = |keystore: &str, what: &str| {
            let refused = opens(keystore).expect_err("an invalid keystore");
            assert!(refused.contains(what), "{refused}");
        };

        opens(&with(PBKDF2, PATH, "\"path\": \"\"")).expect("an unknown path");
        for lifetime in ["32", "32.0", "3.2e1"] {
            let both = format!(
                "\"xmss_log_lifetime\": {lifetime}, \"vrf_log_lifetime\": {lifetime}, \"version\": 5"
            );
            opens(&with(PBKDF2, "\"version\": 5", &both)).expect("the default, spelled out");
        }
        for lifetime in ["31.9999999999999999", "true", "\"32\"", "-1", "33"] {
            for field in ["xmss_log_lifetime", "vrf_log_lifetime"] {
                let one = format!("\"{field}\": {lifetime}, \"version\": 5");
                refused_for(&with(PBKDF2, "\"version\": 5", &one), field);
            }
        }
        password_fails(&with(PBKDF2, "7c1b07\"", "7c1b06\""));
        password_fails(&with(PBKDF2, "\"vrf_root\": \"52", "\"vrf_root\": \"53"));
        refused_for(
            &PBKDF2
                .lines()
                .filter(|line| !line.contains("vrf_root"))
                .collect::<String>(),
            "vrf_root",
        );
        password_fails(&with(
            &with(PBKDF2, PATH, "\"path\": \"\""),
            "\"chain_id\": 1,",
            "\"chain_id\": 2,",
        ));
        password_fails(
            &with(
                &with(PBKDF2, PATH, "\"path\": \"\""),
                "\"role\": 0,",
                "\"role\": 1,",
            )
            .lines()
            .filter(|line| !line.contains("vrf_root"))
            .collect::<String>(),
        );
        refused_for(
            &with(PBKDF2, PATH, "\"path\": \"m/5326/3600/1/0/0\""),
            "generation",
        );
        refused_for(
            &with(PBKDF2, PATH, "\"path\": \"m/5326/3600/2/0/0/0\""),
            "another network",
        );
        refused_for(
            &with(PBKDF2, PATH, "\"path\": \"m/5326/3600/1/1/0/0\""),
            "another network",
        );
    }

    #[test]
    fn should_refuse_a_key_of_another_network_or_of_a_builder() {
        let other = open(PBKDF2, PASSWORD, 2, false).expect_err("a mainnet key elsewhere");
        assert!(other.contains("DEPOSIT_CHAIN_ID"), "{other}");

        let builder = open(BUILDER, PASSWORD, 1, false).expect_err("a builder's key");
        assert!(builder.contains("builder"), "{builder}");
        let with_tree = with(
            BUILDER,
            "\"version\": 5",
            "\"vrf_log_lifetime\": 32, \"version\": 5",
        );
        let invalid = open(&with_tree, PASSWORD, 1, false).expect_err("a builder with a tree");
        assert!(invalid.contains("VRF tree"), "{invalid}");
    }

    /// "Pruned keys".
    #[test]
    fn should_open_a_pruned_keystore_only_when_pruning_is_asked_for() {
        let opened = open(&pruned(), PASSWORD, 12345, true).expect("the standard's pruned key");

        assert_eq!(opened.xmss_log_lifetime, 2);
        assert_eq!(opened.vrf_log_lifetime, 3);
        assert_eq!(
            hex::encode(opened.xmss_seed),
            "bcb87658344e5b7d392e08e62892996d035d25b31d369825d8c04540a39448ac"
        );

        let refused = open(&pruned(), PASSWORD, 12345, false).expect_err("a pruned key");
        assert!(refused.contains("pruned"), "{refused}");
        // A lifetime is under the checksum: changed or removed, the password fails.
        for (from, to) in [
            ("\"xmss_log_lifetime\": 2, ", "\"xmss_log_lifetime\": 3, "),
            ("\"xmss_log_lifetime\": 2, ", ""),
            ("\"vrf_log_lifetime\": 3, ", ""),
        ] {
            let refused = open(&with(&pruned(), from, to), PASSWORD, 12345, true)
                .expect_err("another lifetime");
            assert!(refused.contains("password"), "{refused}");
        }
    }

    /// "Pruned cache test vectors".
    #[test]
    fn should_read_a_cache_of_the_keystore_s_range_and_no_other() {
        let xmss = hex::decode("010d0000000003000000de475bc0e98c313618e30e17cb34f32e5701ae3e")
            .expect("hex");
        let vrf = hex::decode(
            "010200000000070000001260209ae35a612583aae5a9c8e70c6b928980ccab93c138cc6250df03b00d54\
             f36f5e877f89ddc69c022e58f5ea471f40b8419894546f44f43ff52a889a27db4ed738c88643c3ff\
             125b3fbd5aa4bab5",
        )
        .expect("hex");

        assert_eq!(cache_nodes(&xmss, 2, 13, 20), Ok(&xmss[2..]));
        assert_eq!(cache_nodes(&vrf, 3, 2, 40), Ok(&vrf[2..]));
        assert_eq!(cache_file(13, &xmss[2..]), xmss);

        let changed = |file: &[u8], changes: &[(usize, u8)]| {
            let mut file = file.to_vec();
            for (at, byte) in changes {
                file[*at] = *byte;
            }
            file
        };
        // `first` moved to 1.
        assert!(cache_nodes(&changed(&xmss, &[(2, 1)]), 2, 13, 20).is_err());
        assert!(cache_nodes(&changed(&vrf, &[(2, 1)]), 3, 2, 40).is_err());
        // `last` extended to leaf 7.
        assert!(cache_nodes(&changed(&xmss, &[(6, 7)]), 2, 13, 20).is_err());
        // Two level-1 nodes over slots 0 to 3.
        assert!(cache_nodes(&changed(&vrf, &[(1, 1), (6, 3)]), 3, 2, 40).is_err());
        // Another version, another level, another length.
        assert!(cache_nodes(&changed(&xmss, &[(0, 2)]), 2, 13, 20).is_err());
        assert!(cache_nodes(&changed(&xmss, &[(1, 10)]), 2, 13, 20).is_err());
        assert!(cache_nodes(&xmss[..xmss.len() - 1], 2, 13, 20).is_err());
        assert!(cache_nodes(&xmss[..4], 2, 13, 20).is_err());
    }

    #[test]
    fn should_count_the_nodes_of_a_full_tree_s_cache() {
        // 2^19 nodes of 20 bytes at level 13: the length the standard gives, 10,485,770.
        let mut file = vec![1, 13, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        file.resize(10_485_770, 0);

        assert!(cache_nodes(&file, 32, 13, 20).is_ok());
    }
}
