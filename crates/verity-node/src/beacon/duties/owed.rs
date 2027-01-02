//! The payload a proposer owes: on disk from before its block is out until it is revealed.
//!
//! The block goes out as soon as it is signed, and its payload is signed after. So a node
//! that stops in between has promised a payload that nobody else has. It is in a file beside
//! the slashing-protection record, and what begins with that record finds it there.
//!
//! The file is written beside its place and renamed over it, so that it is whole or not
//! there. It is not synced: what stops a process leaves what it wrote, and after what stops a
//! machine the slot is over. What is read is held to the payload's own hash, and the
//! signature is written behind it once it exists, so that it is never made twice.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use libssz::{SszDecode, SszEncode};
use verity_chain::beacon::helpers;
use verity_crypto::kzg::BYTES_PER_BLOB;
use verity_types::beacon::{
    ExecutionPayloadEnvelope, KzgProof, NUMBER_OF_COLUMNS, SignedExecutionPayloadEnvelope,
    XmssSignature,
};
use verity_types::{Bytes32, Slot};

use super::super::signer::Signature;

const BLS_SIGNATURE: usize = 96;
/// The proposer, the domain, the envelope's root and length, and how many blobs there are.
const HEADER: usize = 8 + 32 + 32 + 8 + 8;
const PROOF: usize = core::mem::size_of::<KzgProof>();

/// A self-built payload, and everything that revealing it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    /// Who signs it: the proposer of its block.
    pub proposer: u64,
    /// What it is signed under: `get_domain(state, DOMAIN_BEACON_BUILDER, epoch)`.
    pub domain: Bytes32,
    pub envelope: ExecutionPayloadEnvelope,
    pub blobs: Vec<Vec<u8>>,
    /// The proofs of the blobs' cells, blob after blob.
    pub cell_proofs: Vec<KzgProof>,
}

impl Payload {
    pub const fn slot(&self) -> Slot {
        Slot(self.envelope.payload.slot_number)
    }

    /// Its block.
    pub const fn block_root(&self) -> Bytes32 {
        self.envelope.beacon_block_root
    }

    pub fn signing_root(&self) -> Bytes32 {
        helpers::signing_root(&self.envelope, self.domain)
    }

    pub fn signed(&self, signature: Signature) -> SignedExecutionPayloadEnvelope {
        SignedExecutionPayloadEnvelope {
            xmss_signature: signature.xmss,
            signature: signature.bls,
            message: self.envelope.clone(),
        }
    }

    /// How many bytes [`Self::to_bytes`] are.
    fn length(&self) -> usize {
        let blobs = self.blobs.iter().map(Vec::len).sum::<usize>();
        HEADER + self.envelope.encoded_len() + blobs + self.cell_proofs.len() * PROOF
    }

    fn to_bytes(&self) -> Vec<u8> {
        let envelope = self.envelope.to_ssz();
        let mut bytes = Vec::with_capacity(self.length());
        bytes.extend_from_slice(&self.proposer.to_le_bytes());
        bytes.extend_from_slice(&self.domain);
        bytes.extend_from_slice(&helpers::root(&self.envelope));
        bytes.extend_from_slice(&(envelope.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&(self.blobs.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&envelope);
        self.blobs.iter().for_each(|blob| bytes.extend(blob));
        self.cell_proofs
            .iter()
            .for_each(|proof| bytes.extend(proof));
        bytes
    }

    /// The payload, and its signature when there is a whole one behind it. `None` for bytes
    /// that are not [`Self::to_bytes`]'s.
    fn from_bytes(mut bytes: &[u8]) -> Option<(Self, Option<Signature>)> {
        let mut take = |length: usize| bytes.split_off(..length);
        let number = |bytes: &[u8]| bytes.try_into().ok().map(u64::from_le_bytes);
        let proposer = number(take(8)?)?;
        let domain = take(32)?.try_into().ok()?;
        let root: Bytes32 = take(32)?.try_into().ok()?;
        let length = usize::try_from(number(take(8)?)?).ok()?;
        let blobs = usize::try_from(number(take(8)?)?).ok()?;
        let envelope = ExecutionPayloadEnvelope::from_ssz_bytes(take(length)?).ok()?;
        if helpers::root(&envelope) != root {
            return None;
        }
        let blob_bytes = take(blobs.checked_mul(BYTES_PER_BLOB)?)?;
        let proofs = blobs.checked_mul(NUMBER_OF_COLUMNS as usize)?;
        let proof_bytes = take(proofs.checked_mul(PROOF)?)?;
        let payload = Self {
            proposer,
            domain,
            envelope,
            blobs: blob_bytes
                .chunks(BYTES_PER_BLOB)
                .map(<[_]>::to_vec)
                .collect(),
            cell_proofs: proof_bytes
                .chunks(PROOF)
                .map(|proof| proof.try_into().ok())
                .collect::<Option<_>>()?,
        };
        Some((payload, signature_from(bytes)))
    }
}

fn signature_from(bytes: &[u8]) -> Option<Signature> {
    if let Ok(bls) = <[u8; BLS_SIGNATURE]>::try_from(bytes) {
        return Some(Signature { bls, xmss: None });
    }
    Some(Signature {
        bls: [0; BLS_SIGNATURE],
        xmss: Some(XmssSignature::try_from(bytes).ok()?),
    })
}

/// The file an owed payload is kept in.
#[derive(Debug)]
pub struct File(PathBuf);

impl File {
    /// The file beside the slashing-protection record at `protection`.
    pub fn beside(protection: &Path) -> Self {
        let mut path = protection.as_os_str().to_owned();
        path.push(".payload");
        Self(path.into())
    }

    /// What is owed from before, with its signature when it was signed. What cannot be read
    /// is owed no longer.
    pub fn read(&self) -> Option<(Payload, Option<Signature>)> {
        let bytes = std::fs::read(&self.0).ok()?;
        let read = Payload::from_bytes(&bytes);
        if read.is_none() {
            tracing::warn!(path = %self.0.display(), "the payload owed from before cannot be read");
            self.remove();
        }
        read
    }

    pub fn write(&self, payload: &Payload) -> std::io::Result<()> {
        let mut beside = self.0.as_os_str().to_owned();
        beside.push(".tmp");
        std::fs::write(&beside, payload.to_bytes())?;
        std::fs::rename(&beside, &self.0)
    }

    /// Puts `signature` behind `payload`, which was written before.
    pub fn sign(&self, payload: &Payload, signature: &Signature) -> std::io::Result<()> {
        let bytes: &[u8] = match &signature.xmss {
            Some(xmss) => xmss.as_bytes(),
            None => &signature.bls,
        };
        let file = std::fs::OpenOptions::new().append(true).open(&self.0)?;
        // What an attempt before this one left.
        file.set_len(payload.length() as u64)?;
        (&file).write_all(bytes)
    }

    pub fn remove(&self) {
        if let Err(error) = std::fs::remove_file(&self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(%error, path = %self.0.display(), "a payload that is not owed any longer cannot be removed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::chain::scripted::envelope;
    use super::*;

    fn payload(blobs: usize) -> Payload {
        Payload {
            proposer: 7,
            domain: [3; 32],
            envelope: envelope([1; 32], 0xa1).message,
            blobs: (0..blobs).map(|n| vec![n as u8; BYTES_PER_BLOB]).collect(),
            cell_proofs: vec![[5; 48]; blobs * NUMBER_OF_COLUMNS as usize],
        }
    }

    fn signatures() -> [Signature; 2] {
        [
            Signature {
                bls: [6; 96],
                xmss: None,
            },
            Signature {
                bls: [0; 96],
                xmss: Some(XmssSignature::default()),
            },
        ]
    }

    fn file() -> (tempfile::TempDir, File) {
        let directory = tempfile::tempdir().expect("temporary directory");
        let file = File::beside(&directory.path().join("protection"));
        (directory, file)
    }

    #[test]
    fn should_read_what_was_written_with_its_signature_once_there_is_one() {
        for (blobs, signature) in [0, 2].into_iter().zip(signatures()) {
            let (_directory, file) = file();
            assert!(file.read().is_none());
            file.write(&payload(blobs)).expect("written");
            let (read, unsigned) = file.read().expect("it is owed");
            assert_eq!(read, payload(blobs));
            assert!(unsigned.is_none());

            file.sign(&payload(blobs), &signature).expect("written");
            let (read, signed) = file.read().expect("it is owed");
            assert_eq!(read, payload(blobs));
            let signed = signed.expect("signed");
            assert_eq!((signed.bls, signed.xmss), (signature.bls, signature.xmss));
            file.remove();
            assert!(file.read().is_none());
        }
    }

    #[test]
    fn should_read_a_payload_as_unsigned_when_writing_its_signature_was_cut_short() {
        let (_directory, file) = file();
        for signature in signatures() {
            file.write(&payload(1)).expect("written");
            file.sign(&payload(1), &signature).expect("written");
            let whole = std::fs::read(&file.0).expect("bytes");
            std::fs::write(&file.0, &whole[..whole.len() - 1]).expect("written");
            let (read, signed) = file.read().expect("it is owed");
            assert_eq!(read, payload(1));
            assert!(signed.is_none());
            // And it can be signed again.
            file.sign(&payload(1), &signature).expect("written");
            assert!(file.read().expect("it is owed").1.is_some());
        }
    }

    #[test]
    fn should_not_read_a_payload_that_is_not_whole_or_not_the_one_written() {
        let (_directory, file) = file();
        file.write(&payload(1)).expect("written");
        let whole = std::fs::read(&file.0).expect("bytes");
        for length in [0, 7, HEADER, HEADER + 100, whole.len() - 1] {
            std::fs::write(&file.0, &whole[..length]).expect("written");
            assert!(file.read().is_none(), "{length} bytes");
            // And it is not looked at again.
            assert!(!file.0.exists());
        }
        let mut another = whole;
        // The block's root, behind the envelope's two offsets and its builder's index.
        another[HEADER + 4 + 4 + 8] ^= 1;
        std::fs::write(&file.0, &another).expect("written");
        assert!(file.read().is_none());
    }

    #[test]
    fn should_keep_the_payload_before_when_writing_the_next_was_cut_short() {
        let (directory, file) = file();
        file.write(&payload(0)).expect("written");
        let half = &payload(1).to_bytes()[..500];
        std::fs::write(directory.path().join("protection.payload.tmp"), half).expect("written");
        assert_eq!(file.read().expect("it is owed").0, payload(0));
    }
}
