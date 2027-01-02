//! The generated SSZ functions against libssz, on valid and on broken encodings.
//!
//! Encodings are drawn from the declarations themselves (`verity-ssz-sys/schemas.txt`), then
//! broken where a decoder can go wrong: offsets, booleans, padding bits, bitlist delimiters,
//! lists at and past their limit, truncation, extension, single bits. On every input the two
//! must agree on whether it is an encoding, on the fork, and on the root; and libssz must
//! write the same bytes back.
//!
//! The validator is called directly and not through `ssz::decode`, which also asks libssz and
//! would hide an input only the validator accepts.
//!
//! Needs no vectors, so it runs in the fast gate on whichever processor that has.
#![cfg(any(
    all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "linux"
    ),
    all(target_arch = "aarch64", target_os = "macos"),
))]

use std::collections::BTreeMap;

use libssz::SszEncode;
use libssz_merkle::{HashTreeRoot, Sha2Hasher};
use verity_ssz_sys::{SCHEMAS, Schema, root_of_encoding, validate};
use verity_types::beacon::ssz::{self, BeaconSsz, Declarations, DeclaredFork};
use verity_types::beacon::*;

/// An SSZ declaration, as `schemas.txt` writes it.
enum Desc {
    Bool,
    /// Integers and byte vectors: any bytes of this length.
    Bytes(usize),
    BitVector(usize),
    BitList(Option<usize>),
    Vector(Box<Desc>, usize),
    List(Box<Desc>, Option<usize>),
    Container(Vec<Desc>),
}

impl Desc {
    fn fixed(&self) -> Option<usize> {
        match self {
            Self::Bool => Some(1),
            Self::Bytes(length) => Some(*length),
            Self::BitVector(bits) => Some(bits.div_ceil(8)),
            Self::Vector(element, length) => Some(element.fixed()? * length),
            Self::Container(fields) => fields.iter().map(Self::fixed).sum(),
            Self::BitList(_) | Self::List(..) => None,
        }
    }
}

struct Parser<'a>(std::iter::Peekable<std::vec::IntoIter<&'a str>>);

impl<'a> Parser<'a> {
    fn next(&mut self) -> &'a str {
        self.0.next().expect("a token")
    }

    fn number(&mut self) -> Option<usize> {
        let token = self.next();
        (token != "none").then(|| token.parse().expect("a number"))
    }

    fn desc(&mut self) -> Desc {
        let head = self.next();
        if head == "bool" {
            return Desc::Bool;
        }
        assert_eq!(head, "(");
        let kind = self.next();
        let desc = match kind {
            "uint" | "byteVector" => Desc::Bytes(self.number().expect("a length")),
            "byteList" => Desc::List(Box::new(Desc::Bytes(1)), self.number()),
            "bitVector" => Desc::BitVector(self.number().expect("a length")),
            "progressiveBitList" => Desc::BitList(self.number()),
            "vector" => {
                let element = Box::new(self.desc());
                Desc::Vector(element, self.number().expect("a length"))
            }
            "list" | "progressiveList" => {
                let element = Box::new(self.desc());
                Desc::List(element, self.number())
            }
            "container" | "progressiveContainer" => {
                if kind == "progressiveContainer" {
                    self.next();
                }
                let mut fields = Vec::new();
                while self.0.peek() == Some(&"(") {
                    self.next();
                    self.next();
                    fields.push(self.desc());
                    assert_eq!(self.next(), ")");
                }
                Desc::Container(fields)
            }
            other => panic!("unknown kind {other}"),
        };
        assert_eq!(self.next(), ")");
        desc
    }
}

fn declared() -> BTreeMap<String, Desc> {
    let text = include_str!("../../verity-ssz-sys/schemas.txt");
    text.lines()
        .filter_map(|line| line.strip_prefix("(schema "))
        .map(|line| {
            let spaced = line.replace('(', " ( ").replace(')', " ) ");
            let mut parser = Parser(
                spaced
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .peekable(),
            );
            (parser.next().to_string(), parser.desc())
        })
        .collect()
}

/// xorshift64*: the cases are the same in every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound as u64).expect("below a usize")
    }
}

/// Where an encoding can be broken.
enum Site {
    /// An offset, and the length of the part it points into.
    Offset(usize, usize),
    Bool(usize),
    /// The last byte of a bitvector with padding, and its highest used bit.
    Padding(usize, usize),
    /// The last byte of a bitlist.
    Delimiter(usize),
}

/// Lists longer than this many bytes are not drawn at their limit.
const LARGEST_LIST: usize = 1 << 18;

struct Draw<'a> {
    random: &'a mut Random,
    sites: Vec<Site>,
    lists: usize,
    /// The list (by order of drawing) that gets its limit's length, or that plus one.
    at_limit: Option<(usize, usize)>,
}

impl Draw<'_> {
    fn length(&mut self, limit: Option<usize>, element: usize) -> usize {
        let list = self.lists;
        self.lists += 1;
        if let (Some((chosen, extra)), Some(limit)) = (self.at_limit, limit)
            && chosen == list
            && (limit + extra) * element <= LARGEST_LIST
        {
            return limit + extra;
        }
        let most = limit.unwrap_or(5).min(5);
        self.random.below(most + 1)
    }

    /// Appends an encoding of `desc` to `out`.
    fn write(&mut self, desc: &Desc, out: &mut Vec<u8>) {
        match desc {
            Desc::Bool => {
                self.sites.push(Site::Bool(out.len()));
                out.push(u8::from(self.random.below(2) == 1));
            }
            Desc::Bytes(length) => self.bytes(*length, out),
            Desc::BitVector(bits) => {
                self.bytes(bits.div_ceil(8), out);
                if bits % 8 != 0 {
                    let last = out.len() - 1;
                    out[last] &= (1 << (bits % 8)) - 1;
                    self.sites.push(Site::Padding(last, bits % 8));
                }
            }
            Desc::BitList(limit) => {
                let bits = self.length(*limit, 1);
                self.bytes(bits / 8 + 1, out);
                let last = out.len() - 1;
                out[last] = (out[last] & ((1 << (bits % 8)) - 1)) | (1 << (bits % 8));
                self.sites.push(Site::Delimiter(last));
            }
            Desc::Vector(element, length) => match **element {
                Desc::Bytes(size) => self.bytes(size * length, out),
                _ => self.parts(&vec![&**element; *length], out),
            },
            Desc::List(element, limit) => {
                let length = self.length(*limit, element.fixed().unwrap_or(8));
                match **element {
                    Desc::Bytes(size) => self.bytes(size * length, out),
                    _ => self.parts(&vec![&**element; length], out),
                }
            }
            Desc::Container(fields) => self.parts(&fields.iter().collect::<Vec<_>>(), out),
        }
    }

    fn bytes(&mut self, length: usize, out: &mut Vec<u8>) {
        for _ in 0..length.div_ceil(8) {
            out.extend(self.random.next().to_le_bytes());
        }
        out.truncate(out.len() - (length.next_multiple_of(8) - length));
    }

    fn parts(&mut self, parts: &[&Desc], out: &mut Vec<u8>) {
        let start = out.len();
        let mut offsets = Vec::new();
        for part in parts {
            if part.fixed().is_some() {
                self.write(part, out);
            } else {
                offsets.push((out.len(), *part));
                out.extend([0; 4]);
            }
        }
        for (at, part) in &offsets {
            let offset = u32::try_from(out.len() - start).expect("an offset");
            out[*at..at + 4].copy_from_slice(&offset.to_le_bytes());
            self.write(part, out);
        }
        for (at, _) in offsets {
            self.sites.push(Site::Offset(at, out.len() - start));
        }
    }
}

fn with(bytes: &[u8], at: usize, new: &[u8]) -> Vec<u8> {
    let mut broken = bytes.to_vec();
    broken[at..at + new.len()].copy_from_slice(new);
    broken
}

/// `bytes` broken in one place, `count` times over.
fn mutations(bytes: &[u8], sites: &[Site], random: &mut Random, count: usize) -> Vec<Vec<u8>> {
    let mut broken = vec![
        Vec::new(),
        bytes[..bytes.len().saturating_sub(1)].to_vec(),
        bytes[..bytes.len() / 2].to_vec(),
        [bytes, &[0]].concat(),
        [bytes, &[0xff; 4]].concat(),
    ];
    if bytes.is_empty() {
        return broken;
    }
    for _ in 0..count {
        let at = random.below(bytes.len());
        broken.push(with(bytes, at, &[bytes[at] ^ (1 << random.below(8))]));
        let Some(site) = (!sites.is_empty()).then(|| &sites[random.below(sites.len())]) else {
            continue;
        };
        broken.push(match *site {
            Site::Offset(at, part) => {
                let old = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
                let end = u32::try_from(part).expect("an offset");
                let new = [
                    old.wrapping_add(1),
                    old.wrapping_sub(1),
                    old.wrapping_add(4),
                    old.wrapping_sub(4),
                    0,
                    end,
                    end + 1,
                    u32::MAX,
                ][random.below(8)];
                with(bytes, at, &new.to_le_bytes())
            }
            Site::Bool(at) => with(bytes, at, &[[2, 0x80, 0xff][random.below(3)]]),
            Site::Padding(at, bit) => with(bytes, at, &[bytes[at] | (1 << bit)]),
            Site::Delimiter(at) => with(bytes, at, &[0]),
        });
    }
    broken
}

#[derive(Default)]
struct Counts {
    accepted: usize,
    refused: usize,
}

/// The declaration that accepts `bytes`, and its fork.
fn accepting<T: BeaconSsz>(bytes: &[u8]) -> Option<(&'static Schema, Option<DeclaredFork>)> {
    let accepts = |schema: &'static Schema, fork| {
        let accepted = validate(schema, bytes).is_ok();
        // The root function decides the same by itself.
        assert_eq!(root_of_encoding(schema, bytes).is_ok(), accepted);
        accepted.then_some((schema, fork))
    };
    match T::DECLARATIONS {
        Declarations::Absent => panic!("the type has no declaration"),
        Declarations::Same(schema) => accepts(schema, None),
        Declarations::PerFork { gloas, heze } => accepts(gloas, Some(DeclaredFork::Gloas))
            .or_else(|| accepts(heze, Some(DeclaredFork::Heze))),
    }
}

fn compare<T: BeaconSsz>(name: &str, bytes: &[u8], counts: &mut Counts) -> Result<(), String> {
    let shown = || {
        let head: String = bytes[..bytes.len().min(600)]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("{name}, {} bytes: {head}", bytes.len())
    };
    let assembly = accepting::<T>(bytes);
    let value = T::from_ssz_bytes(bytes);
    let (Some((schema, fork)), Ok(value)) = (&assembly, &value) else {
        counts.refused += 1;
        if assembly.is_some() != value.is_ok() {
            return Err(format!(
                "ssz-asm accepts: {}, libssz: {:?}; {}",
                assembly.is_some(),
                value.err(),
                shown()
            ));
        }
        return Ok(());
    };
    counts.accepted += 1;
    if value.declared_fork() != *fork {
        return Err(format!(
            "accepted as {fork:?} and read as another; {}",
            shown()
        ));
    }
    if value.to_ssz() != bytes {
        return Err(format!("libssz writes other bytes back; {}", shown()));
    }
    let expected = value.hash_tree_root(&Sha2Hasher);
    if root_of_encoding(schema, bytes) != Ok(expected) || ssz::hash_tree_root(value) != expected {
        return Err(format!("the roots differ; {}", shown()));
    }
    Ok(())
}

fn differential<T: BeaconSsz>(name: &str) {
    let declared = declared();
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut counts = Counts::default();
    let mut differences = Vec::new();
    for (declaration, desc) in &declared {
        if declaration
            .trim_start_matches("gloas_")
            .trim_start_matches("heze_")
            != name
        {
            continue;
        }
        // A beacon state is three megabytes and the rest are kilobytes.
        let (rounds, mutated) = if desc.fixed().is_none() && name == "BeaconState" {
            (3, 20)
        } else {
            (60, 20)
        };
        let mut lists = 0;
        let mut input = |bytes: &[u8]| {
            differences.extend(compare::<T>(declaration, bytes, &mut counts).err());
        };
        for _ in 0..rounds {
            let mut draw = Draw {
                random: &mut random,
                sites: Vec::new(),
                lists: 0,
                at_limit: None,
            };
            let mut bytes = Vec::new();
            draw.write(desc, &mut bytes);
            lists = lists.max(draw.lists);
            let sites = draw.sites;
            input(&bytes);
            for broken in mutations(&bytes, &sites, &mut random, mutated) {
                input(&broken);
            }
        }
        // Every list once at its limit and once past it.
        for list in 0..lists.min(if rounds == 3 { 12 } else { 60 }) {
            for extra in [0, 1] {
                let mut draw = Draw {
                    random: &mut random,
                    sites: Vec::new(),
                    lists: 0,
                    at_limit: Some((list, extra)),
                };
                let mut bytes = Vec::new();
                draw.write(desc, &mut bytes);
                input(&bytes);
            }
        }
    }
    println!(
        "{name}: {} accepted by both, {} refused",
        counts.accepted, counts.refused
    );
    assert!(
        counts.accepted > 0 && counts.refused > 0,
        "{name}: nothing compared"
    );
    assert!(
        differences.is_empty(),
        "{} differences, the first: {}",
        differences.len(),
        differences[0]
    );
}

macro_rules! types {
    ($($test:ident: $type:ident,)*) => {
        $(
            #[test]
            fn $test() {
                differential::<$type>(stringify!($type));
            }
        )*

        #[test]
        fn should_compare_every_declaration() {
            let compared = [$(stringify!($type)),*];
            // The fields of the state have declarations for its root alone, which is compared as
            // the state's.
            let whole = SCHEMAS.iter().filter(|schema| !schema.name.starts_with("State_"));
            for schema in whole {
                let name = schema.name.trim_start_matches("gloas_").trim_start_matches("heze_");
                assert!(compared.contains(&name), "{name} is not compared");
            }
        }
    };
}

types! {
    should_agree_on_aggregate_and_proof: AggregateAndProof,
    should_agree_on_attestation_data: AttestationData,
    should_agree_on_beacon_block: BeaconBlock,
    should_agree_on_beacon_block_body: BeaconBlockBody,
    should_agree_on_beacon_block_header: BeaconBlockHeader,
    should_agree_on_beacon_state: BeaconState,
    should_agree_on_bls_to_execution_change: BlsToExecutionChange,
    should_agree_on_contribution_and_proof: ContributionAndProof,
    should_agree_on_data_column_sidecar: DataColumnSidecar,
    should_agree_on_execution_payload_bid: ExecutionPayloadBid,
    should_agree_on_execution_payload_envelope: ExecutionPayloadEnvelope,
    should_agree_on_execution_requests: ExecutionRequests,
    should_agree_on_fork_data: ForkData,
    should_agree_on_payload_attestation_data: PayloadAttestationData,
    should_agree_on_payload_attestation_message: PayloadAttestationMessage,
    should_agree_on_proposer_preferences: ProposerPreferences,
    should_agree_on_signed_aggregate_and_proof: SignedAggregateAndProof,
    should_agree_on_signed_beacon_block: SignedBeaconBlock,
    should_agree_on_signed_contribution_and_proof: SignedContributionAndProof,
    should_agree_on_signed_execution_payload_bid: SignedExecutionPayloadBid,
    should_agree_on_signed_execution_payload_envelope: SignedExecutionPayloadEnvelope,
    should_agree_on_signed_proposer_preferences: SignedProposerPreferences,
    should_agree_on_single_attestation: SingleAttestation,
    should_agree_on_sync_aggregator_selection_data: SyncAggregatorSelectionData,
    should_agree_on_sync_committee_message: SyncCommitteeMessage,
    should_agree_on_voluntary_exit: VoluntaryExit,
    should_agree_on_withdrawals: Withdrawals,
}

/// A list built in memory past its limit has no encoding; its root stays libssz's.
#[test]
fn should_keep_the_libssz_root_when_a_value_has_no_encoding() {
    let requests = Withdrawals::from(vec![Withdrawal::default(); 17]);
    assert!(ssz::decode::<Withdrawals>(&requests.to_ssz()).is_err());
    assert_eq!(
        ssz::hash_tree_root(&requests),
        requests.hash_tree_root(&Sha2Hasher)
    );
}
