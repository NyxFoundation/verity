//! The value a Rust type lays out is, byte for byte, the value asm-ssz builds from the same
//! encoding. asm-ssz does not check a value it is handed, so this equality is what makes
//! `encode` and `hash_tree_root` sound.

use verity_ssz::{
    Bitlist, Bitvector, ByteList, ByteVector, List, ProgressiveBitlist, ProgressiveList, Ssz, U256,
    UNBOUNDED, Vector, container, decode, decoded_value_bytes, encode, hash_tree_root, value_bytes,
};

container! {
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Fixed {
        pub a: u8,
        pub b: u64,
        pub c: bool,
        pub d: ByteVector<3>,
        pub e: u32,
        pub f: U256,
        pub g: Bitvector<12>,
        pub h: Vector<u32, 3>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Inner {
        pub a: u8,
        pub b: ByteList<4>,
        pub c: ByteList<4>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Outer {
        pub x: u8,
        pub bytes_1: ByteList<10>,
        pub bytes_2: ByteList<10>,
        pub bits: Bitlist<9>,
        pub inner: Inner,
        pub fixed: Fixed,
        pub words: List<u64, 4>,
        pub small: List<u8, 5>,
        pub inners: List<Inner, 3>,
        pub fixeds: List<Fixed, 3>,
        pub strings: Vector<ByteList<4>, 2>,
        pub lists: List<List<u32, 3>, 3>,
        pub tail: u32,
    }

    #[active_fields(width = 7, gaps = [1, 4])]
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Progressive {
        pub a: u64,
        pub items: ProgressiveList<Inner, 4>,
        pub bits: ProgressiveBitlist<UNBOUNDED>,
        pub raw: ProgressiveList<u8, UNBOUNDED>,
        pub outer: Outer,
    }
}

fn check<T: Ssz + PartialEq + core::fmt::Debug>(value: &T) {
    let encoding = encode(value).expect("encodes");
    assert_eq!(
        value_bytes(value).expect("lays out"),
        decoded_value_bytes::<T>(&encoding).expect("asm-ssz decodes"),
        "Rust layout differs from asm-ssz's"
    );
    assert_eq!(&decode::<T>(&encoding).expect("decodes"), value);
    hash_tree_root(value).expect("hashes");
}

fn fixed(seed: u8) -> Fixed {
    let mut g = Bitvector::default();
    g.set(usize::from(seed % 12), true);
    Fixed {
        a: seed,
        b: u64::from(seed) << 40 | 7,
        c: seed % 2 == 1,
        d: ByteVector([seed, 2, 3]),
        e: 0xdead_0000 | u32::from(seed),
        f: U256([seed; 32]),
        g,
        h: vec![1, u32::from(seed), 3]
            .try_into()
            .expect("three entries"),
    }
}

fn inner(seed: u8) -> Inner {
    Inner {
        a: seed,
        b: ByteList(vec![seed; usize::from(seed % 5)]),
        c: ByteList(vec![0xcc; usize::from((seed + 1) % 5)]),
    }
}

fn outer(seed: u8) -> Outer {
    Outer {
        x: seed,
        bytes_1: ByteList(vec![1; usize::from(seed % 11)]),
        bytes_2: ByteList(vec![2; usize::from((seed + 3) % 11)]),
        bits: Bitlist::from_bools(&vec![true; usize::from(seed % 10)]),
        inner: inner(seed),
        fixed: fixed(seed),
        words: (0..u64::from(seed % 5)).collect::<Vec<_>>().into(),
        small: vec![9; usize::from(seed % 6)].into(),
        inners: (0..seed % 4).map(inner).collect::<Vec<_>>().into(),
        fixeds: (0..seed % 4).map(fixed).collect::<Vec<_>>().into(),
        strings: vec![ByteList(vec![5; usize::from(seed % 5)]), ByteList(vec![])]
            .try_into()
            .expect("two entries"),
        lists: (0..seed % 4)
            .map(|i| vec![u32::from(i); usize::from(i)].into())
            .collect::<Vec<_>>()
            .into(),
        tail: 0xffff_ff00 | u32::from(seed),
    }
}

#[test]
fn rust_layout_matches_asm_ssz() {
    check(&Fixed::default());
    check(&Outer::default());
    check(&Progressive::default());
    for seed in 0..40u8 {
        check(&fixed(seed));
        check(&inner(seed));
        check(&outer(seed));
        check(&Progressive {
            a: u64::from(seed),
            items: (0..seed % 5).map(inner).collect::<Vec<_>>().into(),
            bits: ProgressiveBitlist::from_bools(&vec![seed % 3 == 0; usize::from(seed) * 7]),
            raw: vec![seed; usize::from(seed) * 3].into(),
            outer: outer(seed),
        });
        check(&List::<Outer, 8>::from(
            (0..seed % 9).map(outer).collect::<Vec<_>>(),
        ));
        check(&ByteList::<64>(vec![seed; usize::from(seed)]));
        check(&Bitlist::<300>::from_bools(&vec![
            true;
            usize::from(seed) * 7
        ]));
    }
}

#[test]
fn a_value_over_its_limit_is_refused_before_asm_ssz_sees_it() {
    let over = List::<u64, 2>::from(vec![1, 2, 3]);
    assert!(matches!(
        encode(&over),
        Err(verity_ssz::Error::Limit {
            limit: 2,
            actual: 3
        })
    ));
    assert!(hash_tree_root(&over).is_err());

    let over = ProgressiveList::<u64, 2>::from(vec![1, 2, 3]);
    assert!(encode(&over).is_err());
    // The encoding itself is a valid unbounded progressive list; the declared limit refuses it.
    let encoding = encode(&ProgressiveList::<u64, UNBOUNDED>::from(vec![1, 2, 3])).expect("ok");
    assert!(matches!(
        decode::<ProgressiveList<u64, 2>>(&encoding),
        Err(verity_ssz::Error::Limit {
            limit: 2,
            actual: 3
        })
    ));
}

#[test]
fn known_roots() {
    // hash_tree_root(uint64(0)) is the zero chunk; a Checkpoint-shaped container of two zero
    // chunks is sha256(0^64).
    assert_eq!(hash_tree_root(&0u64).expect("hashes"), [0u8; 32]);
    container! {
        struct Pair { a: u64, b: ByteVector<32> }
    }
    let root = hash_tree_root(&Pair {
        a: 0,
        b: ByteVector::ZERO,
    })
    .expect("hashes");
    assert_eq!(
        root[..4],
        [0xf5, 0xa5, 0xfd, 0x42],
        "sha256 of 64 zero bytes starts f5a5fd42"
    );
}
