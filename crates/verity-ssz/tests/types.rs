//! The collection types' own behavior, and the type definitions asm-ssz cannot describe.

use verity_ssz::{
    Bitlist, Bitvector, ByteList, ByteVector, Error, List, ProgressiveBitlist, Status, TypeDef,
    Vector, active_fields, decode,
    descriptor::{DescriptorError, build},
    encode,
};

#[test]
fn bit_strings() {
    let mut bits = Bitlist::<16>::zeros(3);
    assert_eq!(
        (bits.len(), bits.is_empty(), bits.count_ones()),
        (3, false, 0)
    );
    bits.set(1, true);
    bits.push(true);
    bits.push(false);
    assert_eq!(
        bits.iter().collect::<Vec<_>>(),
        [false, true, false, true, false]
    );
    assert_eq!(bits.as_bytes(), [0b0_1010]);
    assert!(!bits.get(99));
    bits.set(1, false);
    assert_eq!(format!("{bits:?}"), "00010");
    // The delimiter bit follows the last bit.
    assert_eq!(encode(&bits).expect("encodes"), [0b10_1000]);

    let vector = Bitvector::<4>::from_bools([true, false, false, true]);
    assert_eq!(encode(&vector).expect("encodes"), [0b1001]);
    assert_eq!(decode::<Bitvector<4>>(&[0b1001]).expect("decodes"), vector);
    assert_eq!(format!("{vector:?}"), "1001");
    assert_eq!(Bitvector::<4>::default().count_ones(), 0);

    let progressive = ProgressiveBitlist::<2>::from_bools(&[true, true, true]);
    assert_eq!(
        encode(&progressive),
        Err(Error::Limit {
            limit: 2,
            actual: 3
        })
    );
}

#[test]
fn byte_strings_and_sequences() {
    let root = ByteVector::<4>::from([0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(format!("{root} {root:?}"), "0xdeadbeef 0xdeadbeef");
    assert_eq!((root.as_bytes(), root.as_ref()), (&root.0[..], &root.0[..]));
    assert_eq!(ByteVector::<4>::default(), ByteVector::ZERO);
    assert_eq!(format!("{:?}", ByteList::<8>(vec![1, 2])), "0x0102");

    let mut vector: Vector<u64, 3> = Vector::default();
    vector[1] = 7;
    for entry in vector.iter_mut() {
        *entry += 1;
    }
    assert_eq!(vector.as_slice(), [1, 8, 1]);
    assert_eq!(vector.iter().sum::<u64>(), 10);
    assert_eq!(format!("{vector:?}"), "[1, 8, 1]");
    assert!(Vector::<u64, 3>::try_from(vec![1, 2]).is_err());

    let mut list = List::<u64, 4>::default();
    list.push(5);
    assert_eq!((list.len(), format!("{list:?}")), (1, "[5]".to_owned()));
}

#[test]
fn refusals_carry_the_asm_ssz_status() {
    // A boolean byte of 2 is not a bit.
    let refused = decode::<bool>(&[2]).expect_err("refused");
    assert_eq!(refused, Error::Refused(Status(16)));
    assert_eq!(refused.to_string(), "asm-ssz status 16 (NOT_A_BIT)");
    // Over the limit of a bounded list: asm-ssz itself refuses.
    let encoding = [0u8; 24];
    assert_eq!(
        decode::<List<u64, 2>>(&encoding),
        Err(Error::Refused(Status(17)))
    );
    assert_eq!(Status(17).name(), "LIMIT");
    assert_eq!(Status(999).name(), "UNKNOWN");
    assert!(
        Error::Limit {
            limit: 1,
            actual: 2
        }
        .to_string()
        .contains("at most 1")
    );
}

#[test]
fn types_outside_asm_ssz_scope_have_no_descriptor() {
    let uint = |width| TypeDef::Uint(width);
    let cases = [
        (uint(2), DescriptorError::UintWidth(2)),
        (TypeDef::ByteVector(0), DescriptorError::ZeroLength),
        (TypeDef::BitVector(0), DescriptorError::ZeroLength),
        (
            TypeDef::Vector(Box::new(uint(8)), 0),
            DescriptorError::ZeroLength,
        ),
        (
            TypeDef::BitVector(u64::MAX),
            DescriptorError::BitLength(u64::MAX),
        ),
        (
            TypeDef::BitList(u64::MAX),
            DescriptorError::BitLength(u64::MAX),
        ),
        (TypeDef::Container(vec![]), DescriptorError::EmptyContainer),
        (
            TypeDef::List(Box::new(TypeDef::ByteVector(32)), u64::MAX),
            DescriptorError::TooManyChunks,
        ),
        (
            // Two fields, one active position.
            TypeDef::ProgressiveContainer(vec![uint(8), uint(8)], active_fields(1, &[])),
            DescriptorError::ActiveFields,
        ),
        (
            // The last position is a gap.
            TypeDef::ProgressiveContainer(vec![uint(8)], active_fields(2, &[1])),
            DescriptorError::ActiveFields,
        ),
    ];
    for (def, expected) in cases {
        let error = build(&def).expect_err("no descriptor");
        assert_eq!(error, expected);
        assert!(!error.to_string().is_empty());
        assert!(
            Error::from(error)
                .to_string()
                .starts_with("no type descriptor")
        );
    }

    // Thirteen nested lists are one level too many.
    let mut nested = uint(8);
    for _ in 0..12 {
        nested = TypeDef::List(Box::new(nested), 2);
    }
    assert_eq!(
        build(&nested).expect_err("too deep"),
        DescriptorError::TooManyLevels(13)
    );

    // The descriptor's first word is its own size.
    let descriptor = build(&uint(8)).expect("builds");
    let bytes = descriptor.to_bytes();
    assert_eq!(
        u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes")),
        bytes.len() as u64
    );
}
