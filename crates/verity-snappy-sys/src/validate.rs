//! Check native result shapes without duplicating the native algorithms.

use std::io;

use crate::{NativeResult, malformed};

pub(super) fn scalar(result: NativeResult, count: usize, max: u64) -> io::Result<u64> {
    let NativeResult {
        status,
        words: [reported, value, consumed],
    } = result;
    if status == 0 && reported == 0 && value <= max && consumed == count as u64 {
        return Ok(value);
    }
    Err(io::Error::other("invalid Snappy scalar result"))
}

pub(super) fn length(result: NativeResult, input_len: usize) -> io::Result<usize> {
    let NativeResult {
        status,
        words: [reported, value, count],
    } = result;
    match (status, reported) {
        (0, 0)
            if value <= u64::from(u32::MAX) && (1..=5.min(input_len as u64)).contains(&count) =>
        {
            Ok(value as usize)
        }
        (1, 1) if value == 0 && count == 0 => Err(malformed("invalid Snappy block length")),
        _ => Err(io::Error::other("invalid Snappy length result")),
    }
}

pub(super) fn decoded(result: NativeResult, input_len: usize, output_len: usize) -> io::Result<()> {
    let NativeResult {
        status,
        words: [reported, written, consumed],
    } = result;
    match (status, reported) {
        (0, 0) if written == output_len as u64 && consumed == input_len as u64 => Ok(()),
        (1, 1) if written <= output_len as u64 && consumed == 0 => {
            Err(malformed("invalid Snappy block"))
        }
        (2, 2) if written == 0 && consumed == 0 => {
            Err(malformed("Snappy block exceeds output capacity"))
        }
        _ => Err(io::Error::other("invalid Snappy decompression result")),
    }
}

#[cfg(kani)]
mod harnesses {
    use super::*;

    #[kani::proof]
    fn every_valid_length_result_is_accepted() {
        let value: u32 = kani::any();
        let count: u64 = kani::any();
        let input_len: usize = kani::any();
        kani::assume((1..=5).contains(&count) && count <= input_len as u64);
        let result = NativeResult {
            status: 0,
            words: [0, value.into(), count],
        };
        assert!(matches!(length(result, input_len), Ok(n) if n == value as usize));
    }

    #[kani::proof]
    fn every_valid_scalar_result_is_accepted() {
        let value: u64 = kani::any();
        let max: u64 = kani::any();
        kani::assume(value <= max);
        let count: usize = kani::any();
        let result = NativeResult {
            status: 0,
            words: [0, value, count as u64],
        };
        assert!(matches!(scalar(result, count, max), Ok(v) if v == value));
    }

    #[kani::proof]
    fn every_complete_decode_result_is_accepted() {
        let input_len: usize = kani::any();
        let output_len: usize = kani::any();
        let result = NativeResult {
            status: 0,
            words: [0, output_len as u64, input_len as u64],
        };
        assert!(decoded(result, input_len, output_len).is_ok());
    }
}
