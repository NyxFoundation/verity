//! Independent test-only Rust projection of the agreed protobuf contract.

use std::ops::Range;
use verity_consensus_sys::TopicSubscriptionError as Error;

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    groups: Vec<u64>,
    topic: Option<Range<usize>>,
}

impl Cursor<'_> {
    fn varint(&mut self) -> Result<u64, Error> {
        let mut value = 0;
        for index in 0..10 {
            let byte = *self.bytes.get(self.offset).ok_or(Error::Malformed)?;
            self.offset += 1;
            if index == 9 && byte > 1 {
                return Err(Error::Malformed);
            }
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(Error::Malformed)
    }

    fn advance(&mut self, length: usize) -> Result<(), Error> {
        let end = self.offset.checked_add(length).ok_or(Error::Malformed)?;
        if end > self.bytes.len() {
            return Err(Error::Malformed);
        }
        self.offset = end;
        Ok(())
    }

    fn field(&mut self) -> Result<(), Error> {
        let tag = self.varint()?;
        if tag < 8 || tag > u64::from(u32::MAX) {
            return Err(Error::Malformed);
        }
        let number = tag >> 3;
        match tag & 7 {
            0 => {
                self.varint()?;
            }
            1 => self.advance(8)?,
            2 => {
                let length = self.varint()?;
                if length > i32::MAX as u64 {
                    return Err(Error::Malformed);
                }
                let start = self.offset;
                self.advance(usize::try_from(length).map_err(|_| Error::Malformed)?)?;
                if number == 1 && self.groups.is_empty() {
                    self.topic = Some(start..self.offset);
                }
            }
            3 => {
                if self.groups.len() == 100 {
                    return Err(Error::ResourceLimit);
                }
                self.groups.push(number);
            }
            4 => {
                if self.groups.pop() != Some(number) {
                    return Err(Error::Malformed);
                }
            }
            5 => self.advance(4)?,
            _ => return Err(Error::Malformed),
        }
        Ok(())
    }
}

pub fn decode(bytes: &[u8]) -> Result<&[u8], Error> {
    if bytes.len() > i32::MAX as usize {
        return Err(Error::MessageTooLarge);
    }
    let mut cursor = Cursor {
        bytes,
        offset: 0,
        groups: Vec::new(),
        topic: None,
    };
    while cursor.offset < bytes.len() {
        cursor.field()?;
    }
    if !cursor.groups.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(&bytes[cursor.topic.ok_or(Error::MissingTopic)?])
}
