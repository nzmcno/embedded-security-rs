//! Bounded record iteration and message-level structural validation.

use core::iter::FusedIterator;

use crate::error::{ChunkViolation, Error};
use crate::record::{parse_record, Record, Tnf};

/// Caller-supplied resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Maximum number of records accepted in one message (nested Smart Poster
    /// messages are limited separately with the same value).
    pub max_records: u16,
    /// Maximum accepted PAYLOAD_LENGTH of a single record, checked before
    /// slicing.
    pub max_payload_len: u32,
}

impl Limits {
    /// Default maximum record count.
    pub const DEFAULT_MAX_RECORDS: u16 = 32;
    /// Default maximum payload length (8 KiB, larger than common Type 2 tags).
    pub const DEFAULT_MAX_PAYLOAD_LEN: u32 = 8192;

    /// Limits with the documented defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_records: Self::DEFAULT_MAX_RECORDS,
            max_payload_len: Self::DEFAULT_MAX_PAYLOAD_LEN,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

/// Lazy, bounded iterator over the records in a byte slice.
///
/// It checks each record's framing only (see [`parse_record`]); it does not
/// enforce MB/ME/chunk rules — use [`validate_message`] for that. Iteration
/// ends when the input is exhausted. After the first error it yields that
/// error once and then `None`.
#[derive(Debug, Clone)]
pub struct Records<'a> {
    input: &'a [u8],
    offset: usize,
    index: u16,
    limits: Limits,
    done: bool,
}

/// Creates a bounded record iterator over `input`.
#[must_use]
pub fn records<'a>(input: &'a [u8], limits: &Limits) -> Records<'a> {
    Records {
        input,
        offset: 0,
        index: 0,
        limits: *limits,
        done: false,
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.offset >= self.input.len() {
            self.done = true;
            return None;
        }
        if self.index >= self.limits.max_records {
            self.done = true;
            return Some(Err(Error::TooManyRecords {
                limit: self.limits.max_records,
            }));
        }
        match parse_record(self.input, self.offset, self.limits.max_payload_len) {
            Ok(record) => match self.offset.checked_add(record.encoded_len()) {
                Some(next) => {
                    self.offset = next;
                    self.index = self.index.saturating_add(1);
                    Some(Ok(record))
                }
                None => {
                    self.done = true;
                    Some(Err(Error::LengthOverflow {
                        offset: self.offset,
                    }))
                }
            },
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for Records<'_> {}

/// Result of a successful structural validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MessageSummary {
    /// Number of records (each chunk counts as one record).
    pub record_count: u16,
    /// Number of chunked payloads (initial chunk + continuations count once).
    pub chunk_sequences: u16,
    /// Total encoded length; always equals the input length on success.
    pub total_len: usize,
}

/// Validates the structure of one complete NDEF message.
///
/// Rules checked (paraphrased from the NDEF Technical Specification):
///
/// - the first record has MB, no later record has MB;
/// - exactly the last record has ME and no bytes follow it;
/// - TNF 0x07 is not used;
/// - TNF Empty records have zero type, ID and payload lengths;
/// - TNF Unknown records have a zero type length;
/// - TNF Unchanged is used only for continuation chunks;
/// - continuation chunks use TNF Unchanged, a zero type length and no ID;
/// - a chunked payload is terminated before ME;
/// - at most `limits.max_records` records, each within `limits.max_payload_len`.
///
/// # Errors
///
/// The first violation found, in record order. See [`Error`].
pub fn validate_message(input: &[u8], limits: &Limits) -> Result<MessageSummary, Error> {
    if input.is_empty() {
        return Err(Error::Empty);
    }
    let mut offset = 0_usize;
    let mut count = 0_u16;
    let mut chunk_sequences = 0_u16;
    let mut in_chunk = false;
    loop {
        if offset >= input.len() {
            return Err(Error::MissingMessageEnd);
        }
        if count >= limits.max_records {
            return Err(Error::TooManyRecords {
                limit: limits.max_records,
            });
        }
        let record = parse_record(input, offset, limits.max_payload_len)?;
        let index = count;
        let header = record.header();
        if index == 0 && !header.mb() {
            return Err(Error::MissingMessageBegin);
        }
        if index > 0 && header.mb() {
            return Err(Error::UnexpectedMessageBegin { record: index });
        }
        match record.tnf() {
            Tnf::Reserved => return Err(Error::ReservedTnf { record: index }),
            Tnf::Empty => {
                if !record.type_field().is_empty()
                    || !record.id().is_empty()
                    || !record.payload().is_empty()
                {
                    return Err(Error::InvalidEmptyRecord { record: index });
                }
            }
            Tnf::Unknown => {
                if !record.type_field().is_empty() {
                    return Err(Error::TypeLengthNotZero { record: index });
                }
            }
            Tnf::Unchanged => {
                if !in_chunk {
                    return Err(Error::UnchangedOutsideChunk { record: index });
                }
            }
            Tnf::WellKnown | Tnf::MediaType | Tnf::AbsoluteUri | Tnf::External => {}
        }
        if in_chunk {
            // Middle or terminating chunk.
            let violation = if record.tnf() != Tnf::Unchanged {
                Some(ChunkViolation::TnfNotUnchanged)
            } else if !record.type_field().is_empty() {
                Some(ChunkViolation::TypeLengthNotZero)
            } else if header.il() {
                Some(ChunkViolation::IdPresent)
            } else {
                None
            };
            if let Some(violation) = violation {
                return Err(Error::InvalidChunk {
                    record: index,
                    violation,
                });
            }
            if !header.cf() {
                in_chunk = false;
            }
        } else if header.cf() {
            // Initial chunk (TNF Unchanged was rejected above).
            in_chunk = true;
            chunk_sequences = chunk_sequences.saturating_add(1);
        }
        count = count.saturating_add(1);
        offset = offset
            .checked_add(record.encoded_len())
            .ok_or(Error::LengthOverflow { offset })?;
        if header.me() {
            if in_chunk {
                return Err(Error::UnterminatedChunk { record: index });
            }
            if offset != input.len() {
                return Err(Error::TrailingBytes { offset });
            }
            return Ok(MessageSummary {
                record_count: count,
                chunk_sequences,
                total_len: offset,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    // Short-record builder: header, type length 1, 1-octet payload length, type, payload.
    fn short(header: u8, ty: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(header);
        v.push(1);
        v.push(u8::try_from(payload.len()).unwrap());
        v.push(ty);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn single_record_ok() {
        let msg = short(0xD1, b'U', &[0x04, b'a']);
        let s = validate_message(&msg, &Limits::new()).unwrap();
        assert_eq!(s.record_count, 1);
        assert_eq!(s.chunk_sequences, 0);
        assert_eq!(s.total_len, msg.len());
    }

    #[test]
    fn empty_input() {
        assert_eq!(validate_message(&[], &Limits::new()), Err(Error::Empty));
    }

    #[test]
    fn missing_mb() {
        // 0x51 = ME | SR | TNF 1
        let msg = short(0x51, b'U', &[0x00]);
        assert_eq!(validate_message(&msg, &Limits::new()), Err(Error::MissingMessageBegin));
    }

    #[test]
    fn second_mb_rejected() {
        // first: MB|SR (0x91), second: MB|ME|SR (0xD1)
        let mut msg = short(0x91, b'U', &[0x00]);
        msg.extend(short(0xD1, b'U', &[0x00]));
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::UnexpectedMessageBegin { record: 1 })
        );
    }

    #[test]
    fn missing_me() {
        let msg = short(0x91, b'U', &[0x00]);
        assert_eq!(validate_message(&msg, &Limits::new()), Err(Error::MissingMessageEnd));
    }

    #[test]
    fn trailing_bytes() {
        let mut msg = short(0xD1, b'U', &[0x00]);
        let len = msg.len();
        msg.push(0x00);
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::TrailingBytes { offset: len })
        );
    }

    #[test]
    fn reserved_tnf() {
        // MB|ME|SR|TNF7 = 0xD7
        let msg = short(0xD7, b'x', &[]);
        assert_eq!(validate_message(&msg, &Limits::new()), Err(Error::ReservedTnf { record: 0 }));
    }

    #[test]
    fn empty_tnf_rules() {
        // MB|ME|SR|TNF0, all lengths 0: valid.
        assert!(validate_message(&[0xD0, 0x00, 0x00], &Limits::new()).is_ok());
        // Non-zero payload length: invalid.
        assert_eq!(
            validate_message(&[0xD0, 0x00, 0x01, 0xAA], &Limits::new()),
            Err(Error::InvalidEmptyRecord { record: 0 })
        );
    }

    #[test]
    fn unknown_tnf_requires_zero_type_length() {
        // MB|ME|SR|TNF5 = 0xD5 with type 'x'
        let msg = short(0xD5, b'x', &[]);
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::TypeLengthNotZero { record: 0 })
        );
        assert!(validate_message(&[0xD5, 0x00, 0x01, 0xAA], &Limits::new()).is_ok());
    }

    #[test]
    fn unchanged_outside_chunk() {
        // MB|ME|SR|TNF6 = 0xD6, type len 0, payload len 0
        assert_eq!(
            validate_message(&[0xD6, 0x00, 0x00], &Limits::new()),
            Err(Error::UnchangedOutsideChunk { record: 0 })
        );
    }

    #[test]
    fn valid_chunk_sequence() {
        // initial: MB|CF|SR|TNF2 = 0x80|0x20|0x10|0x02 = 0xB2, type 't', payload "ab"
        let mut msg = short(0xB2, b't', b"ab");
        // middle: CF|SR|TNF6 = 0x36, type len 0, payload "cd"
        msg.extend_from_slice(&[0x36, 0x00, 0x02, b'c', b'd']);
        // terminating: ME|SR|TNF6 = 0x56, payload "e"
        msg.extend_from_slice(&[0x56, 0x00, 0x01, b'e']);
        let s = validate_message(&msg, &Limits::new()).unwrap();
        assert_eq!(s.record_count, 3);
        assert_eq!(s.chunk_sequences, 1);
    }

    #[test]
    fn middle_chunk_wrong_tnf() {
        let mut msg = short(0xB2, b't', b"ab");
        // ME|SR|TNF2 = 0x52 instead of TNF6
        msg.extend(short(0x52, b't', b"c"));
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::InvalidChunk {
                record: 1,
                violation: ChunkViolation::TnfNotUnchanged
            })
        );
    }

    #[test]
    fn middle_chunk_with_type() {
        let mut msg = short(0xB2, b't', b"ab");
        // ME|SR|TNF6 with type len 1
        msg.extend(short(0x56, b't', b"c"));
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::InvalidChunk {
                record: 1,
                violation: ChunkViolation::TypeLengthNotZero
            })
        );
    }

    #[test]
    fn middle_chunk_with_id() {
        let mut msg = short(0xB2, b't', b"ab");
        // ME|SR|IL|TNF6 = 0x5E, type len 0, payload len 0, id len 0
        msg.extend_from_slice(&[0x5E, 0x00, 0x00, 0x00]);
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::InvalidChunk {
                record: 1,
                violation: ChunkViolation::IdPresent
            })
        );
    }

    #[test]
    fn unterminated_chunk() {
        // MB|ME|CF|SR|TNF2 = 0xF2
        let msg = short(0xF2, b't', b"ab");
        assert_eq!(
            validate_message(&msg, &Limits::new()),
            Err(Error::UnterminatedChunk { record: 0 })
        );
    }

    #[test]
    fn record_limit_boundaries() {
        // n records: first MB|SR (0x91), middle SR (0x11), last ME|SR (0x51); n == 1 uses 0xD1.
        fn build(n: usize) -> Vec<u8> {
            let mut v = Vec::new();
            for i in 0..n {
                let mut h = 0x11_u8;
                if i == 0 {
                    h |= 0x80;
                }
                if i + 1 == n {
                    h |= 0x40;
                }
                v.extend(short(h, b'U', &[0x00]));
            }
            v
        }
        let mut limits = Limits::new();
        limits.max_records = 3;
        assert!(validate_message(&build(2), &limits).is_ok());
        assert!(validate_message(&build(3), &limits).is_ok());
        assert_eq!(
            validate_message(&build(4), &limits),
            Err(Error::TooManyRecords { limit: 3 })
        );
        limits.max_records = 0;
        assert_eq!(
            validate_message(&build(1), &limits),
            Err(Error::TooManyRecords { limit: 0 })
        );
    }

    #[test]
    fn iterator_stops_after_error() {
        let bytes = [0xD1, 0x01, 0x05, b'U']; // truncated payload
        let mut it = records(&bytes, &Limits::new());
        assert_eq!(it.next(), Some(Err(Error::Truncated { offset: 0 })));
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);
    }

    #[test]
    fn iterator_yields_all_records() {
        let mut msg = short(0x91, b'U', &[0x00]);
        msg.extend(short(0x51, b'T', &[0x00]));
        let types: Vec<&[u8]> = records(&msg, &Limits::new())
            .map(|r| r.unwrap().type_field())
            .collect();
        assert_eq!(types, [b"U".as_slice(), b"T".as_slice()]);
    }
}
