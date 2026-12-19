//! SHA-256 hash chain over the canonical binary encoding (feature
//! `hash-chain`).
//!
//! `chain_hash(n) = SHA-256(chain_hash(n - 1) || canonical_body(n))`, where
//! `canonical_body` is the format-v1 body with the hash flag cleared and no
//! hash bytes, and `chain_hash(-1)` is the anchor (all zero for a fresh log).
//!
//! **Integrity, not authenticity.** The chain detects accidental corruption,
//! truncation in the middle, reordering and naive edits. Anyone who can
//! modify the records can also recompute every hash, because no key is
//! involved. Authenticity needs a keyed MAC (HMAC) or signatures over the
//! last hash, which this crate does not provide (future work).
//!
//! SHA-256 comes from RustCrypto `sha2` 0.10 (API verified against 0.10.9);
//! nothing is implemented here.

use core::fmt;

use sha2::{Digest, Sha256};

use crate::binary::{encode_body, MAX_BODY_LEN};
use crate::{EncodeError, Record};

/// Anchor of a fresh chain.
pub const GENESIS: [u8; 32] = [0u8; 32];

/// Computes the chain hash of `record` given the previous hash.
///
/// Any chain hash already stored in `record` is ignored.
///
/// # Errors
///
/// [`EncodeError::BufferTooSmall`] if the canonical body does not fit
/// [`MAX_BODY_LEN`] (unreachable for records built with this crate's API).
pub fn chain_hash(prev: &[u8; 32], record: &Record) -> Result<[u8; 32], EncodeError> {
    let mut buf = [0u8; MAX_BODY_LEN];
    let n = encode_body(record, false, &mut buf)?;
    let body = buf.get(..n).ok_or(EncodeError::BufferTooSmall)?;
    let mut hasher = Sha256::new();
    hasher.update(prev.as_slice());
    hasher.update(body);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    Ok(out)
}

/// Why chain verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChainErrorKind {
    /// The record carries no chain hash.
    MissingHash,
    /// The stored hash differs from the recomputed one.
    Mismatch,
    /// Sequence numbers are not consecutive.
    SequenceGap,
    /// Canonical encoding failed.
    Encoding,
}

/// Chain verification failure at position `index` (0-based, in iteration order).
///
/// `#[non_exhaustive]`: fields may be added later. Code outside this crate can
/// read the public fields but cannot build a `ChainError` with a struct
/// literal; it is only produced by [`verify_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ChainError {
    /// Position of the first failing record.
    pub index: usize,
    /// Failure kind.
    pub kind: ChainErrorKind,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ChainErrorKind::MissingHash => "missing chain hash",
            ChainErrorKind::Mismatch => "chain hash mismatch",
            ChainErrorKind::SequenceGap => "sequence gap",
            ChainErrorKind::Encoding => "canonical encoding failed",
        };
        write!(f, "{what} at record {}", self.index)
    }
}

impl core::error::Error for ChainError {}

/// Verifies that `records` (oldest first) form an unbroken chain starting
/// from `anchor`, with consecutive sequence numbers.
///
/// Returns the number of verified records. Comparison is not constant-time;
/// the chain is not a secret.
///
/// Tail truncation (dropping the newest records) is **not** detectable
/// without an externally kept copy of the last hash; compare the last
/// record's hash with a trusted value for that.
///
/// # Errors
///
/// The first [`ChainError`] encountered.
pub fn verify_chain<'r, I>(records: I, anchor: &[u8; 32]) -> Result<usize, ChainError>
where
    I: IntoIterator<Item = &'r Record>,
{
    let mut prev = *anchor;
    let mut prev_seq: Option<u64> = None;
    let mut count = 0usize;
    for (index, record) in records.into_iter().enumerate() {
        let Some(stored) = record.chain_hash() else {
            return Err(ChainError {
                index,
                kind: ChainErrorKind::MissingHash,
            });
        };
        if let Some(ps) = prev_seq {
            if ps.checked_add(1) != Some(record.seq()) {
                return Err(ChainError {
                    index,
                    kind: ChainErrorKind::SequenceGap,
                });
            }
        }
        let expected = chain_hash(&prev, record).map_err(|_| ChainError {
            index,
            kind: ChainErrorKind::Encoding,
        })?;
        if expected != *stored {
            return Err(ChainError {
                index,
                kind: ChainErrorKind::Mismatch,
            });
        }
        prev = *stored;
        prev_seq = Some(record.seq());
        count = index.saturating_add(1);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{binary, EventKind, Field, FieldValue, FullPolicy, Ident, Outcome, RecordLog, Sensitivity};

    fn rec(ts: u64) -> Record {
        Record::new(ts, EventKind::OPERATION_COMPLETED, Outcome::Success)
            .with_actor(Ident::new("operator-1", Sensitivity::Internal).unwrap())
            .with_field(Field::new("bytes_tx", FieldValue::U64(ts * 2), Sensitivity::Public).unwrap())
            .unwrap()
    }

    #[test]
    fn sha256_known_answer_sanity() {
        // FIPS 180-2 Appendix B.1: SHA-256("abc").
        let d = Sha256::digest(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(d.as_slice(), &expected[..]);
    }

    #[test]
    fn appended_records_verify() {
        let mut log: RecordLog<8> = RecordLog::new(FullPolicy::OverwriteOldest);
        for ts in 0..5 {
            log.append(rec(ts)).unwrap();
        }
        assert_eq!(verify_chain(log.iter(), &log.chain_anchor()), Ok(5));
        assert_eq!(log.chain_anchor(), GENESIS);
        assert_eq!(log.newest().unwrap().chain_hash(), Some(&log.last_hash()));
    }

    #[test]
    fn verification_after_eviction_uses_anchor() {
        let mut log: RecordLog<3> = RecordLog::new(FullPolicy::OverwriteOldest);
        for ts in 0..10 {
            log.append(rec(ts)).unwrap();
        }
        assert_ne!(log.chain_anchor(), GENESIS);
        assert_eq!(verify_chain(log.iter(), &log.chain_anchor()), Ok(3));
        assert_eq!(
            verify_chain(log.iter(), &GENESIS),
            Err(ChainError {
                index: 0,
                kind: ChainErrorKind::Mismatch
            })
        );
    }

    #[test]
    fn tamper_and_reorder_are_detected() {
        let mut log: RecordLog<4> = RecordLog::new(FullPolicy::RejectNew);
        for ts in 0..4 {
            log.append(rec(ts)).unwrap();
        }
        // Encode, flip one timestamp bit in the second frame, decode.
        let mut buf = [0u8; 4 * binary::MAX_FRAME_LEN];
        let n = binary::encode_all(log.iter(), &mut buf).unwrap();
        let first_len = binary::encoded_len(log.get(0).unwrap());
        // Timestamp low byte sits at frame offset 12.
        buf[first_len + 12] ^= 0x01;
        let tampered: std::vec::Vec<Record> =
            binary::frames(&buf[..n]).map(Result::unwrap).collect();
        assert_eq!(
            verify_chain(tampered.iter(), &GENESIS),
            Err(ChainError {
                index: 1,
                kind: ChainErrorKind::Mismatch
            })
        );

        let mut reordered: std::vec::Vec<Record> = log.iter().cloned().collect();
        reordered.swap(1, 2);
        assert_eq!(
            verify_chain(reordered.iter(), &GENESIS).map_err(|e| e.index),
            Err(1)
        );

        let mut gap: std::vec::Vec<Record> = log.iter().cloned().collect();
        gap.remove(1);
        assert_eq!(
            verify_chain(gap.iter(), &GENESIS),
            Err(ChainError {
                index: 1,
                kind: ChainErrorKind::SequenceGap
            })
        );
    }

    #[test]
    fn missing_hash_detected() {
        let r = rec(1);
        assert_eq!(
            verify_chain([&r], &GENESIS),
            Err(ChainError {
                index: 0,
                kind: ChainErrorKind::MissingHash
            })
        );
        assert_eq!(verify_chain(core::iter::empty(), &GENESIS), Ok(0));
    }

    #[test]
    fn binary_round_trip_preserves_chain() {
        let mut log: RecordLog<4> = RecordLog::new(FullPolicy::RejectNew);
        for ts in 0..4 {
            log.append(rec(ts)).unwrap();
        }
        let mut buf = [0u8; 4 * binary::MAX_FRAME_LEN];
        let n = binary::encode_all(log.iter(), &mut buf).unwrap();
        let decoded: std::vec::Vec<Record> = binary::frames(&buf[..n]).map(Result::unwrap).collect();
        assert_eq!(verify_chain(decoded.iter(), &GENESIS), Ok(4));
    }

    #[test]
    fn resume_continues_chain() {
        let mut a: RecordLog<4> = RecordLog::new(FullPolicy::RejectNew);
        a.append(rec(1)).unwrap();
        a.append(rec(2)).unwrap();
        let mut b: RecordLog<4> = RecordLog::resume(FullPolicy::RejectNew, a.next_seq(), a.last_hash());
        b.append(rec(3)).unwrap();
        let all: std::vec::Vec<&Record> = a.iter().chain(b.iter()).collect();
        assert_eq!(verify_chain(all, &GENESIS), Ok(3));
    }
}
