//! The persisted state and its byte format.
//!
//! 128 bytes, all integers little-endian:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | magic `EATH` |
//! | 4 | 1 | version, [`FORMAT_VERSION`] |
//! | 5 | 1 | number of buckets |
//! | 6 | 1 | bit i: history of bucket i is unknown |
//! | 7 | 1 | bit 0: locked by recovery; other bits zero |
//! | 8 | 8 | sequence number |
//! | 16 | 4 | total failures |
//! | 20 | 8 x 12 | per bucket: failures (4), wall-clock time of the last attempt (8) |
//! | 116 | 8 | zero |
//! | 124 | 4 | CRC-32 of bytes 0 to 123 |
//!
//! Later versions must keep the length and the positions of magic, version and
//! CRC, so that an unknown version can be told from damage.

use crate::DecodeError;

/// Length of a persisted record in bytes.
pub const RECORD_LEN: usize = 128;

/// Largest number of buckets.
pub const MAX_BUCKETS: usize = 8;

/// Version of the record format that this crate writes and reads.
pub const FORMAT_VERSION: u8 = 1;

const MAGIC: [u8; 4] = *b"EATH";
const VERSION_AT: usize = 4;
const SEQUENCE_AT: usize = 8;
const TOTAL_AT: usize = 16;
const BUCKETS_AT: usize = 20;
const BUCKET_LEN: usize = 12;
const CRC_AT: usize = RECORD_LEN - 4;
const FLAG_LOCKED: u8 = 1;

const _: () = assert!(BUCKETS_AT + MAX_BUCKETS * BUCKET_LEN <= CRC_AT);

/// The bytes to persist, exactly [`RECORD_LEN`] long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a record has no effect until it is written to storage"]
pub struct Record {
    bytes: [u8; RECORD_LEN],
    sequence: u64,
}

impl Record {
    /// The bytes to write.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; RECORD_LEN] {
        &self.bytes
    }

    /// Number of this change. A caller with a monotonic counter advances it to
    /// this value *after* the record was written and before the credential is
    /// checked. See [`StoredState::require_sequence`].
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
}

/// Persistent part of one bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct StoredBucket {
    /// Consecutive failures, including attempts without a known result.
    pub(crate) failures: u32,
    /// The state was lost: every attempt waits the longest delay.
    pub(crate) history_unknown: bool,
    /// Trusted wall-clock time of the last attempt, never `Some(0)`.
    pub(crate) attempt_wall_ms: Option<u64>,
}

/// Decoded state of a throttle with `B` buckets.
///
/// `Debug` shows counters and times; there is nothing secret in it.
#[derive(Debug, PartialEq, Eq)]
pub struct StoredState<const B: usize> {
    pub(crate) sequence: u64,
    pub(crate) total_failures: u32,
    pub(crate) locked: bool,
    pub(crate) buckets: [StoredBucket; B],
}

/// One of two alternately written storage slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Slot {
    /// The first slot.
    First,
    /// The second slot.
    Second,
}

impl Slot {
    /// The slot to overwrite next.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }

    /// 0 for the first, 1 for the second slot.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::First => 0,
            Self::Second => 1,
        }
    }
}

impl<const B: usize> StoredState<B> {
    /// State without any failure.
    pub(crate) fn empty() -> Self {
        const { assert!(B >= 1 && B <= MAX_BUCKETS, "1 to 8 buckets are supported") };
        Self {
            sequence: 0,
            total_failures: 0,
            locked: false,
            buckets: [StoredBucket::default(); B],
        }
    }

    /// Decodes one record.
    ///
    /// The checksum detects accidental damage only. Anyone who can write the
    /// storage can also compute it.
    ///
    /// # Errors
    ///
    /// Any input other than an intact record of this format with `B` buckets,
    /// see [`DecodeError`]. An error never means "no failures".
    pub fn decode(input: &[u8]) -> Result<Self, DecodeError> {
        const { assert!(B >= 1 && B <= MAX_BUCKETS, "1 to 8 buckets are supported") };
        let bytes: &[u8; RECORD_LEN] = input.try_into().map_err(|_| DecodeError::WrongLength)?;
        if bytes.iter().all(|&byte| byte == 0xFF) {
            return Err(DecodeError::Erased);
        }
        if take::<4>(bytes, 0) != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        if checksum(bytes) != u32::from_le_bytes(take(bytes, CRC_AT)) {
            return Err(DecodeError::BadChecksum);
        }
        let [version, count, unknown, flags] = take::<4>(bytes, VERSION_AT);
        if version != FORMAT_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        if usize::from(count) != B {
            return Err(DecodeError::BucketCountMismatch { stored: count });
        }
        let unused_buckets = (u32::from(unknown) >> B) != 0;
        let unused_flags = flags & !FLAG_LOCKED != 0;
        let unused_bytes = bytes
            .iter()
            .take(CRC_AT)
            .skip(BUCKETS_AT + B * BUCKET_LEN)
            .any(|&byte| byte != 0);
        if unused_buckets || unused_flags || unused_bytes {
            return Err(DecodeError::InvalidField);
        }
        Ok(Self {
            sequence: u64::from_le_bytes(take(bytes, SEQUENCE_AT)),
            total_failures: u32::from_le_bytes(take(bytes, TOTAL_AT)),
            locked: flags & FLAG_LOCKED != 0,
            buckets: core::array::from_fn(|index| {
                let at = BUCKETS_AT + index * BUCKET_LEN;
                let wall_ms = u64::from_le_bytes(take(bytes, at + 4));
                StoredBucket {
                    failures: u32::from_le_bytes(take(bytes, at)),
                    history_unknown: (u32::from(unknown) >> index) & 1 != 0,
                    attempt_wall_ms: (wall_ms != 0).then_some(wall_ms),
                }
            }),
        })
    }

    /// Decodes two alternately written slots and returns the newer state with
    /// its slot. Write the next record to [`Slot::other`]. Change to the other
    /// slot only after a write that succeeded; after an error write to the same
    /// slot again, because the other one holds the last good record.
    ///
    /// A damaged or erased slot next to a valid one is taken for an interrupted
    /// write. No credential was checked for it, so the valid slot is used.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Erased`] only if both slots are erased. A slot that is
    /// intact but not usable (for example of another version) is an error even
    /// if the other one is valid, because it may be the newer one. After
    /// choosing a [`Recovery`](crate::Recovery), write
    /// [`Throttle::record`](crate::Throttle::record) to **both** slots, first to
    /// one that [`decode`](Self::decode) still accepts, if there is one. In the
    /// other order, a power cut during the recovery leaves that older state as
    /// the only or the newest valid one, and it is used at the next boot.
    pub fn decode_newest(first: &[u8], second: &[u8]) -> Result<(Slot, Self), DecodeError> {
        match (Self::decode(first), Self::decode(second)) {
            (Ok(a), Ok(b)) => {
                if b.sequence > a.sequence {
                    Ok((Slot::Second, b))
                } else {
                    Ok((Slot::First, a))
                }
            }
            (Ok(a), Err(error)) if error.is_damage() => Ok((Slot::First, a)),
            (Err(error), Ok(b)) if error.is_damage() => Ok((Slot::Second, b)),
            (Ok(_), Err(error)) | (Err(error), Ok(_)) => Err(error),
            (Err(a), Err(b)) => {
                // Report the slot that says most: intact but unusable, then
                // damaged, then erased.
                let prefer_second =
                    a.is_damage() && (!b.is_damage() || a == DecodeError::Erased);
                Err(if prefer_second { b } else { a })
            }
        }
    }

    /// Number of the change that wrote this state.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Accepts the state only if its sequence number is at least `minimum`, the
    /// value of a monotonic counter that an attacker cannot turn back.
    ///
    /// Without such a counter, replacing the storage content by an older valid
    /// copy is not detected.
    ///
    /// # Errors
    ///
    /// [`DecodeError::RolledBack`] if the state is older.
    pub fn require_sequence(self, minimum: u64) -> Result<Self, DecodeError> {
        if self.sequence < minimum {
            return Err(DecodeError::RolledBack { stored: self.sequence, minimum });
        }
        Ok(self)
    }

    pub(crate) fn encode(&self) -> Record {
        let mut bytes = [0u8; RECORD_LEN];
        let mut unknown = 0u8;
        for (index, bucket) in self.buckets.iter().enumerate() {
            let at = BUCKETS_AT + index * BUCKET_LEN;
            put(&mut bytes, at, &bucket.failures.to_le_bytes());
            put(&mut bytes, at + 4, &bucket.attempt_wall_ms.unwrap_or(0).to_le_bytes());
            if bucket.history_unknown {
                // `index` is below `MAX_BUCKETS`.
                unknown |= 1 << index;
            }
        }
        let flags = if self.locked { FLAG_LOCKED } else { 0 };
        put(&mut bytes, 0, &MAGIC);
        // `B` is at most `MAX_BUCKETS`.
        put(&mut bytes, VERSION_AT, &[FORMAT_VERSION, B as u8, unknown, flags]);
        put(&mut bytes, SEQUENCE_AT, &self.sequence.to_le_bytes());
        put(&mut bytes, TOTAL_AT, &self.total_failures.to_le_bytes());
        let crc = checksum(&bytes);
        put(&mut bytes, CRC_AT, &crc.to_le_bytes());
        Record { bytes, sequence: self.sequence }
    }
}

/// Copies `value` to `bytes[at..]`.
fn put(bytes: &mut [u8; RECORD_LEN], at: usize, value: &[u8]) {
    for (dst, src) in bytes.iter_mut().skip(at).zip(value) {
        *dst = *src;
    }
}

/// Copies `N` bytes from `bytes[at..]`.
fn take<const N: usize>(bytes: &[u8; RECORD_LEN], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    for (dst, src) in out.iter_mut().zip(bytes.iter().skip(at)) {
        *dst = *src;
    }
    out
}

/// Checksum over everything before the CRC field.
fn checksum(bytes: &[u8; RECORD_LEN]) -> u32 {
    crc32(bytes.iter().take(CRC_AT))
}

/// CRC-32/ISO-HDLC: reflected polynomial 0xEDB88320, initial value and final
/// XOR 0xFFFFFFFF. Not a protection against deliberate changes.
fn crc32<'a>(data: impl Iterator<Item = &'a u8>) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Applies `change` to an encoded record and fixes the checksum, to build
    /// records that are intact but unusual.
    fn resealed(record: Record, change: impl FnOnce(&mut [u8; RECORD_LEN])) -> [u8; RECORD_LEN] {
        let mut bytes = record.bytes;
        change(&mut bytes);
        let crc = checksum(&bytes);
        put(&mut bytes, CRC_AT, &crc.to_le_bytes());
        bytes
    }

    fn sample() -> StoredState<2> {
        StoredState {
            sequence: 0x0102_0304_0506_0708,
            total_failures: 0x1112_1314,
            locked: true,
            buckets: [
                StoredBucket { failures: 3, history_unknown: false, attempt_wall_ms: None },
                StoredBucket {
                    failures: 0x2122_2324,
                    history_unknown: true,
                    attempt_wall_ms: Some(0x3132_3334_3536_3738),
                },
            ],
        }
    }

    #[test]
    fn crc_check_value() {
        // Published check value of CRC-32/ISO-HDLC for "123456789".
        assert_eq!(crc32(b"123456789".iter()), 0xCBF4_3926);
        assert_eq!(crc32([0u8; 0].iter()), 0);
    }

    #[test]
    fn layout_is_fixed() {
        let bytes = sample().encode().bytes;
        assert_eq!(bytes[..4], *b"EATH");
        assert_eq!(bytes[4..8], [1, 2, 0b10, 1]);
        assert_eq!(bytes[8..16], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(bytes[16..20], [0x14, 0x13, 0x12, 0x11]);
        assert_eq!(bytes[20..32], [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            bytes[32..44],
            [0x24, 0x23, 0x22, 0x21, 0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31]
        );
        assert!(bytes[44..124].iter().all(|&byte| byte == 0));
        assert_eq!(bytes[124..], crc32(bytes[..124].iter()).to_le_bytes());
    }

    #[test]
    fn intact_but_unusable_records() {
        let decode = |bytes: [u8; RECORD_LEN]| StoredState::<2>::decode(&bytes);
        let record = sample().encode();

        assert_eq!(decode(resealed(record, |_| ())), Ok(sample()));
        for version in [0, 2, 0xFF] {
            assert_eq!(
                decode(resealed(record, |bytes| bytes[4] = version)),
                Err(DecodeError::UnsupportedVersion(version))
            );
        }
        for stored in [0, 1, 3, 9, 0xFF] {
            assert_eq!(
                decode(resealed(record, |bytes| bytes[5] = stored)),
                Err(DecodeError::BucketCountMismatch { stored })
            );
        }
        // Unknown-history bit of a bucket that does not exist.
        assert_eq!(
            decode(resealed(record, |bytes| bytes[6] = 0b100)),
            Err(DecodeError::InvalidField)
        );
        assert_eq!(
            decode(resealed(record, |bytes| bytes[7] = 0b10)),
            Err(DecodeError::InvalidField)
        );
        // First unused bucket byte and last reserved byte.
        for at in [44, 123] {
            assert_eq!(
                decode(resealed(record, |bytes| bytes[at] = 1)),
                Err(DecodeError::InvalidField)
            );
        }
    }

    #[test]
    fn eight_buckets_fill_the_record() {
        let mut state = StoredState::<8>::empty();
        for (index, bucket) in state.buckets.iter_mut().enumerate() {
            bucket.failures = index as u32 + 1;
            bucket.history_unknown = true;
            bucket.attempt_wall_ms = Some(u64::MAX);
        }
        let record = state.encode();
        assert_eq!(record.bytes[6], 0xFF);
        assert_eq!(record.bytes[104..108], [8, 0, 0, 0]);
        assert_eq!(StoredState::<8>::decode(&record.bytes), Ok(state));
    }

    #[test]
    fn newest_slot_wins() {
        let with_sequence = |sequence| {
            let mut state = StoredState::<1>::empty();
            state.sequence = sequence;
            state.encode().bytes
        };
        let slot = |first: &[u8], second: &[u8]| {
            StoredState::<1>::decode_newest(first, second)
                .map(|(slot, state)| (slot, state.sequence))
        };
        let old = with_sequence(4);
        let new = with_sequence(5);
        let erased = [0xFF; RECORD_LEN];
        let zeroed = [0; RECORD_LEN];
        let mut torn = new;
        torn[100..].fill(0xFF);
        let future = resealed(Record { bytes: new, sequence: 5 }, |bytes| bytes[4] = 2);

        assert_eq!(slot(&old, &new), Ok((Slot::Second, 5)));
        assert_eq!(slot(&new, &old), Ok((Slot::First, 5)));
        assert_eq!(slot(&old, &old), Ok((Slot::First, 4)));
        for bad in [erased, zeroed, torn] {
            assert_eq!(slot(&old, &bad), Ok((Slot::First, 4)));
            assert_eq!(slot(&bad, &old), Ok((Slot::Second, 4)));
        }

        // An intact newer format is not skipped in favour of an old state.
        let version = Err(DecodeError::UnsupportedVersion(2));
        assert_eq!(slot(&old, &future), version);
        assert_eq!(slot(&future, &old), version);
        assert_eq!(slot(&torn, &future), version);
        assert_eq!(slot(&future, &erased), version);

        assert_eq!(slot(&erased, &erased), Err(DecodeError::Erased));
        assert_eq!(slot(&erased, &torn), Err(DecodeError::BadChecksum));
        assert_eq!(slot(&torn, &erased), Err(DecodeError::BadChecksum));
        assert_eq!(slot(&zeroed, &torn), Err(DecodeError::BadMagic));
    }

    #[test]
    fn slot_helpers() {
        assert_eq!(Slot::First.other(), Slot::Second);
        assert_eq!(Slot::Second.other(), Slot::First);
        assert_eq!((Slot::First.index(), Slot::Second.index()), (0, 1));
    }

    fn any_bucket() -> impl Strategy<Value = StoredBucket> {
        (any::<u32>(), any::<bool>(), proptest::option::of(1..=u64::MAX)).prop_map(
            |(failures, history_unknown, attempt_wall_ms)| StoredBucket {
                failures,
                history_unknown,
                attempt_wall_ms,
            },
        )
    }

    proptest! {
        #[test]
        fn every_state_round_trips(
            sequence in any::<u64>(),
            total_failures in any::<u32>(),
            locked in any::<bool>(),
            buckets in [any_bucket(), any_bucket(), any_bucket()],
        ) {
            let state = StoredState { sequence, total_failures, locked, buckets };
            let record = state.encode();
            prop_assert_eq!(record.sequence(), sequence);
            let decoded = StoredState::<3>::decode(record.as_bytes());
            prop_assert_eq!(decoded, Ok(state));
        }

        /// A valid checksum lets arbitrary content reach the field checks.
        #[test]
        fn resealed_bytes_never_panic_and_are_canonical(
            content in proptest::collection::vec(any::<u8>(), 124),
            plain_header in any::<bool>(),
        ) {
            let bytes = resealed(sample().encode(), |bytes| {
                bytes[4..124].copy_from_slice(&content[4..]);
                if plain_header {
                    bytes[4..8].copy_from_slice(&[1, 2, 0b11, 0]);
                    bytes[44..124].fill(0);
                }
            });
            let decoded = StoredState::<2>::decode(&bytes);
            prop_assert!(decoded.is_ok() || !plain_header);
            if let Ok(state) = decoded {
                prop_assert_eq!(state.encode().bytes, bytes);
            }
        }
    }
}
