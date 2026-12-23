//! One OTA select entry (`esp_ota_select_entry_t`).

use crate::crc::ota_select_crc;
use crate::error::Error;
use crate::state::OtaImageState;

/// Size of `esp_ota_select_entry_t` in bytes.
pub const ENTRY_SIZE: usize = 32;

/// Size of the `seq_label` field in bytes.
pub const SEQ_LABEL_LEN: usize = 20;

/// `ota_seq` value that ESP-IDF treats as "no entry" (erased flash).
pub const SEQUENCE_ERASED: u32 = u32::MAX;

/// Classification of a single entry, mirroring `bootloader_common_ota_select_valid` with
/// the reason for a failure.
///
/// Checked in this order: erased, sequence marker, CRC, state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntryCondition {
    /// All 32 bytes are `0xFF`.
    Erased,
    /// `ota_seq` is `0xFFFFFFFF` but other bytes are not erased. Never selected.
    SequenceErased,
    /// The stored CRC does not match `ota_seq`. Never selected.
    CrcMismatch,
    /// The CRC matches but the state is `INVALID` or `ABORTED`. Never selected.
    Rejected,
    /// The bootloader accepts this entry.
    Valid,
}

/// A decoded OTA select entry. All fields are little-endian in flash.
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | `ota_seq` |
/// | 4 | 20 | `seq_label` |
/// | 24 | 4 | `ota_state` |
/// | 28 | 4 | `crc` (over `ota_seq` only) |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SelectEntry {
    sequence: u32,
    seq_label: [u8; SEQ_LABEL_LEN],
    state: OtaImageState,
    crc: u32,
}

impl SelectEntry {
    /// Decodes the first [`ENTRY_SIZE`] bytes of `bytes`; later bytes are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if fewer than [`ENTRY_SIZE`] bytes are supplied.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.first_chunk::<ENTRY_SIZE>() {
            Some(raw) => Ok(Self::from_bytes(raw)),
            None => Err(Error::Truncated {
                needed: ENTRY_SIZE,
                actual: bytes.len(),
            }),
        }
    }

    /// Decodes an entry. Every bit pattern decodes; use [`SelectEntry::condition`] to
    /// classify it.
    #[must_use]
    pub const fn from_bytes(bytes: &[u8; ENTRY_SIZE]) -> Self {
        let [q0, q1, q2, q3, seq_label @ .., s0, s1, s2, s3, c0, c1, c2, c3] = *bytes;
        Self {
            sequence: u32::from_le_bytes([q0, q1, q2, q3]),
            seq_label,
            state: OtaImageState::from_raw(u32::from_le_bytes([s0, s1, s2, s3])),
            crc: u32::from_le_bytes([c0, c1, c2, c3]),
        }
    }

    /// The raw `ota_seq` value.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The raw `seq_label` bytes. Unused by the ESP-IDF v6.1.1 sources that were read;
    /// normally all `0xFF`.
    #[must_use]
    pub const fn seq_label(&self) -> &[u8; SEQ_LABEL_LEN] {
        &self.seq_label
    }

    /// The decoded `ota_state` value.
    #[must_use]
    pub const fn state(&self) -> OtaImageState {
        self.state
    }

    /// The CRC stored in the entry.
    #[must_use]
    pub const fn stored_crc(&self) -> u32 {
        self.crc
    }

    /// The CRC computed from [`SelectEntry::sequence`].
    #[must_use]
    pub const fn computed_crc(&self) -> u32 {
        ota_select_crc(self.sequence)
    }

    /// `true` when all 32 bytes are `0xFF`.
    #[must_use]
    pub fn is_erased(&self) -> bool {
        self.sequence == SEQUENCE_ERASED
            && self.label_is_erased()
            && self.state == OtaImageState::Undefined
            && self.crc == u32::MAX
    }

    /// `true` when every `seq_label` byte is `0xFF`.
    #[must_use]
    pub fn label_is_erased(&self) -> bool {
        self.seq_label.iter().all(|&b| b == 0xFF)
    }

    /// `true` when `ota_seq` is not the erased marker and the stored CRC matches it,
    /// whatever the state is. This is integrity only: anyone can compute the CRC.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.sequence != SEQUENCE_ERASED && self.crc == self.computed_crc()
    }

    /// `true` when the bootloader accepts the entry
    /// (`bootloader_common_ota_select_valid`).
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.is_verified() && !self.state.is_rejected()
    }

    /// Classifies the entry.
    #[must_use]
    pub fn condition(&self) -> EntryCondition {
        if self.is_erased() {
            EntryCondition::Erased
        } else if self.sequence == SEQUENCE_ERASED {
            EntryCondition::SequenceErased
        } else if !self.is_verified() {
            EntryCondition::CrcMismatch
        } else if self.state.is_rejected() {
            EntryCondition::Rejected
        } else {
            EntryCondition::Valid
        }
    }

    /// `bootloader_common_ota_select_invalid`: the erased marker or a rejected state. Does
    /// **not** look at the CRC, so it is not the negation of [`SelectEntry::is_valid`].
    pub(crate) const fn is_select_invalid(&self) -> bool {
        self.sequence == SEQUENCE_ERASED || self.state.is_rejected()
    }

    /// The same entry with another state (models the bootloader's in-place rewrite).
    pub(crate) const fn with_state(mut self, state: OtaImageState) -> Self {
        self.state = state;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ota_seq` 1, erased label, state VALID (2), CRC 0x4743989A (see `crc` tests).
    const SEQ1_VALID: [u8; ENTRY_SIZE] = [
        0x01, 0x00, 0x00, 0x00, // ota_seq = 1
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // seq_label[0..10]
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // seq_label[10..20]
        0x02, 0x00, 0x00, 0x00, // ota_state = VALID
        0x9A, 0x98, 0x43, 0x47, // crc = 0x4743989A
    ];

    #[test]
    fn decodes_fields_at_documented_offsets() {
        // Bytes 0..32 hold their own offset, so each field shows where it was read from.
        let mut raw = [0u8; ENTRY_SIZE];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = i as u8;
        }
        let e = SelectEntry::from_bytes(&raw);
        assert_eq!(e.sequence(), 0x0302_0100);
        assert_eq!(e.seq_label()[0], 4);
        assert_eq!(e.seq_label()[SEQ_LABEL_LEN - 1], 23);
        assert_eq!(e.state(), OtaImageState::Unknown(0x1B1A_1918));
        assert_eq!(e.stored_crc(), 0x1F1E_1D1C);
    }

    #[test]
    fn valid_entry() {
        let e = SelectEntry::from_bytes(&SEQ1_VALID);
        assert!(e.is_verified());
        assert!(e.is_valid());
        assert!(!e.is_select_invalid());
        assert!(e.label_is_erased());
        assert_eq!(e.computed_crc(), e.stored_crc());
        assert_eq!(e.condition(), EntryCondition::Valid);
    }

    #[test]
    fn parse_length_boundaries() {
        assert_eq!(
            SelectEntry::parse(&[]),
            Err(Error::Truncated {
                needed: 32,
                actual: 0
            })
        );
        assert_eq!(
            SelectEntry::parse(&SEQ1_VALID[..31]),
            Err(Error::Truncated {
                needed: 32,
                actual: 31
            })
        );
        let expected = SelectEntry::from_bytes(&SEQ1_VALID);
        assert_eq!(SelectEntry::parse(&SEQ1_VALID), Ok(expected));
        let mut longer = [0u8; ENTRY_SIZE + 1];
        longer[..ENTRY_SIZE].copy_from_slice(&SEQ1_VALID);
        assert_eq!(SelectEntry::parse(&longer), Ok(expected));
    }

    #[test]
    fn erased_entry() {
        let e = SelectEntry::from_bytes(&[0xFF; ENTRY_SIZE]);
        assert_eq!(e.condition(), EntryCondition::Erased);
        assert!(e.is_erased());
        assert!(!e.is_verified());
        assert!(e.is_select_invalid());
    }

    #[test]
    fn any_single_written_byte_is_not_erased() {
        for at in 0..ENTRY_SIZE {
            let mut raw = [0xFF; ENTRY_SIZE];
            raw[at] = 0xFE;
            assert!(!SelectEntry::from_bytes(&raw).is_erased(), "byte {at}");
        }
    }

    #[test]
    fn erased_sequence_with_matching_crc_is_still_unusable() {
        let mut raw = [0xFF; ENTRY_SIZE];
        raw[28..].copy_from_slice(&ota_select_crc(SEQUENCE_ERASED).to_le_bytes());
        let e = SelectEntry::from_bytes(&raw);
        assert_eq!(e.condition(), EntryCondition::SequenceErased);
        assert!(!e.is_verified());
        assert!(!e.is_valid());
    }

    #[test]
    fn crc_covers_only_the_sequence() {
        // Label and state changes keep the CRC valid; a sequence change breaks it.
        let mut raw = SEQ1_VALID;
        raw[4] = 0x00;
        raw[24] = 0x01;
        assert!(SelectEntry::from_bytes(&raw).is_verified());
        let mut raw = SEQ1_VALID;
        raw[0] = 0x02;
        assert_eq!(
            SelectEntry::from_bytes(&raw).condition(),
            EntryCondition::CrcMismatch
        );
    }

    #[test]
    fn rejected_states() {
        for state in [3u8, 4] {
            let mut raw = SEQ1_VALID;
            raw[24] = state;
            let e = SelectEntry::from_bytes(&raw);
            assert_eq!(e.condition(), EntryCondition::Rejected);
            assert!(e.is_verified());
            assert!(!e.is_valid());
            assert!(e.is_select_invalid());
        }
    }

    #[test]
    fn crc_mismatch_is_not_select_invalid() {
        let mut raw = SEQ1_VALID;
        raw[31] ^= 0x01;
        let e = SelectEntry::from_bytes(&raw);
        assert!(!e.is_valid());
        assert!(!e.is_select_invalid());
    }

    #[test]
    fn with_state_changes_only_the_state() {
        let e = SelectEntry::from_bytes(&SEQ1_VALID);
        let changed = e.with_state(OtaImageState::Aborted);
        assert_eq!(changed.state(), OtaImageState::Aborted);
        assert_eq!(changed.sequence(), e.sequence());
        assert_eq!(changed.with_state(OtaImageState::Valid), e);
    }
}
