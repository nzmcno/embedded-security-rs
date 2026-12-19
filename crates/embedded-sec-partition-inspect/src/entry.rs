//! One 32-byte partition entry.
//!
//! Layout (little-endian), paraphrased from the ESP-IDF partition table guide and
//! `gen_esp32part.py`: magic u16 `0x50AA` (bytes `AA 50`), type u8, subtype u8,
//! offset u32, size u32, label 16 bytes (NUL padded), flags u32.

use core::fmt;

use crate::types::{PartitionType, Subtype};

/// Size of every slot in the table.
pub const ENTRY_LEN: usize = 32;
/// Entry magic, little-endian u16 (bytes `AA 50`).
pub const ENTRY_MAGIC: u16 = 0x50AA;
/// Length of the label field.
pub const LABEL_LEN: usize = 16;
/// Flag bit 0: encrypt when flash encryption is enabled.
pub const FLAG_ENCRYPTED: u32 = 1 << 0;
/// Flag bit 1: read-only (data partitions only).
pub const FLAG_READONLY: u32 = 1 << 1;
/// Offset alignment required for app partitions (64 KiB).
pub const APP_OFFSET_ALIGN: u32 = 0x1_0000;
/// Offset alignment required for all other partitions, and app size alignment (4 KiB).
pub const SECTOR_ALIGN: u32 = 0x1000;

/// Why a label is not acceptable text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LabelError {
    /// The label is empty (first byte NUL).
    Empty,
    /// A byte of the name is outside printable ASCII (`0x20..=0x7E`).
    NonPrintable,
    /// Bytes after the first NUL are not all NUL.
    NonZeroPadding,
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "label is empty",
            Self::NonPrintable => "label contains non-printable bytes",
            Self::NonZeroPadding => "label padding after nul is not zero",
        })
    }
}

impl core::error::Error for LabelError {}

/// The 16-byte label field.
///
/// A label may use all 16 bytes without a terminator (ESP-IDF copies 16 bytes and adds
/// its own NUL); [`Label::is_nul_terminated`] reports that case separately.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Label {
    raw: [u8; LABEL_LEN],
}

impl Label {
    /// Wraps a raw label field.
    #[must_use]
    pub const fn from_raw(raw: [u8; LABEL_LEN]) -> Self {
        Self { raw }
    }

    /// The raw 16 bytes.
    #[must_use]
    pub const fn raw(&self) -> &[u8; LABEL_LEN] {
        &self.raw
    }

    /// Bytes before the first NUL (all 16 when there is none).
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        let end = self.raw.iter().position(|&b| b == 0).unwrap_or(LABEL_LEN);
        self.raw.get(..end).unwrap_or(&[])
    }

    /// `true` when at least one NUL byte is present.
    #[must_use]
    pub fn is_nul_terminated(&self) -> bool {
        self.raw.contains(&0)
    }

    /// Validates the label and returns it as text.
    ///
    /// # Errors
    ///
    /// [`LabelError`] describing the first problem.
    pub fn as_str(&self) -> Result<&str, LabelError> {
        let name = self.name_bytes();
        if name.is_empty() {
            return Err(LabelError::Empty);
        }
        if !name.iter().all(|b| (0x20..=0x7E).contains(b)) {
            return Err(LabelError::NonPrintable);
        }
        let padding = self.raw.get(name.len()..).unwrap_or(&[]);
        if padding.iter().any(|&b| b != 0) {
            return Err(LabelError::NonZeroPadding);
        }
        core::str::from_utf8(name).map_err(|_| LabelError::NonPrintable)
    }
}

impl fmt::Debug for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Ok(s) => fmt::Debug::fmt(s, f),
            Err(e) => write!(f, "<{e}>"),
        }
    }
}

/// A decoded partition entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PartitionEntry {
    /// Zero-based 32-byte slot index in the table.
    pub slot: u8,
    /// Partition type.
    pub ptype: PartitionType,
    /// Subtype interpreted for `ptype`.
    pub subtype: Subtype,
    /// Flash offset in bytes.
    pub offset: u32,
    /// Size in bytes.
    pub size: u32,
    /// Label field.
    pub label: Label,
    /// Raw flags word.
    pub flags: u32,
}

impl PartitionEntry {
    /// Decodes one 32-byte slot. Returns `None` when the slot does not carry the entry
    /// magic `0x50AA`.
    #[must_use]
    pub fn parse(slot: u8, raw: &[u8; ENTRY_LEN]) -> Option<Self> {
        if u16::from_le_bytes([raw[0], raw[1]]) != ENTRY_MAGIC {
            return None;
        }
        let ptype = PartitionType::from_raw(raw[2]);
        let mut label = [0u8; LABEL_LEN];
        label.copy_from_slice(&raw[12..28]);
        Some(Self {
            slot,
            ptype,
            subtype: Subtype::from_raw(ptype, raw[3]),
            offset: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            size: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            label: Label::from_raw(label),
            flags: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }

    /// One past the last byte, in `u64` (cannot overflow).
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.offset as u64 + self.size as u64
    }

    /// Encrypted flag set.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.flags & FLAG_ENCRYPTED != 0
    }

    /// Read-only flag set.
    #[must_use]
    pub const fn is_readonly(&self) -> bool {
        self.flags & FLAG_READONLY != 0
    }

    /// Flag bits other than encrypted and readonly.
    #[must_use]
    pub const fn unknown_flags(&self) -> u32 {
        self.flags & !(FLAG_ENCRYPTED | FLAG_READONLY)
    }

    /// Required offset alignment: 64 KiB for app partitions, 4 KiB otherwise.
    #[must_use]
    pub const fn required_offset_alignment(&self) -> u32 {
        match self.ptype {
            PartitionType::App => APP_OFFSET_ALIGN,
            _ => SECTOR_ALIGN,
        }
    }

    /// `true` when both entries are non-empty and their byte ranges intersect.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.size != 0
            && other.size != 0
            && (self.offset as u64) < other.end()
            && (other.offset as u64) < self.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AppSubtype, DataSubtype};

    fn raw(ptype: u8, subtype: u8, offset: u32, size: u32, label: &[u8], flags: u32) -> [u8; 32] {
        let mut r = [0u8; 32];
        r[0] = 0xAA;
        r[1] = 0x50;
        r[2] = ptype;
        r[3] = subtype;
        r[4..8].copy_from_slice(&offset.to_le_bytes());
        r[8..12].copy_from_slice(&size.to_le_bytes());
        r[12..12 + label.len()].copy_from_slice(label);
        r[28..32].copy_from_slice(&flags.to_le_bytes());
        r
    }

    #[test]
    fn decodes_entry() {
        let e = PartitionEntry::parse(2, &raw(0, 0x10, 0x10000, 0x100000, b"ota_0", 1)).unwrap();
        assert_eq!(e.slot, 2);
        assert_eq!(e.ptype, PartitionType::App);
        assert_eq!(e.subtype, Subtype::App(AppSubtype::Ota(0)));
        assert_eq!((e.offset, e.size), (0x10000, 0x100000));
        assert_eq!(e.label.as_str(), Ok("ota_0"));
        assert!(e.is_encrypted());
        assert!(!e.is_readonly());
        assert_eq!(e.required_offset_alignment(), APP_OFFSET_ALIGN);
        assert_eq!(e.end(), 0x110000);
    }

    #[test]
    fn rejects_wrong_magic() {
        let mut r = raw(1, 2, 0x9000, 0x6000, b"nvs", 0);
        r[1] = 0x51;
        assert_eq!(PartitionEntry::parse(0, &r), None);
    }

    #[test]
    fn end_does_not_overflow() {
        let e = PartitionEntry::parse(0, &raw(1, 2, u32::MAX, u32::MAX, b"x", 0)).unwrap();
        assert_eq!(e.end(), 2 * u64::from(u32::MAX));
        assert_eq!(e.subtype, Subtype::Data(DataSubtype::Nvs));
    }

    #[test]
    fn label_rules() {
        let mut l = [0u8; 16];
        assert_eq!(Label::from_raw(l).as_str(), Err(LabelError::Empty));
        l[..3].copy_from_slice(b"nvs");
        assert_eq!(Label::from_raw(l).as_str(), Ok("nvs"));
        assert!(Label::from_raw(l).is_nul_terminated());
        l[10] = b'x';
        assert_eq!(Label::from_raw(l).as_str(), Err(LabelError::NonZeroPadding));
        let full = *b"0123456789abcdef";
        assert_eq!(Label::from_raw(full).as_str(), Ok("0123456789abcdef"));
        assert!(!Label::from_raw(full).is_nul_terminated());
        let mut bad = [0u8; 16];
        bad[0] = 0xFF;
        assert_eq!(Label::from_raw(bad).as_str(), Err(LabelError::NonPrintable));
    }

    #[test]
    fn overlap_rules() {
        let a = PartitionEntry::parse(0, &raw(1, 2, 0x9000, 0x6000, b"a", 0)).unwrap();
        let b = PartitionEntry::parse(1, &raw(1, 1, 0xE000, 0x1000, b"b", 0)).unwrap();
        let c = PartitionEntry::parse(2, &raw(1, 1, 0xF000, 0x1000, b"c", 0)).unwrap();
        let z = PartitionEntry::parse(3, &raw(1, 1, 0xA000, 0, b"z", 0)).unwrap();
        assert!(a.overlaps(&b));
        assert!(!a.overlaps(&c));
        assert!(!a.overlaps(&z));
    }
}
