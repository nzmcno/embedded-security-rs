//! Frame metadata supplied by the caller.

use core::fmt;

use crate::error::Error;
use crate::id::CanId;

/// Map a DLC to a payload length in bytes.
///
/// Classic CAN (ISO 11898-1): DLC 0..=8 means that many bytes, 9..=15 means 8 bytes.
/// CAN FD (ISO 11898-1:2015 / Bosch CAN FD 1.0): 9→12, 10→16, 11→20, 12→24, 13→32, 14→48,
/// 15→64. Returns `None` for DLC > 15.
#[must_use]
pub const fn dlc_to_len(dlc: u8, fd: bool) -> Option<u8> {
    match dlc {
        0..=8 => Some(dlc),
        9..=15 if !fd => Some(8),
        9 => Some(12),
        10 => Some(16),
        11 => Some(20),
        12 => Some(24),
        13 => Some(32),
        14 => Some(48),
        15 => Some(64),
        _ => None,
    }
}

/// CAN FD control flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FdFlags {
    /// Bit Rate Switch: data phase sent at the data bitrate.
    pub brs: bool,
    /// Error State Indicator: transmitter was error passive.
    pub esi: bool,
}

/// Frame format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    /// Classic data frame.
    Data,
    /// Classic remote (RTR) frame; carries no payload.
    Remote,
    /// CAN FD data frame (FD has no remote frames).
    Fd(FdFlags),
}

/// 32-bit FNV-1a over the payload. **Non-cryptographic.** It is used only to notice that a
/// payload changed without storing it, and collisions can hide a change.
fn fnv1a32(data: &[u8]) -> u32 {
    data.iter().fold(0x811C_9DC5_u32, |hash, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

/// Metadata of one received frame. The payload itself is not kept: only its length and a
/// 32-bit change-detection digest remain.
///
/// `Debug` omits the digest because short payloads could be recovered from it by brute force.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameMeta {
    id: CanId,
    kind: FrameKind,
    dlc: u8,
    data_len: u8,
    timestamp_us: u64,
    digest: Option<u32>,
}

fn saturate_len(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

impl FrameMeta {
    /// Classic data frame. `data.len()` must equal `dlc_to_len(dlc, false)`.
    ///
    /// # Errors
    /// [`Error::InvalidDlc`] for DLC > 15, [`Error::DataLengthMismatch`] otherwise on mismatch.
    pub fn classic(id: CanId, dlc: u8, data: &[u8], timestamp_us: u64) -> Result<Self, Error> {
        Self::data_frame(id, FrameKind::Data, dlc, data, timestamp_us)
    }

    /// Classic remote frame (no payload; the DLC is kept as requested length).
    ///
    /// # Errors
    /// [`Error::InvalidDlc`] for DLC > 15.
    pub fn classic_remote(id: CanId, dlc: u8, timestamp_us: u64) -> Result<Self, Error> {
        if dlc > 15 {
            return Err(Error::InvalidDlc(dlc));
        }
        Ok(Self {
            id,
            kind: FrameKind::Remote,
            dlc,
            data_len: 0,
            timestamp_us,
            digest: None,
        })
    }

    /// CAN FD data frame. `data.len()` must equal `dlc_to_len(dlc, true)`.
    ///
    /// # Errors
    /// [`Error::InvalidDlc`] for DLC > 15, [`Error::DataLengthMismatch`] otherwise on mismatch.
    pub fn fd(
        id: CanId,
        dlc: u8,
        data: &[u8],
        flags: FdFlags,
        timestamp_us: u64,
    ) -> Result<Self, Error> {
        Self::data_frame(id, FrameKind::Fd(flags), dlc, data, timestamp_us)
    }

    fn data_frame(
        id: CanId,
        kind: FrameKind,
        dlc: u8,
        data: &[u8],
        timestamp_us: u64,
    ) -> Result<Self, Error> {
        let fd = matches!(kind, FrameKind::Fd(_));
        let Some(expected) = dlc_to_len(dlc, fd) else {
            return Err(Error::InvalidDlc(dlc));
        };
        if data.len() != usize::from(expected) {
            return Err(Error::DataLengthMismatch {
                dlc,
                len: saturate_len(data.len()),
            });
        }
        Ok(Self {
            id,
            kind,
            dlc,
            data_len: expected,
            timestamp_us,
            digest: Some(fnv1a32(data)),
        })
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> CanId {
        self.id
    }

    /// Frame format.
    #[must_use]
    pub const fn kind(&self) -> FrameKind {
        self.kind
    }

    /// DLC field (0..=15).
    #[must_use]
    pub const fn dlc(&self) -> u8 {
        self.dlc
    }

    /// Payload length in bytes (0 for remote frames).
    #[must_use]
    pub const fn data_len(&self) -> u8 {
        self.data_len
    }

    /// `true` for remote frames.
    #[must_use]
    pub const fn is_remote(&self) -> bool {
        matches!(self.kind, FrameKind::Remote)
    }

    /// FD flags for CAN FD frames.
    #[must_use]
    pub const fn fd_flags(&self) -> Option<FdFlags> {
        match self.kind {
            FrameKind::Fd(flags) => Some(flags),
            FrameKind::Data | FrameKind::Remote => None,
        }
    }

    /// Caller-supplied timestamp in microseconds.
    #[must_use]
    pub const fn timestamp_us(&self) -> u64 {
        self.timestamp_us
    }

    /// Non-cryptographic payload digest (`None` for remote frames).
    #[must_use]
    pub const fn payload_digest(&self) -> Option<u32> {
        self.digest
    }
}

impl fmt::Debug for FrameMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameMeta")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("dlc", &self.dlc)
            .field("data_len", &self.data_len)
            .field("timestamp_us", &self.timestamp_us)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn id(raw: u16) -> CanId {
        CanId::standard(raw).unwrap()
    }

    #[test]
    fn dlc_table() {
        for dlc in 0..=8u8 {
            assert_eq!(dlc_to_len(dlc, false), Some(dlc));
            assert_eq!(dlc_to_len(dlc, true), Some(dlc));
        }
        for dlc in 9..=15u8 {
            assert_eq!(dlc_to_len(dlc, false), Some(8));
        }
        let fd: [u8; 7] = [12, 16, 20, 24, 32, 48, 64];
        for (i, len) in fd.iter().enumerate() {
            assert_eq!(dlc_to_len(9 + i as u8, true), Some(*len));
        }
        assert_eq!(dlc_to_len(16, false), None);
        assert_eq!(dlc_to_len(16, true), None);
        assert_eq!(dlc_to_len(255, true), None);
    }

    #[test]
    fn fnv_known_answers() {
        // FNV-1a 32-bit: empty input returns the offset basis 0x811C9DC5.
        assert_eq!(fnv1a32(&[]), 0x811C_9DC5);
        // "a": (0x811C9DC5 ^ 0x61) * 0x01000193 mod 2^32 = 0xE40C292C (published FNV test vector).
        assert_eq!(fnv1a32(b"a"), 0xE40C_292C);
    }

    #[test]
    fn classic_length_checks() {
        assert!(FrameMeta::classic(id(1), 2, &[1, 2], 0).is_ok());
        assert_eq!(
            FrameMeta::classic(id(1), 2, &[1], 0),
            Err(Error::DataLengthMismatch { dlc: 2, len: 1 })
        );
        // DLC 9..=15 on classic means 8 bytes.
        let f = FrameMeta::classic(id(1), 12, &[0; 8], 0).unwrap();
        assert_eq!(f.data_len(), 8);
        assert_eq!(f.dlc(), 12);
        assert_eq!(FrameMeta::classic(id(1), 16, &[], 0), Err(Error::InvalidDlc(16)));
    }

    #[test]
    fn remote_frames_have_no_payload() {
        let f = FrameMeta::classic_remote(id(1), 8, 5).unwrap();
        assert!(f.is_remote());
        assert_eq!(f.data_len(), 0);
        assert_eq!(f.payload_digest(), None);
        assert_eq!(FrameMeta::classic_remote(id(1), 16, 5), Err(Error::InvalidDlc(16)));
    }

    #[test]
    fn fd_lengths() {
        let flags = FdFlags { brs: true, esi: false };
        assert!(FrameMeta::fd(id(1), 15, &[0; 64], flags, 0).is_ok());
        assert_eq!(
            FrameMeta::fd(id(1), 15, &[0; 63], flags, 0),
            Err(Error::DataLengthMismatch { dlc: 15, len: 63 })
        );
        let f = FrameMeta::fd(id(1), 9, &[0; 12], flags, 0).unwrap();
        assert_eq!(f.fd_flags(), Some(flags));
    }

    #[test]
    fn digest_changes_with_payload() {
        let a = FrameMeta::classic(id(1), 2, &[1, 2], 0).unwrap();
        let b = FrameMeta::classic(id(1), 2, &[1, 3], 0).unwrap();
        assert_ne!(a.payload_digest(), b.payload_digest());
    }

    #[test]
    fn debug_omits_digest() {
        let f = FrameMeta::classic(id(1), 1, &[0x42], 0).unwrap();
        let s = format!("{f:?}");
        assert!(!s.contains("digest"), "{s}");
    }
}
