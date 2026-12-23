//! Checksum verification over bytes `0 .. data_len - checksum size`.
//!
//! ESP-IDF v6.1.1 `components/espcoredump/src/core_dump_flash.c`, lines 327-399.

use crate::bytes::range;
use crate::crc::crc32_le;
use crate::header::{ChecksumKind, DumpVersion, Header};

/// Why a checksum was not checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotCheckedReason {
    /// The image has a SHA-256 and the crate was built without the `sha2` feature.
    FeatureDisabled,
    /// Part of the covered range or of the checksum was not supplied.
    Truncated,
    /// The stated length cannot hold the header and the checksum.
    LengthInvalid,
    /// The format is unknown, so the kind and place of the checksum are too.
    UnknownFormat,
    /// A bare ELF file has no checksum.
    NoChecksumField,
    /// The last four bytes are not the CRC-32 of the rest. In format 0x0001 that need not mean
    /// damage: ESP-IDF v4.0 adds the checksum in flash but not over UART, and the header does not
    /// tell the two apart.
    ChecksumMaybeAbsent,
    /// There is no dump to check.
    NoDump,
}

/// Result of the checksum check.
///
/// Neither CRC-32 nor an unkeyed SHA-256 protects against tampering. `Valid` means that the
/// image is most likely undamaged, not that it is authentic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Integrity {
    /// The stored checksum matches the data.
    Valid(ChecksumKind),
    /// The stored checksum does not match the data.
    Mismatch(ChecksumKind),
    /// No statement possible.
    NotChecked(NotCheckedReason),
}

/// Check the image that `header` describes.
pub(crate) fn check(image: &[u8], header: &Header) -> Integrity {
    let Some(kind) = header.version.checksum() else {
        return Integrity::NotChecked(NotCheckedReason::UnknownFormat);
    };
    let Some(covered_len) = header.covered_len() else {
        return Integrity::NotChecked(NotCheckedReason::LengthInvalid);
    };
    let (Some(covered), Some(stored)) = (
        range(image, 0, covered_len),
        range(image, covered_len, kind.byte_len()),
    ) else {
        return Integrity::NotChecked(NotCheckedReason::Truncated);
    };
    match kind {
        ChecksumKind::Crc32 => {
            let computed = crc32_le(0, covered).to_le_bytes();
            let equal = computed.as_slice() == stored;
            if !equal && header.version == DumpVersion::Binary1 {
                return Integrity::NotChecked(NotCheckedReason::ChecksumMaybeAbsent);
            }
            compared(kind, equal)
        }
        ChecksumKind::Sha256 => check_sha256(covered, stored),
    }
}

const fn compared(kind: ChecksumKind, equal: bool) -> Integrity {
    if equal {
        Integrity::Valid(kind)
    } else {
        Integrity::Mismatch(kind)
    }
}

#[cfg(feature = "sha2")]
fn check_sha256(covered: &[u8], stored: &[u8]) -> Integrity {
    use sha2::{Digest, Sha256};
    // Nothing here is secret, so an ordinary comparison is fine.
    let computed = Sha256::digest(covered);
    compared(ChecksumKind::Sha256, computed[..] == *stored)
}

#[cfg(not(feature = "sha2"))]
fn check_sha256(_covered: &[u8], _stored: &[u8]) -> Integrity {
    Integrity::NotChecked(NotCheckedReason::FeatureDisabled)
}
