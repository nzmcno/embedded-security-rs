//! References from a finding to the evidence that supports it.

use crate::Error;

/// Where inside an artifact the evidence is located.
///
/// `#[non_exhaustive]`: further locator kinds may be added; code outside this
/// crate that matches on a `Locator` needs a wildcard arm. Variants can still
/// be constructed directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Locator {
    /// A byte range `[offset, offset + length)` inside the artifact.
    ByteRange {
        /// Start offset in bytes.
        offset: u64,
        /// Length in bytes.
        length: u64,
    },
    /// A record (frame, packet, log line) index inside the artifact.
    Record {
        /// Zero-based record index.
        index: u64,
    },
}

/// A reference to evidence: caller-assigned artifact id, a locator and an
/// optional caller-computed SHA-256 digest of the referenced bytes.
///
/// The digest is opaque to this crate (it never hashes anything).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EvidenceRef {
    artifact: u32,
    locator: Locator,
    digest: Option<[u8; 32]>,
}

impl EvidenceRef {
    /// Placeholder used to fill unused fixed-capacity slots.
    pub(crate) const PLACEHOLDER: Self = Self::record(0, 0);

    /// Creates a reference from any locator, validating byte ranges.
    ///
    /// # Errors
    ///
    /// [`Error::RangeOverflow`] if `offset + length` overflows `u64`.
    pub const fn new(artifact: u32, locator: Locator) -> Result<Self, Error> {
        if let Locator::ByteRange { offset, length } = locator {
            if offset.checked_add(length).is_none() {
                return Err(Error::RangeOverflow);
            }
        }
        Ok(Self {
            artifact,
            locator,
            digest: None,
        })
    }

    /// A byte-range reference.
    ///
    /// # Errors
    ///
    /// [`Error::RangeOverflow`] if `offset + length` overflows `u64`.
    pub const fn byte_range(artifact: u32, offset: u64, length: u64) -> Result<Self, Error> {
        Self::new(artifact, Locator::ByteRange { offset, length })
    }

    /// A record-index reference.
    #[must_use]
    pub const fn record(artifact: u32, index: u64) -> Self {
        Self {
            artifact,
            locator: Locator::Record { index },
            digest: None,
        }
    }

    /// Attaches a SHA-256 digest computed by the caller.
    #[must_use]
    pub const fn with_digest(mut self, digest: [u8; 32]) -> Self {
        self.digest = Some(digest);
        self
    }

    /// Caller-assigned artifact id.
    #[must_use]
    pub const fn artifact(&self) -> u32 {
        self.artifact
    }

    /// The locator.
    #[must_use]
    pub const fn locator(&self) -> Locator {
        self.locator
    }

    /// The digest, if any.
    #[must_use]
    pub const fn digest(&self) -> Option<&[u8; 32]> {
        self.digest.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_range_overflow_is_rejected() {
        assert!(EvidenceRef::byte_range(1, 0, u64::MAX).is_ok());
        assert!(EvidenceRef::byte_range(1, u64::MAX, 0).is_ok());
        assert_eq!(
            EvidenceRef::byte_range(1, u64::MAX, 1),
            Err(Error::RangeOverflow)
        );
        assert_eq!(
            EvidenceRef::new(
                1,
                Locator::ByteRange {
                    offset: 2,
                    length: u64::MAX - 1
                }
            ),
            Err(Error::RangeOverflow)
        );
    }

    #[test]
    fn accessors() {
        let e = EvidenceRef::record(7, 42).with_digest([0xAB; 32]);
        assert_eq!(e.artifact(), 7);
        assert_eq!(e.locator(), Locator::Record { index: 42 });
        assert_eq!(e.digest(), Some(&[0xAB; 32]));
        assert_eq!(EvidenceRef::record(1, 1).digest(), None);
    }
}
