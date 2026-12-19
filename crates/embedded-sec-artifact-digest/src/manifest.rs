//! Bounded artifact manifest: `(id, length, SHA-256)` entries and verification.

use core::fmt;

use crate::hasher::ArtifactDigests;
use crate::value::Digest256;
use crate::Error;

/// Maximum artifact id length in bytes.
pub const ARTIFACT_ID_MAX_LEN: usize = 64;

/// Artifact identifier: 1..=64 visible ASCII bytes (`0x21..=0x7E`, no spaces or
/// control characters), e.g. `app0.bin` or `flash/0x8000-partition-table`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ArtifactId {
    buf: [u8; ARTIFACT_ID_MAX_LEN],
    len: u8,
}

impl ArtifactId {
    /// Validates and stores `id`.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyArtifactId`], [`Error::ArtifactIdTooLong`] or
    /// [`Error::InvalidArtifactIdByte`].
    pub fn new(id: &str) -> Result<Self, Error> {
        let bytes = id.as_bytes();
        if bytes.is_empty() {
            return Err(Error::EmptyArtifactId);
        }
        if bytes.len() > ARTIFACT_ID_MAX_LEN {
            return Err(Error::ArtifactIdTooLong { len: bytes.len() });
        }
        if let Some(position) = bytes.iter().position(|b| !(0x21..=0x7E).contains(b)) {
            return Err(Error::InvalidArtifactIdByte { position });
        }
        let len = u8::try_from(bytes.len()).map_err(|_| Error::ArtifactIdTooLong { len: bytes.len() })?;
        let mut buf = [0u8; ARTIFACT_ID_MAX_LEN];
        let dst = buf.get_mut(..bytes.len()).ok_or(Error::ArtifactIdTooLong { len: bytes.len() })?;
        dst.copy_from_slice(bytes);
        Ok(Self { buf, len })
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..usize::from(self.len))
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

impl fmt::Debug for ArtifactId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for ArtifactId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One manifest record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ManifestEntry {
    /// Artifact identifier.
    pub id: ArtifactId,
    /// Length in bytes.
    pub len: u64,
    /// SHA-256 of the artifact.
    pub sha256: Digest256,
}

impl ManifestEntry {
    /// Creates an entry.
    #[must_use]
    pub const fn new(id: ArtifactId, len: u64, sha256: Digest256) -> Self {
        Self { id, len, sha256 }
    }

    /// Creates an entry from a finished [`ArtifactHasher`](crate::ArtifactHasher) result.
    #[must_use]
    pub const fn from_digests(id: ArtifactId, digests: &ArtifactDigests) -> Self {
        Self { id, len: digests.len, sha256: digests.sha256 }
    }
}

/// Outcome of [`Manifest::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VerifyOutcome {
    /// Length and SHA-256 both match.
    Match,
    /// No entry with that id.
    UnknownArtifact,
    /// Lengths differ (the digest is not compared further).
    LengthMismatch {
        /// Recorded length.
        expected: u64,
        /// Observed length.
        observed: u64,
    },
    /// Lengths agree but SHA-256 differs.
    DigestMismatch,
}

/// Fixed-capacity manifest of up to `N` entries with unique ids.
#[derive(Debug, Clone)]
pub struct Manifest<const N: usize> {
    entries: [Option<ManifestEntry>; N],
    len: usize,
}

impl<const N: usize> Manifest<N> {
    /// Creates an empty manifest.
    #[must_use]
    pub fn new() -> Self {
        Self { entries: core::array::from_fn(|_| None), len: 0 }
    }

    /// Adds an entry.
    ///
    /// # Errors
    ///
    /// [`Error::DuplicateArtifact`] when the id exists, [`Error::ManifestFull`] when all
    /// `N` slots are used.
    pub fn push(&mut self, entry: ManifestEntry) -> Result<(), Error> {
        if self.get(entry.id.as_str()).is_some() {
            return Err(Error::DuplicateArtifact);
        }
        let slot = self.entries.get_mut(self.len).ok_or(Error::ManifestFull)?;
        *slot = Some(entry);
        self.len += 1;
        Ok(())
    }

    /// Looks up an entry by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&ManifestEntry> {
        self.iter().find(|e| e.id.as_str() == id)
    }

    /// Entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &ManifestEntry> {
        self.entries.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Compares an observed artifact (length and SHA-256) with its recorded entry.
    /// The digest comparison is constant time.
    #[must_use]
    pub fn verify(&self, id: &str, observed_len: u64, observed: &Digest256) -> VerifyOutcome {
        let Some(e) = self.get(id) else {
            return VerifyOutcome::UnknownArtifact;
        };
        if e.len != observed_len {
            return VerifyOutcome::LengthMismatch { expected: e.len, observed: observed_len };
        }
        if &e.sha256 == observed {
            VerifyOutcome::Match
        } else {
            VerifyOutcome::DigestMismatch
        }
    }

    /// [`Manifest::verify`] with the result of an [`ArtifactHasher`](crate::ArtifactHasher).
    #[must_use]
    pub fn verify_digests(&self, id: &str, digests: &ArtifactDigests) -> VerifyOutcome {
        self.verify(id, digests.len, &digests.sha256)
    }
}

impl<const N: usize> Default for Manifest<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_id_boundaries() {
        assert_eq!(ArtifactId::new("").err(), Some(Error::EmptyArtifactId));
        assert_eq!(ArtifactId::new("a").unwrap().as_str(), "a");
        let max = "x".repeat(64);
        assert_eq!(ArtifactId::new(&max).unwrap().as_str(), max);
        assert_eq!(
            ArtifactId::new(&"x".repeat(65)).err(),
            Some(Error::ArtifactIdTooLong { len: 65 })
        );
        assert_eq!(
            ArtifactId::new("a b").err(),
            Some(Error::InvalidArtifactIdByte { position: 1 })
        );
        assert_eq!(
            ArtifactId::new("a\n").err(),
            Some(Error::InvalidArtifactIdByte { position: 1 })
        );
        assert_eq!(
            ArtifactId::new("é").err(),
            Some(Error::InvalidArtifactIdByte { position: 0 })
        );
        assert_eq!(std::format!("{:?}", ArtifactId::new("fw.bin").unwrap()), "\"fw.bin\"");
    }
}
