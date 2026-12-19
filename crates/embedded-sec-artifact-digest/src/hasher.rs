//! Streaming, bounded evidence hasher over RustCrypto hash implementations.

use core::fmt;

use sha2::Digest as _;
use sha2::Sha256;
#[cfg(feature = "sha512")]
use sha2::Sha512;

#[cfg(feature = "legacy-sha1")]
use crate::value::LegacySha1Digest;
#[cfg(feature = "sha512")]
use crate::value::Digest512;
use crate::value::Digest256;
use crate::Error;

/// Limits enforced by [`ArtifactHasher::update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HasherLimits {
    /// Maximum total number of bytes.
    pub max_len: u64,
    /// Maximum number of `update` calls (empty chunks count).
    pub max_chunks: u64,
}

impl HasherLimits {
    /// No limits beyond `u64` range.
    pub const UNLIMITED: Self = Self { max_len: u64::MAX, max_chunks: u64::MAX };

    /// Creates limits.
    #[must_use]
    pub const fn new(max_len: u64, max_chunks: u64) -> Self {
        Self { max_len, max_chunks }
    }
}

impl Default for HasherLimits {
    fn default() -> Self {
        Self::UNLIMITED
    }
}

/// Result of [`ArtifactHasher::finalize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArtifactDigests {
    /// Total bytes hashed.
    pub len: u64,
    /// Number of `update` calls absorbed.
    pub chunks: u64,
    /// SHA-256 of all bytes.
    pub sha256: Digest256,
    /// SHA-512, when enabled with [`ArtifactHasher::with_sha512`].
    #[cfg(feature = "sha512")]
    pub sha512: Option<Digest512>,
    /// SHA-1 (legacy only), when enabled with [`ArtifactHasher::with_legacy_sha1`].
    #[cfg(feature = "legacy-sha1")]
    pub sha1_legacy: Option<LegacySha1Digest>,
}

/// Streaming hasher that tracks length and chunk count and enforces [`HasherLimits`].
///
/// SHA-256 is always computed. On an `update` error nothing is absorbed and the
/// counters are unchanged, so the caller may stop and still finalize the prefix.
#[derive(Clone)]
pub struct ArtifactHasher {
    sha256: Sha256,
    #[cfg(feature = "sha512")]
    sha512: Option<Sha512>,
    #[cfg(feature = "legacy-sha1")]
    sha1: Option<sha1::Sha1>,
    len: u64,
    chunks: u64,
    limits: HasherLimits,
}

impl ArtifactHasher {
    /// Creates a SHA-256 hasher with the given limits.
    #[must_use]
    pub fn new(limits: HasherLimits) -> Self {
        Self {
            sha256: Sha256::new(),
            #[cfg(feature = "sha512")]
            sha512: None,
            #[cfg(feature = "legacy-sha1")]
            sha1: None,
            len: 0,
            chunks: 0,
            limits,
        }
    }

    /// Also computes SHA-512. Call before the first `update`; bytes absorbed earlier are
    /// not included in the SHA-512 result.
    #[cfg(feature = "sha512")]
    #[must_use]
    pub fn with_sha512(mut self) -> Self {
        self.sha512 = Some(Sha512::new());
        self
    }

    /// Also computes SHA-1 for matching legacy records. SHA-1 is collision-broken; never
    /// rely on it alone. Call before the first `update`.
    #[cfg(feature = "legacy-sha1")]
    #[must_use]
    pub fn with_legacy_sha1(mut self) -> Self {
        self.sha1 = Some(<sha1::Sha1 as sha2::Digest>::new());
        self
    }

    /// Absorbs `chunk`.
    ///
    /// # Errors
    ///
    /// [`Error::LengthOverflow`], [`Error::ChunkCountOverflow`],
    /// [`Error::LengthLimitExceeded`] or [`Error::ChunkLimitExceeded`]. On error the
    /// chunk is not absorbed.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
        let add = u64::try_from(chunk.len()).map_err(|_| Error::LengthOverflow)?;
        let len = self.len.checked_add(add).ok_or(Error::LengthOverflow)?;
        if len > self.limits.max_len {
            return Err(Error::LengthLimitExceeded { limit: self.limits.max_len });
        }
        let chunks = self.chunks.checked_add(1).ok_or(Error::ChunkCountOverflow)?;
        if chunks > self.limits.max_chunks {
            return Err(Error::ChunkLimitExceeded { limit: self.limits.max_chunks });
        }
        self.sha256.update(chunk);
        #[cfg(feature = "sha512")]
        if let Some(h) = self.sha512.as_mut() {
            h.update(chunk);
        }
        #[cfg(feature = "legacy-sha1")]
        if let Some(h) = self.sha1.as_mut() {
            sha2::Digest::update(h, chunk);
        }
        self.len = len;
        self.chunks = chunks;
        Ok(())
    }

    /// Bytes absorbed so far.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// `true` when no bytes were absorbed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `update` calls absorbed so far.
    #[must_use]
    pub const fn chunk_count(&self) -> u64 {
        self.chunks
    }

    /// Configured limits.
    #[must_use]
    pub const fn limits(&self) -> HasherLimits {
        self.limits
    }

    /// Finishes all enabled hashes.
    #[must_use]
    pub fn finalize(self) -> ArtifactDigests {
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(self.sha256.finalize().as_slice());
        ArtifactDigests {
            len: self.len,
            chunks: self.chunks,
            sha256: Digest256::from_bytes(sha256),
            #[cfg(feature = "sha512")]
            sha512: self.sha512.map(|h| {
                let mut out = [0u8; 64];
                out.copy_from_slice(h.finalize().as_slice());
                Digest512::from_bytes(out)
            }),
            #[cfg(feature = "legacy-sha1")]
            sha1_legacy: self.sha1.map(|h| {
                let mut out = [0u8; 20];
                out.copy_from_slice(sha2::Digest::finalize(h).as_slice());
                LegacySha1Digest::from_bytes(out)
            }),
        }
    }
}

impl Default for ArtifactHasher {
    fn default() -> Self {
        Self::new(HasherLimits::UNLIMITED)
    }
}

impl fmt::Debug for ArtifactHasher {
    // Internal hash state is not printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("ArtifactHasher");
        d.field("len", &self.len).field("chunks", &self.chunks).field("limits", &self.limits);
        #[cfg(feature = "sha512")]
        d.field("sha512", &self.sha512.is_some());
        #[cfg(feature = "legacy-sha1")]
        d.field("sha1_legacy", &self.sha1.is_some());
        d.finish()
    }
}

#[cfg(feature = "std")]
impl std::io::Write for ArtifactHasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One-shot SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Digest256 {
    let mut out = [0u8; 32];
    out.copy_from_slice(Sha256::digest(data).as_slice());
    Digest256::from_bytes(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_exact_and_atomic() {
        let mut h = ArtifactHasher::new(HasherLimits::new(4, 2));
        h.update(b"ab").unwrap();
        h.update(b"cd").unwrap();
        assert_eq!(h.update(b""), Err(Error::ChunkLimitExceeded { limit: 2 }));
        assert_eq!((h.len(), h.chunk_count()), (4, 2));

        let mut h = ArtifactHasher::new(HasherLimits::new(4, 10));
        h.update(b"abc").unwrap();
        assert_eq!(h.update(b"de"), Err(Error::LengthLimitExceeded { limit: 4 }));
        assert_eq!((h.len(), h.chunk_count()), (3, 1));
        h.update(b"d").unwrap();
        assert_eq!(h.len(), 4);
    }

    #[test]
    fn counters_never_wrap() {
        let mut h = ArtifactHasher::default();
        h.len = u64::MAX;
        assert_eq!(h.update(b"x"), Err(Error::LengthOverflow));
        assert_eq!(h.len(), u64::MAX);
        h.len = 0;
        h.chunks = u64::MAX;
        assert_eq!(h.update(b""), Err(Error::ChunkCountOverflow));
    }

    #[test]
    fn debug_hides_state() {
        let s = std::format!("{:?}", ArtifactHasher::default());
        assert!(s.starts_with("ArtifactHasher { len: 0, chunks: 0"));
    }
}
