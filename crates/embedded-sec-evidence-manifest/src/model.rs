//! Manifest data model.

use core::fmt;

use subtle::ConstantTimeEq;

use crate::text::{is_valid_artifact_id, is_valid_identifier, is_valid_source};
use crate::{Error, Rfc3339};

/// Largest integer written to JSON: 2^53 − 1, exactly representable as an
/// IEEE 754 double (I-JSON, RFC 7493 §2.2; RFC 8785 §3.2.2.3).
pub const MAX_JSON_INTEGER: u64 = (1 << 53) - 1;

/// Length of a SHA-256 digest in bytes.
pub const SHA256_LEN: usize = 32;

/// What an artifact is. Serialized as a lowercase snake_case string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ArtifactKind {
    /// Firmware or application image.
    FirmwareImage,
    /// Raw flash or memory dump.
    FlashDump,
    /// Partition table.
    PartitionTable,
    /// Capture file (packets, bus traffic, radio metadata).
    Capture,
    /// Log file.
    Log,
    /// Configuration file.
    Configuration,
    /// Generated report.
    Report,
    /// Anything else.
    Other,
}

impl ArtifactKind {
    /// JSON string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FirmwareImage => "firmware_image",
            Self::FlashDump => "flash_dump",
            Self::PartitionTable => "partition_table",
            Self::Capture => "capture",
            Self::Log => "log",
            Self::Configuration => "configuration",
            Self::Report => "report",
            Self::Other => "other",
        }
    }
}

/// Handling marking of an artifact, ordered from least to most sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub enum Sensitivity {
    /// May be shared publicly.
    Public,
    /// Internal to the assessment team.
    Internal,
    /// Confidential (default for evidence).
    #[default]
    Confidential,
    /// Restricted: may contain secrets or personal data.
    Restricted,
}

impl Sensitivity {
    /// JSON string value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }
}

/// Result of comparing an entry with caller-computed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Verification {
    /// The supplied size equals the recorded size.
    pub size_matches: bool,
    /// The supplied digest equals the recorded digest (compared in constant
    /// time with `subtle`).
    pub digest_matches: bool,
}

impl Verification {
    /// Both size and digest match.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        self.size_matches && self.digest_matches
    }
}

/// Constant-time equality of two SHA-256 digests.
#[must_use]
pub fn digests_equal(a: &[u8; SHA256_LEN], b: &[u8; SHA256_LEN]) -> bool {
    bool::from(a[..].ct_eq(&b[..]))
}

/// One artifact record. Strings are borrowed and validated on construction.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Entry<'a> {
    id: &'a str,
    kind: ArtifactKind,
    size: u64,
    sha256: [u8; SHA256_LEN],
    source: Option<&'a str>,
    acquired_at: Option<Rfc3339>,
    sensitivity: Sensitivity,
}

impl<'a> Entry<'a> {
    pub(crate) const PLACEHOLDER: Self = Self {
        id: "",
        kind: ArtifactKind::Other,
        size: 0,
        sha256: [0; SHA256_LEN],
        source: None,
        acquired_at: None,
        sensitivity: Sensitivity::Confidential,
    };

    /// Creates an entry with no source, no acquisition time and
    /// [`Sensitivity::Confidential`].
    ///
    /// `sha256` is computed by the caller (e.g. with a streaming hasher);
    /// this crate never hashes artifacts.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidArtifactId`] if `id` violates
    ///   [`is_valid_artifact_id`](crate::is_valid_artifact_id);
    /// - [`Error::ValueOutOfRange`] if `size` > [`MAX_JSON_INTEGER`].
    pub fn new(
        id: &'a str,
        kind: ArtifactKind,
        size: u64,
        sha256: [u8; SHA256_LEN],
    ) -> Result<Self, Error> {
        if !is_valid_artifact_id(id) {
            return Err(Error::InvalidArtifactId);
        }
        if size > MAX_JSON_INTEGER {
            return Err(Error::ValueOutOfRange);
        }
        Ok(Self {
            id,
            kind,
            size,
            sha256,
            source: None,
            acquired_at: None,
            sensitivity: Sensitivity::Confidential,
        })
    }

    /// Adds a free-text source description (e.g. `"bench reader, port 1"`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSource`] unless 1..=128 bytes of printable ASCII.
    pub fn with_source(self, source: &'a str) -> Result<Self, Error> {
        if !is_valid_source(source) {
            return Err(Error::InvalidSource);
        }
        Ok(Self {
            source: Some(source),
            ..self
        })
    }

    /// Adds the acquisition time (caller-supplied Unix seconds).
    ///
    /// # Errors
    ///
    /// [`Error::TimestampOutOfRange`] after 9999-12-31T23:59:59Z.
    pub fn with_acquired_at(self, unix_seconds: u64) -> Result<Self, Error> {
        let t = Rfc3339::new(unix_seconds)?;
        Ok(Self {
            acquired_at: Some(t),
            ..self
        })
    }

    /// Sets the sensitivity marking.
    #[must_use]
    pub const fn with_sensitivity(self, sensitivity: Sensitivity) -> Self {
        Self {
            sensitivity,
            ..self
        }
    }

    /// Artifact id (file name).
    #[must_use]
    pub const fn id(&self) -> &'a str {
        self.id
    }

    /// Artifact kind.
    #[must_use]
    pub const fn kind(&self) -> ArtifactKind {
        self.kind
    }

    /// Size in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// SHA-256 digest bytes.
    #[must_use]
    pub const fn sha256(&self) -> &[u8; SHA256_LEN] {
        &self.sha256
    }

    /// Source description, if any.
    #[must_use]
    pub const fn source(&self) -> Option<&'a str> {
        self.source
    }

    /// Acquisition time, if any.
    #[must_use]
    pub const fn acquired_at(&self) -> Option<Rfc3339> {
        self.acquired_at
    }

    /// Sensitivity marking.
    #[must_use]
    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }

    /// Compares the entry with a caller-computed size and digest. The digest
    /// comparison is constant-time.
    #[must_use]
    pub fn verify(&self, size: u64, sha256: &[u8; SHA256_LEN]) -> Verification {
        Verification {
            size_matches: self.size == size,
            digest_matches: digests_equal(&self.sha256, sha256),
        }
    }
}

/// `Debug` omits the free-text source (it may name people, sites or device
/// identifiers); only its length is shown.
impl fmt::Debug for Entry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("sha256", &HexDigest(&self.sha256))
            .field("source_len", &self.source.map(str::len))
            .field("acquired_at", &self.acquired_at.map(Rfc3339::unix_seconds))
            .field("sensitivity", &self.sensitivity)
            .finish()
    }
}

/// Displays digest bytes as lowercase hex.
pub(crate) struct HexDigest<'a>(pub(crate) &'a [u8]);

impl fmt::Display for HexDigest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for HexDigest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Evidence manifest with up to `N` entries, stored inline.
///
/// RAM estimate: about `96 * N + 64` bytes on 64-bit hosts, less on 32-bit
/// targets (estimate, not measured). Strings are borrowed for `'a`.
#[derive(Clone)]
pub struct Manifest<'a, const N: usize> {
    case_id: &'a str,
    creator_tool: &'a str,
    created_at: Rfc3339,
    entries: [Entry<'a>; N],
    len: usize,
}

impl<'a, const N: usize> Manifest<'a, N> {
    /// Creates an empty manifest.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidCaseId`] / [`Error::InvalidToolId`] unless 1..=64
    ///   bytes of `[A-Za-z0-9._:/+-]`;
    /// - [`Error::TimestampOutOfRange`] after 9999-12-31T23:59:59Z.
    pub fn new(case_id: &'a str, creator_tool: &'a str, created_at: u64) -> Result<Self, Error> {
        if !is_valid_identifier(case_id) {
            return Err(Error::InvalidCaseId);
        }
        if !is_valid_identifier(creator_tool) {
            return Err(Error::InvalidToolId);
        }
        Ok(Self {
            case_id,
            creator_tool,
            created_at: Rfc3339::new(created_at)?,
            entries: [Entry::PLACEHOLDER; N],
            len: 0,
        })
    }

    /// Appends an entry. Entry order is preserved in every output format.
    ///
    /// # Errors
    ///
    /// [`Error::DuplicateId`] if the id is already present,
    /// [`Error::CapacityExceeded`] if the manifest holds `N` entries.
    pub fn push(&mut self, entry: Entry<'a>) -> Result<(), Error> {
        if self.find(entry.id).is_some() {
            return Err(Error::DuplicateId);
        }
        let slot = self
            .entries
            .get_mut(self.len)
            .ok_or(Error::CapacityExceeded)?;
        *slot = entry;
        self.len += 1;
        Ok(())
    }

    /// Entries in insertion order.
    #[must_use]
    pub fn entries(&self) -> &[Entry<'a>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Entry with the given artifact id.
    #[must_use]
    pub fn find(&self, id: &str) -> Option<&Entry<'a>> {
        self.entries().iter().find(|e| e.id == id)
    }

    /// Looks up `id` and compares it with caller-computed values.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] if no entry has that id.
    pub fn verify(
        &self,
        id: &str,
        size: u64,
        sha256: &[u8; SHA256_LEN],
    ) -> Result<Verification, Error> {
        self.find(id)
            .map(|e| e.verify(size, sha256))
            .ok_or(Error::NotFound)
    }

    /// Case / engagement id.
    #[must_use]
    pub const fn case_id(&self) -> &'a str {
        self.case_id
    }

    /// Creator tool id.
    #[must_use]
    pub const fn creator_tool(&self) -> &'a str {
        self.creator_tool
    }

    /// Creation time.
    #[must_use]
    pub const fn created_at(&self) -> Rfc3339 {
        self.created_at
    }

    /// Number of entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if there are no entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of entries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }
}

impl<const N: usize> fmt::Debug for Manifest<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("case_id", &self.case_id)
            .field("creator_tool", &self.creator_tool)
            .field("created_at", &self.created_at.unix_seconds())
            .field("entries", &self.entries())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const D: [u8; 32] = [0xAB; 32];

    #[test]
    fn entry_validation() {
        assert_eq!(
            Entry::new("../x", ArtifactKind::Log, 1, D),
            Err(Error::InvalidArtifactId)
        );
        assert_eq!(
            Entry::new("x", ArtifactKind::Log, MAX_JSON_INTEGER + 1, D),
            Err(Error::ValueOutOfRange)
        );
        let e = Entry::new("x", ArtifactKind::Log, MAX_JSON_INTEGER, D).unwrap();
        assert_eq!(e.size(), MAX_JSON_INTEGER);
        assert_eq!(e.with_source("a\nb"), Err(Error::InvalidSource));
        assert_eq!(
            e.with_acquired_at(u64::MAX),
            Err(Error::TimestampOutOfRange)
        );
        assert_eq!(e.sensitivity(), Sensitivity::Confidential);
        let e = e.with_sensitivity(Sensitivity::Restricted);
        assert_eq!(e.sensitivity(), Sensitivity::Restricted);
    }

    #[test]
    fn verify_entry() {
        let e = Entry::new("fw.bin", ArtifactKind::FirmwareImage, 16, D).unwrap();
        assert!(e.verify(16, &D).is_match());
        let mut other = D;
        other[31] ^= 1;
        assert_eq!(
            e.verify(16, &other),
            Verification {
                size_matches: true,
                digest_matches: false
            }
        );
        assert_eq!(
            e.verify(17, &D),
            Verification {
                size_matches: false,
                digest_matches: true
            }
        );
    }

    #[test]
    fn manifest_push_find_duplicate_capacity() {
        let mut m = Manifest::<2>::new("CASE-1", "tool/0.1", 0).unwrap();
        m.push(Entry::new("a", ArtifactKind::Log, 1, D).unwrap()).unwrap();
        assert_eq!(
            m.push(Entry::new("a", ArtifactKind::Report, 2, D).unwrap()),
            Err(Error::DuplicateId)
        );
        m.push(Entry::new("b", ArtifactKind::Log, 1, D).unwrap()).unwrap();
        assert_eq!(
            m.push(Entry::new("c", ArtifactKind::Log, 1, D).unwrap()),
            Err(Error::CapacityExceeded)
        );
        assert_eq!(m.len(), 2);
        assert_eq!(m.find("b").map(Entry::id), Some("b"));
        assert!(m.find("c").is_none());
        assert_eq!(m.verify("c", 1, &D), Err(Error::NotFound));
        assert!(m.verify("a", 1, &D).unwrap().is_match());
    }

    #[test]
    fn manifest_header_validation() {
        assert_eq!(
            Manifest::<1>::new("", "t", 0).err(),
            Some(Error::InvalidCaseId)
        );
        assert_eq!(
            Manifest::<1>::new("c", "bad tool", 0).err(),
            Some(Error::InvalidToolId)
        );
        assert_eq!(
            Manifest::<1>::new("c", "t", u64::MAX).err(),
            Some(Error::TimestampOutOfRange)
        );
        let m = Manifest::<0>::new("c", "t", 0).unwrap();
        assert!(m.is_empty());
        assert_eq!(m.capacity(), 0);
    }

    #[test]
    fn debug_redacts_source() {
        let e = Entry::new("fw.bin", ArtifactKind::FirmwareImage, 1, D)
            .unwrap()
            .with_source("operator Jane at site 7")
            .unwrap();
        let s = format!("{e:?}");
        assert!(!s.contains("Jane"));
        assert!(s.contains("source_len: Some(23)"));
        assert!(s.contains(&"ab".repeat(32)));
    }

    #[test]
    fn digests_equal_constant_time_semantics() {
        assert!(digests_equal(&D, &D));
        assert!(!digests_equal(&D, &[0; 32]));
    }
}
