//! Findings and bounded sinks.

use core::fmt;

/// Finding severity (ordered).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a finding reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Another stanza with the same name exists (detail: its version).
    DuplicateVersions,
    /// Package comes from a git repository.
    GitSource,
    /// Package has no source (path dependency or workspace member).
    LocalSource,
    /// Source scheme is neither registry, sparse registry nor git.
    OtherSource,
    /// Registry source not in [`crate::LockPolicy::allowed_sources`].
    RegistryNotAllowed,
    /// Registry package without `checksum`.
    MissingChecksum,
    /// Name and version are in the caller-supplied yanked list.
    Yanked,
    /// License expression evaluates to `Denied`.
    LicenseDenied,
    /// License expression evaluates to `NotAllowed`.
    LicenseNotAllowed,
    /// License id not in the caller's known-id list (detail: the id).
    LicenseUnknownId,
    /// License expression could not be parsed.
    LicenseUnparseable,
    /// No license expression supplied.
    LicenseMissing,
}

impl FindingKind {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateVersions => "duplicate_versions",
            Self::GitSource => "git_source",
            Self::LocalSource => "local_source",
            Self::OtherSource => "other_source",
            Self::RegistryNotAllowed => "registry_not_allowed",
            Self::MissingChecksum => "missing_checksum",
            Self::Yanked => "yanked",
            Self::LicenseDenied => "license_denied",
            Self::LicenseNotAllowed => "license_not_allowed",
            Self::LicenseUnknownId => "license_unknown_id",
            Self::LicenseUnparseable => "license_unparseable",
            Self::LicenseMissing => "license_missing",
        }
    }

    /// Default severity used by the audit functions.
    #[must_use]
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::LocalSource => Severity::Info,
            Self::DuplicateVersions => Severity::Low,
            Self::GitSource
            | Self::OtherSource
            | Self::MissingChecksum
            | Self::LicenseNotAllowed
            | Self::LicenseUnknownId
            | Self::LicenseUnparseable
            | Self::LicenseMissing => Severity::Medium,
            Self::RegistryNotAllowed | Self::Yanked | Self::LicenseDenied => Severity::High,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One finding, borrowing package metadata. Never carries source URLs
/// (which can embed credentials) or checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DependencyFinding<'a> {
    /// Kind.
    pub kind: FindingKind,
    /// Severity.
    pub severity: Severity,
    /// Package name.
    pub package: &'a [u8],
    /// Package version.
    pub version: &'a [u8],
    /// Kind-specific detail (other version, unknown license id).
    pub detail: Option<&'a [u8]>,
}

impl<'a> DependencyFinding<'a> {
    /// Finding with the kind's default severity.
    #[must_use]
    pub const fn new(kind: FindingKind, package: &'a [u8], version: &'a [u8], detail: Option<&'a [u8]>) -> Self {
        Self {
            kind,
            severity: kind.default_severity(),
            package,
            version,
            detail,
        }
    }

    const PLACEHOLDER: Self = Self::new(FindingKind::LocalSource, b"", b"", None);
}

/// Receives findings. Implement it to stream findings (e.g. to a log).
pub trait FindingSink<'a> {
    /// Accepts one finding. Must not panic.
    fn push(&mut self, finding: DependencyFinding<'a>);
}

/// Fixed-capacity finding buffer; extra findings are counted, not stored.
#[derive(Clone)]
pub struct FindingBuffer<'a, const N: usize> {
    items: [DependencyFinding<'a>; N],
    len: usize,
    dropped: usize,
}

impl<'a, const N: usize> FindingBuffer<'a, N> {
    /// Empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [DependencyFinding::PLACEHOLDER; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Stored findings.
    #[must_use]
    pub fn as_slice(&self) -> &[DependencyFinding<'a>] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Highest stored severity.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.as_slice().iter().map(|f| f.severity).max()
    }

    /// Number of stored findings of `kind`.
    #[must_use]
    pub fn count(&self, kind: FindingKind) -> usize {
        self.as_slice().iter().filter(|f| f.kind == kind).count()
    }
}

impl<const N: usize> Default for FindingBuffer<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const N: usize> FindingSink<'a> for FindingBuffer<'a, N> {
    fn push(&mut self, finding: DependencyFinding<'a>) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = finding;
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

impl<const N: usize> fmt::Debug for FindingBuffer<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FindingBuffer")
            .field("findings", &self.as_slice())
            .field("dropped", &self.dropped)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffer_overflow_counts() {
        let mut b: FindingBuffer<'_, 1> = FindingBuffer::new();
        b.push(DependencyFinding::new(FindingKind::GitSource, b"a", b"1", None));
        b.push(DependencyFinding::new(FindingKind::Yanked, b"b", b"2", None));
        assert_eq!(b.as_slice().len(), 1);
        assert_eq!(b.dropped(), 1);
        assert_eq!(b.max_severity(), Some(Severity::Medium));
        assert_eq!(b.count(FindingKind::GitSource), 1);
        let empty: FindingBuffer<'_, 0> = FindingBuffer::new();
        assert_eq!(empty.max_severity(), None);
    }

    #[test]
    fn names() {
        assert_eq!(FindingKind::MissingChecksum.as_str(), "missing_checksum");
        assert_eq!(FindingKind::Yanked.default_severity(), Severity::High);
        assert!(Severity::Critical > Severity::Info);
    }
}
