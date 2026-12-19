//! Supply-chain policy evaluation over supplied package metadata.

use crate::{
    DependencyFinding, FindingKind, FindingSink, LicenseExpression, LicensePolicy, LicenseVerdict,
    LockPackage, SourceKind, SpdxLimits,
};

/// Node capacity used by [`audit_licenses`] (stack ≈ 64 × 32 bytes on 32-bit).
pub const MAX_AUDIT_NODES: usize = 64;

/// A release the caller knows to be yanked (data comes from the caller, e.g.
/// an offline export of registry metadata; nothing is fetched here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct YankedRelease<'p> {
    /// Package name (exact match).
    pub name: &'p [u8],
    /// Version (exact match).
    pub version: &'p [u8],
}

impl<'p> YankedRelease<'p> {
    /// Creates an entry.
    #[must_use]
    pub const fn new(name: &'p [u8], version: &'p [u8]) -> Self {
        Self { name, version }
    }
}

/// Lockfile policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockPolicy<'p> {
    /// Accept git sources without a finding.
    pub allow_git: bool,
    /// Emit `LocalSource` (Info) for packages without a source.
    pub report_local: bool,
    /// Emit `MissingChecksum` for registry packages without `checksum`.
    /// Disable for package records without per-package checksums (format-v1
    /// lockfiles keep them in a quoted-key `[metadata]` table, which
    /// [`crate::LockReader`] rejects as unsupported syntax).
    pub require_registry_checksum: bool,
    /// Allowed registry `source` strings (exact match). Empty = any registry.
    pub allowed_sources: &'p [&'p [u8]],
    /// Caller-supplied yanked releases.
    pub yanked: &'p [YankedRelease<'p>],
}

impl<'p> LockPolicy<'p> {
    /// Git denied, local not reported, checksums required, any registry, no
    /// yanked list.
    pub const DEFAULT: Self = Self {
        allow_git: false,
        report_local: false,
        require_registry_checksum: true,
        allowed_sources: &[],
        yanked: &[],
    };

    /// Sets [`LockPolicy::allow_git`].
    #[must_use]
    pub const fn with_allow_git(self, allow_git: bool) -> Self {
        Self { allow_git, ..self }
    }

    /// Sets [`LockPolicy::report_local`].
    #[must_use]
    pub const fn with_report_local(self, report_local: bool) -> Self {
        Self { report_local, ..self }
    }

    /// Sets [`LockPolicy::require_registry_checksum`].
    #[must_use]
    pub const fn with_require_registry_checksum(self, require_registry_checksum: bool) -> Self {
        Self {
            require_registry_checksum,
            ..self
        }
    }

    /// Sets [`LockPolicy::allowed_sources`].
    #[must_use]
    pub const fn with_allowed_sources(self, allowed_sources: &'p [&'p [u8]]) -> Self {
        Self {
            allowed_sources,
            ..self
        }
    }

    /// Sets [`LockPolicy::yanked`].
    #[must_use]
    pub const fn with_yanked(self, yanked: &'p [YankedRelease<'p>]) -> Self {
        Self { yanked, ..self }
    }
}

impl Default for LockPolicy<'_> {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Counters returned by the audit functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct AuditSummary {
    /// Packages examined.
    pub packages: usize,
    /// Findings emitted to the sink (including any the sink dropped).
    pub findings: usize,
}

struct Counting<'s, S> {
    sink: &'s mut S,
    count: usize,
}

impl<'a, S: FindingSink<'a>> Counting<'_, S> {
    fn emit(&mut self, finding: DependencyFinding<'a>) {
        self.count = self.count.saturating_add(1);
        self.sink.push(finding);
    }
}

/// Audits lockfile packages against `policy`.
///
/// Per package, in order: duplicate name (one finding per later stanza,
/// detail = version of the first stanza with that name), source checks,
/// missing checksum, yanked. Duplicate detection is O(n²) comparisons
/// (n ≤ 4096 by default lockfile limits) and uses no memory.
pub fn audit_lock<'a, S: FindingSink<'a>>(
    packages: &[LockPackage<'a>],
    policy: &LockPolicy<'_>,
    sink: &mut S,
) -> AuditSummary {
    let mut out = Counting { sink, count: 0 };
    for (i, p) in packages.iter().enumerate() {
        let earlier = packages.get(..i).unwrap_or(&[]);
        if let Some(first) = earlier.iter().find(|q| q.name == p.name) {
            out.emit(DependencyFinding::new(
                FindingKind::DuplicateVersions,
                p.name,
                p.version,
                Some(first.version),
            ));
        }

        let kind = p.source_kind();
        match kind {
            SourceKind::Local => {
                if policy.report_local {
                    out.emit(DependencyFinding::new(FindingKind::LocalSource, p.name, p.version, None));
                }
            }
            SourceKind::Git => {
                if !policy.allow_git {
                    out.emit(DependencyFinding::new(FindingKind::GitSource, p.name, p.version, None));
                }
            }
            SourceKind::Registry | SourceKind::SparseRegistry => {
                let listed = p
                    .source
                    .is_some_and(|s| policy.allowed_sources.iter().any(|a| *a == s));
                if !policy.allowed_sources.is_empty() && !listed {
                    out.emit(DependencyFinding::new(
                        FindingKind::RegistryNotAllowed,
                        p.name,
                        p.version,
                        None,
                    ));
                }
                if policy.require_registry_checksum && p.checksum.is_none() {
                    out.emit(DependencyFinding::new(
                        FindingKind::MissingChecksum,
                        p.name,
                        p.version,
                        None,
                    ));
                }
            }
            _ => out.emit(DependencyFinding::new(FindingKind::OtherSource, p.name, p.version, None)),
        }

        if policy
            .yanked
            .iter()
            .any(|y| y.name == p.name && y.version == p.version)
        {
            out.emit(DependencyFinding::new(FindingKind::Yanked, p.name, p.version, None));
        }
    }
    AuditSummary {
        packages: packages.len(),
        findings: out.count,
    }
}

/// A package and its declared SPDX license expression (e.g. from
/// `cargo metadata` exported off-device; not read from `Cargo.lock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PackageLicense<'a> {
    /// Package name.
    pub name: &'a [u8],
    /// Version.
    pub version: &'a [u8],
    /// License expression, `None` if not declared.
    pub license: Option<&'a [u8]>,
}

impl<'a> PackageLicense<'a> {
    /// Creates an entry.
    #[must_use]
    pub const fn new(name: &'a [u8], version: &'a [u8], license: Option<&'a [u8]>) -> Self {
        Self {
            name,
            version,
            license,
        }
    }
}

/// Audits declared licenses.
///
/// Per item: `LicenseMissing` if `None`; `LicenseUnparseable` on any
/// [`crate::SpdxError`] (including more than [`MAX_AUDIT_NODES`] nodes);
/// otherwise one `LicenseUnknownId` per unknown id (see
/// [`LicensePolicy::is_unknown_id`]), then `LicenseDenied` or
/// `LicenseNotAllowed` according to the verdict.
pub fn audit_licenses<'a, S: FindingSink<'a>>(
    items: &[PackageLicense<'a>],
    policy: &LicensePolicy<'_>,
    limits: &SpdxLimits,
    sink: &mut S,
) -> AuditSummary {
    let mut out = Counting { sink, count: 0 };
    for item in items {
        let Some(text) = item.license else {
            out.emit(DependencyFinding::new(FindingKind::LicenseMissing, item.name, item.version, None));
            continue;
        };
        let expr = match LicenseExpression::<'a, MAX_AUDIT_NODES>::parse(text, limits) {
            Ok(expr) => expr,
            Err(_) => {
                out.emit(DependencyFinding::new(
                    FindingKind::LicenseUnparseable,
                    item.name,
                    item.version,
                    None,
                ));
                continue;
            }
        };
        for leaf in expr.leaves() {
            if policy.is_unknown_id(&leaf) {
                out.emit(DependencyFinding::new(
                    FindingKind::LicenseUnknownId,
                    item.name,
                    item.version,
                    Some(leaf.id),
                ));
            }
        }
        match expr.evaluate(policy) {
            LicenseVerdict::Allowed => {}
            LicenseVerdict::Denied => out.emit(DependencyFinding::new(
                FindingKind::LicenseDenied,
                item.name,
                item.version,
                None,
            )),
            _ => out.emit(DependencyFinding::new(
                FindingKind::LicenseNotAllowed,
                item.name,
                item.version,
                None,
            )),
        }
    }
    AuditSummary {
        packages: items.len(),
        findings: out.count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FindingBuffer;

    const REG: &[u8] = b"registry+https://github.com/rust-lang/crates.io-index";
    const SUM: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn lock_findings() {
        let packages = [
            LockPackage::new(b"app", b"0.1.0", None, None),
            LockPackage::new(b"util", b"1.0.0", Some(REG), Some(SUM)),
            LockPackage::new(b"util", b"2.0.0", Some(REG), None),
            LockPackage::new(b"gitdep", b"0.3.0", Some(&b"git+https://example.invalid/g#0"[..]), None),
            LockPackage::new(b"odd", b"1.0.0", Some(&b"path+file:///x"[..]), None),
            LockPackage::new(b"old", b"0.0.1", Some(&b"sparse+https://other.invalid/"[..]), Some(SUM)),
        ];
        let yanked = [YankedRelease::new(b"util", b"1.0.0")];
        let allowed: &[&[u8]] = &[REG];
        let policy = LockPolicy::DEFAULT
            .with_report_local(true)
            .with_allowed_sources(allowed)
            .with_yanked(&yanked);
        let mut buf: FindingBuffer<'_, 16> = FindingBuffer::new();
        let s = audit_lock(&packages, &policy, &mut buf);
        assert_eq!(s.packages, 6);
        assert_eq!(s.findings, 7);
        let kinds: [FindingKind; 7] = [
            FindingKind::LocalSource,
            FindingKind::Yanked,
            FindingKind::DuplicateVersions,
            FindingKind::MissingChecksum,
            FindingKind::GitSource,
            FindingKind::OtherSource,
            FindingKind::RegistryNotAllowed,
        ];
        for (f, k) in buf.as_slice().iter().zip(kinds) {
            assert_eq!(f.kind, k);
        }
        let dup = buf.as_slice()[2];
        assert_eq!((dup.package, dup.version, dup.detail), (&b"util"[..], &b"2.0.0"[..], Some(&b"1.0.0"[..])));

        let mut buf: FindingBuffer<'_, 16> = FindingBuffer::new();
        let relaxed = LockPolicy::DEFAULT
            .with_allow_git(true)
            .with_require_registry_checksum(false);
        let s = audit_lock(&packages, &relaxed, &mut buf);
        // Duplicate + other source only.
        assert_eq!(s.findings, 2);
    }

    #[test]
    fn license_findings() {
        let allow: &[&[u8]] = &[b"MIT", b"Apache-2.0"];
        let deny: &[&[u8]] = &[b"AGPL-3.0-only"];
        let known: &[&[u8]] = &[b"MIT", b"Apache-2.0", b"AGPL-3.0-only", b"GPL-2.0-only"];
        let policy = LicensePolicy::new(allow, deny).with_known_ids(known);
        let items = [
            PackageLicense::new(b"a", b"1", Some(&b"MIT OR Apache-2.0"[..])),
            PackageLicense::new(b"b", b"1", None),
            PackageLicense::new(b"c", b"1", Some(&b"MIT AND"[..])),
            PackageLicense::new(b"d", b"1", Some(&b"AGPL-3.0-only"[..])),
            PackageLicense::new(b"e", b"1", Some(&b"GPL-2.0-only"[..])),
            PackageLicense::new(b"f", b"1", Some(&b"Made-Up-1.0 OR MIT"[..])),
        ];
        let mut buf: FindingBuffer<'_, 16> = FindingBuffer::new();
        let s = audit_licenses(&items, &policy, &SpdxLimits::DEFAULT, &mut buf);
        assert_eq!(s.findings, 5);
        let got: [(FindingKind, &[u8]); 5] = [
            (FindingKind::LicenseMissing, b"b"),
            (FindingKind::LicenseUnparseable, b"c"),
            (FindingKind::LicenseDenied, b"d"),
            (FindingKind::LicenseNotAllowed, b"e"),
            (FindingKind::LicenseUnknownId, b"f"),
        ];
        for (f, (k, name)) in buf.as_slice().iter().zip(got) {
            assert_eq!((f.kind, f.package), (k, name));
        }
        assert_eq!(buf.as_slice()[4].detail, Some(&b"Made-Up-1.0"[..]));
    }
}
