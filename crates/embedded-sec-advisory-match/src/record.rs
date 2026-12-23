//! Borrowed advisory and inventory records modelled on the OSV schema
//! (<https://ossf.github.io/osv-schema/>, version 1.9.3).
//!
//! The records are plain borrowed views: the caller owns the strings and slices (for
//! example, a host tool that decoded OSV JSON, or `const` tables in firmware). All
//! constructors are `const fn`, so records can live in flash.

/// The `introduced` special value that sorts before every other version.
pub const INTRODUCED_ZERO: &str = "0";

/// The wildcard package name meaning "every package in the ecosystem".
pub const WILDCARD_NAME: &str = "*";

/// One OSV range event (`affected[].ranges[].events[]`). Each event has exactly one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Event<'a> {
    /// `{"introduced": v}`; `"0"` means "before every version".
    Introduced(&'a str),
    /// `{"fixed": v}`; `v` itself is not affected.
    Fixed(&'a str),
    /// `{"last_affected": v}`; `v` itself is affected, later versions are not.
    LastAffected(&'a str),
    /// `{"limit": v}`; versions at or above every limit are outside the range. A value
    /// containing `*` means infinity.
    Limit(&'a str),
}

impl<'a> Event<'a> {
    /// The event's version string.
    #[must_use]
    pub const fn version(&self) -> &'a str {
        match *self {
            Self::Introduced(v) | Self::Fixed(v) | Self::LastAffected(v) | Self::Limit(v) => v,
        }
    }
}

/// OSV range type (`affected[].ranges[].type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RangeType<'a> {
    /// `SEMVER`: SemVer 2.0.0 versions and precedence.
    Semver,
    /// `ECOSYSTEM`: ecosystem-specific ordering.
    Ecosystem,
    /// `GIT`: commit hashes; needs the commit graph.
    Git,
    /// Any other type string (kept verbatim).
    Other(&'a str),
}

impl<'a> RangeType<'a> {
    /// Maps the OSV `type` string (case-sensitive, as in the schema).
    #[must_use]
    pub fn from_osv(value: &'a str) -> Self {
        match value {
            "SEMVER" => Self::Semver,
            "ECOSYSTEM" => Self::Ecosystem,
            "GIT" => Self::Git,
            other => Self::Other(other),
        }
    }

    /// The OSV `type` string.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        match *self {
            Self::Semver => "SEMVER",
            Self::Ecosystem => "ECOSYSTEM",
            Self::Git => "GIT",
            Self::Other(s) => s,
        }
    }
}

/// One OSV range (`affected[].ranges[]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Range<'a> {
    /// Range type.
    pub range_type: RangeType<'a>,
    /// Events in record order (they need not be sorted).
    pub events: &'a [Event<'a>],
}

impl<'a> Range<'a> {
    /// Creates a range.
    #[must_use]
    pub const fn new(range_type: RangeType<'a>, events: &'a [Event<'a>]) -> Self {
        Self { range_type, events }
    }
}

/// A package identity (`affected[].package` without `purl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Package<'a> {
    /// Ecosystem string, e.g. `crates.io`, `npm`, `Debian:12` (compared byte-exactly; see
    /// [`crate::IndeterminateReason::EcosystemSuffix`] for a `:` suffix on one side only).
    pub ecosystem: &'a str,
    /// Package name within the ecosystem (compared byte-exactly; `*` = wildcard when used
    /// in an advisory).
    pub name: &'a str,
}

impl<'a> Package<'a> {
    /// Creates a package identity.
    #[must_use]
    pub const fn new(ecosystem: &'a str, name: &'a str) -> Self {
        Self { ecosystem, name }
    }

    /// `true` if this advisory package names `candidate`: same ecosystem string and same
    /// name, or this name is the wildcard `*`.
    #[must_use]
    pub fn names(&self, candidate: &Package<'_>) -> bool {
        self.ecosystem == candidate.ecosystem
            && self.covers_name(candidate)
    }

    /// `true` if the names match and one ecosystem string continues the other with a `:`
    /// suffix, such as `Debian` and `Debian:12`. The schema makes that suffix optional for
    /// several ecosystems, so the two sides may or may not mean the same package.
    pub(crate) fn may_name(&self, candidate: &Package<'_>) -> bool {
        self.covers_name(candidate)
            && (has_suffix(self.ecosystem, candidate.ecosystem)
                || has_suffix(candidate.ecosystem, self.ecosystem))
    }

    fn covers_name(&self, candidate: &Package<'_>) -> bool {
        self.name == WILDCARD_NAME || self.name == candidate.name
    }
}

/// `true` if `ecosystem` is `base` followed by `:` and anything else.
fn has_suffix(ecosystem: &str, base: &str) -> bool {
    ecosystem
        .strip_prefix(base)
        .is_some_and(|rest| rest.starts_with(':'))
}

/// One entry of an advisory's `affected` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Affected<'a> {
    /// Affected package. `None` for entries without a `package` object, which the schema
    /// recommends for Git-only entries; they never name an inventory package.
    pub package: Option<Package<'a>>,
    /// Affected ranges.
    pub ranges: &'a [Range<'a>],
    /// Explicitly enumerated affected versions. Compared byte-exactly, and also by SemVer
    /// precedence for ecosystems in [`crate::MatchConfig::semver_ecosystems`].
    pub versions: &'a [&'a str],
}

impl<'a> Affected<'a> {
    /// Creates an affected entry.
    #[must_use]
    pub const fn new(
        package: Package<'a>,
        ranges: &'a [Range<'a>],
        versions: &'a [&'a str],
    ) -> Self {
        Self {
            package: Some(package),
            ranges,
            versions,
        }
    }

    /// Creates an entry that has no `package` object (Git-only entries).
    #[must_use]
    pub const fn without_package(ranges: &'a [Range<'a>], versions: &'a [&'a str]) -> Self {
        Self {
            package: None,
            ranges,
            versions,
        }
    }
}

/// An advisory record (subset of an OSV entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Advisory<'a> {
    /// Advisory identifier (`id`).
    pub id: &'a str,
    /// Alias identifiers (`aliases`), passed through.
    pub aliases: &'a [&'a str],
    /// Withdrawal timestamp (`withdrawn`); `Some` means the entry was withdrawn. The value
    /// is not compared with the current time (this crate has no clock).
    pub withdrawn: Option<&'a str>,
    /// Affected entries.
    pub affected: &'a [Affected<'a>],
    /// Optional opaque severity label (e.g. from `database_specific.severity`), passed
    /// through to findings without interpretation.
    pub severity: Option<&'a str>,
}

impl<'a> Advisory<'a> {
    /// Creates an advisory with no aliases, not withdrawn, without severity.
    #[must_use]
    pub const fn new(id: &'a str, affected: &'a [Affected<'a>]) -> Self {
        Self {
            id,
            aliases: &[],
            withdrawn: None,
            affected,
            severity: None,
        }
    }

    /// Sets the aliases.
    #[must_use]
    pub const fn with_aliases(mut self, aliases: &'a [&'a str]) -> Self {
        self.aliases = aliases;
        self
    }

    /// Marks the advisory as withdrawn at `timestamp` (RFC 3339 text, not validated).
    #[must_use]
    pub const fn with_withdrawn(mut self, timestamp: &'a str) -> Self {
        self.withdrawn = Some(timestamp);
        self
    }

    /// Sets the opaque severity label.
    #[must_use]
    pub const fn with_severity(mut self, severity: &'a str) -> Self {
        self.severity = Some(severity);
        self
    }

    /// `true` if the advisory carries a `withdrawn` timestamp.
    #[must_use]
    pub const fn is_withdrawn(&self) -> bool {
        self.withdrawn.is_some()
    }
}

/// One inventory entry: a package at a concrete version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PackageVersion<'a> {
    /// Package identity.
    pub package: Package<'a>,
    /// Installed version string.
    pub version: &'a str,
}

impl<'a> PackageVersion<'a> {
    /// Creates an inventory entry.
    #[must_use]
    pub const fn new(ecosystem: &'a str, name: &'a str, version: &'a str) -> Self {
        Self {
            package: Package::new(ecosystem, name),
            version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_type_maps_osv_strings() {
        assert_eq!(RangeType::from_osv("SEMVER"), RangeType::Semver);
        assert_eq!(RangeType::from_osv("ECOSYSTEM"), RangeType::Ecosystem);
        assert_eq!(RangeType::from_osv("GIT"), RangeType::Git);
        assert_eq!(RangeType::from_osv("semver"), RangeType::Other("semver"));
        assert_eq!(RangeType::from_osv(""), RangeType::Other(""));
        for t in [RangeType::Semver, RangeType::Ecosystem, RangeType::Git, RangeType::Other("X")] {
            assert_eq!(RangeType::from_osv(t.as_str()), t);
        }
    }

    #[test]
    fn package_names_exact_and_wildcard() {
        let adv = Package::new("crates.io", "demo-crate");
        assert!(adv.names(&Package::new("crates.io", "demo-crate")));
        assert!(!adv.names(&Package::new("crates.io", "demo_crate")));
        assert!(!adv.names(&Package::new("npm", "demo-crate")));
        let wild = Package::new("npm", WILDCARD_NAME);
        assert!(wild.names(&Package::new("npm", "anything")));
        assert!(!wild.names(&Package::new("PyPI", "anything")));
        // A wildcard in the inventory does not match a concrete advisory name.
        assert!(!adv.names(&Package::new("crates.io", "*")));
    }

    #[test]
    fn event_version_accessor() {
        assert_eq!(Event::Introduced("0").version(), "0");
        assert_eq!(Event::Fixed("1.0.0").version(), "1.0.0");
        assert_eq!(Event::LastAffected("2.0.0").version(), "2.0.0");
        assert_eq!(Event::Limit("*").version(), "*");
    }

    const EVENTS: &[Event<'static>] = &[Event::Introduced("0"), Event::Fixed("1.0.2")];
    const RANGES: &[Range<'static>] = &[Range::new(RangeType::Semver, EVENTS)];
    const AFFECTED: &[Affected<'static>] =
        &[Affected::new(Package::new("crates.io", "demo"), RANGES, &[])];
    const ADVISORY: Advisory<'static> = Advisory::new("TEST-0001", AFFECTED)
        .with_aliases(&["TEST-ALIAS-1"])
        .with_severity("HIGH");

    #[test]
    fn const_construction_works() {
        assert_eq!(ADVISORY.id, "TEST-0001");
        assert_eq!(ADVISORY.aliases, &["TEST-ALIAS-1"]);
        assert_eq!(ADVISORY.severity, Some("HIGH"));
        assert!(!ADVISORY.is_withdrawn());
        assert!(ADVISORY.with_withdrawn("2026-01-01T00:00:00Z").is_withdrawn());
        assert_eq!(ADVISORY.affected[0].ranges[0].events.len(), 2);
        assert_eq!(ADVISORY.affected[0].package, Some(Package::new("crates.io", "demo")));
        assert_eq!(Affected::without_package(RANGES, &[]).package, None);
    }
}
