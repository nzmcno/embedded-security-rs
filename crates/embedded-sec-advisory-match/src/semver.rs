//! SemVer 2.0.0 parsing and precedence (<https://semver.org/spec/v2.0.0.html>).
//!
//! Independently implemented from the specification text: §2 (version core, no leading
//! zeros), §9 (pre-release identifiers), §10 (build metadata, ignored for precedence),
//! §11 (precedence) and the BNF grammar. No `v` prefix is accepted (the OSV schema states
//! SEMVER range versions have no leading `v`).

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use crate::error::{VersionError, VersionPart};

/// Maximum accepted version string length in bytes (crate decision; bounds parse work).
pub const MAX_VERSION_LEN: usize = 256;

/// A borrowed, validated SemVer 2.0.0 version.
///
/// Equality, ordering and hashing all follow SemVer **precedence** (§11): build metadata
/// is ignored, so `1.0.0+a == 1.0.0+b`. Use [`Version::as_str`] for the exact input text.
///
/// A `Version` can only be created by [`Version::parse`], which guarantees the
/// invariants the comparison relies on (e.g. no leading zeros in numeric identifiers).
#[derive(Debug, Clone, Copy)]
pub struct Version<'a> {
    raw: &'a str,
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<&'a str>,
    build: Option<&'a str>,
}

impl<'a> Version<'a> {
    /// Parses a SemVer 2.0.0 version string.
    ///
    /// # Errors
    ///
    /// Returns a [`VersionError`] describing the first violation found (checked in the
    /// order: length, core component count, major, minor, patch, pre-release, build).
    pub fn parse(input: &'a str) -> Result<Self, VersionError> {
        if input.is_empty() {
            return Err(VersionError::Empty);
        }
        if input.len() > MAX_VERSION_LEN {
            return Err(VersionError::TooLong);
        }
        // Build metadata starts at the first '+'; '+' is not allowed anywhere else.
        let (rest, build) = match input.split_once('+') {
            Some((left, build)) => (left, Some(build)),
            None => (input, None),
        };
        // The pre-release starts at the first '-'; the core never contains '-'.
        let (core, pre) = match rest.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (rest, None),
        };
        let mut parts = core.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VersionError::CoreComponentCount);
        };
        let major = parse_core_number(major, VersionPart::Major)?;
        let minor = parse_core_number(minor, VersionPart::Minor)?;
        let patch = parse_core_number(patch, VersionPart::Patch)?;
        if let Some(pre) = pre {
            validate_identifiers(pre, VersionPart::Prerelease)?;
        }
        if let Some(build) = build {
            validate_identifiers(build, VersionPart::Build)?;
        }
        Ok(Self {
            raw: input,
            major,
            minor,
            patch,
            pre,
            build,
        })
    }

    /// Major version.
    #[must_use]
    pub const fn major(&self) -> u64 {
        self.major
    }

    /// Minor version.
    #[must_use]
    pub const fn minor(&self) -> u64 {
        self.minor
    }

    /// Patch version.
    #[must_use]
    pub const fn patch(&self) -> u64 {
        self.patch
    }

    /// Pre-release identifiers without the leading `-`, if any.
    #[must_use]
    pub const fn pre(&self) -> Option<&'a str> {
        self.pre
    }

    /// Build metadata without the leading `+`, if any.
    #[must_use]
    pub const fn build(&self) -> Option<&'a str> {
        self.build
    }

    /// `true` if the version has pre-release identifiers.
    #[must_use]
    pub const fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }

    /// The exact input text, including build metadata.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }

    /// Compares two versions by SemVer 2.0.0 precedence (§11). Build metadata is ignored.
    #[must_use]
    pub fn cmp_precedence(&self, other: &Version<'_>) -> Ordering {
        self.major
            .cmp(&other.major)
            .then(self.minor.cmp(&other.minor))
            .then(self.patch.cmp(&other.patch))
            .then_with(|| cmp_pre(self.pre, other.pre))
    }
}

/// Parses a version core component: `0` or a digit sequence without a leading zero.
fn parse_core_number(s: &str, part: VersionPart) -> Result<u64, VersionError> {
    let bytes = s.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return Err(VersionError::EmptyIdentifier(part));
    };
    if !bytes.iter().all(u8::is_ascii_digit) {
        return Err(VersionError::InvalidCharacter(part));
    }
    if first == b'0' && !rest.is_empty() {
        return Err(VersionError::LeadingZero(part));
    }
    let mut value: u64 = 0;
    for &b in bytes {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(VersionError::NumericOverflow(part))?;
    }
    Ok(value)
}

/// Validates dot-separated pre-release or build identifiers.
///
/// Both: non-empty, `[0-9A-Za-z-]` only. Pre-release only: numeric identifiers must not
/// have leading zeros (§9). Build identifiers may (§10 example `1.0.0-alpha+001`).
fn validate_identifiers(s: &str, part: VersionPart) -> Result<(), VersionError> {
    for ident in s.split('.') {
        let bytes = ident.as_bytes();
        if bytes.is_empty() {
            return Err(VersionError::EmptyIdentifier(part));
        }
        if !bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(VersionError::InvalidCharacter(part));
        }
        if part == VersionPart::Prerelease
            && bytes.len() > 1
            && bytes.first() == Some(&b'0')
            && bytes.iter().all(u8::is_ascii_digit)
        {
            return Err(VersionError::LeadingZero(part));
        }
    }
    Ok(())
}

/// §11.3: a version without pre-release has higher precedence than one with.
fn cmp_pre(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => cmp_pre_identifiers(a, b),
    }
}

/// §11.4: identifier-by-identifier comparison; a longer list wins if all shared ones are equal.
fn cmp_pre_identifiers(a: &str, b: &str) -> Ordering {
    let mut left = a.split('.');
    let mut right = b.split('.');
    // Bounded: each iteration consumes one identifier from at least one side.
    loop {
        match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = cmp_identifier(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn is_numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// §11.4.1–3: numeric identifiers compare numerically, alphanumeric ones in ASCII order,
/// numeric < alphanumeric.
fn cmp_identifier(x: &str, y: &str) -> Ordering {
    match (is_numeric(x), is_numeric(y)) {
        // No leading zeros (validated), so a longer digit string is a larger number and
        // equal-length digit strings compare like their bytes. Works for any length.
        (true, true) => x.len().cmp(&y.len()).then_with(|| x.as_bytes().cmp(y.as_bytes())),
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => x.as_bytes().cmp(y.as_bytes()),
    }
}

impl PartialEq for Version<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_precedence(other) == Ordering::Equal
    }
}

impl Eq for Version<'_> {}

impl PartialOrd for Version<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_precedence(other)
    }
}

impl Hash for Version<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Precedence-equal versions have identical core numbers and byte-identical
        // pre-release strings (numeric identifiers have no leading zeros), so hashing these
        // fields is consistent with `Eq`. Build metadata is deliberately excluded.
        self.major.hash(state);
        self.minor.hash(state);
        self.patch.hash(state);
        self.pre.hash(state);
    }
}

impl fmt::Display for Version<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version<'_> {
        match Version::parse(s) {
            Ok(v) => v,
            Err(e) => panic!("{s:?} should parse: {e}"),
        }
    }

    #[test]
    fn parses_core_components() {
        let x = v("1.22.333");
        assert_eq!((x.major(), x.minor(), x.patch()), (1, 22, 333));
        assert_eq!(x.pre(), None);
        assert_eq!(x.build(), None);
        assert!(!x.is_prerelease());
        assert_eq!(x.as_str(), "1.22.333");
    }

    #[test]
    fn parses_spec_section_9_examples() {
        // §9 examples.
        for s in ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7", "1.0.0-x.7.z.92", "1.0.0-x-y-z.--"] {
            let x = v(s);
            assert!(x.is_prerelease(), "{s}");
        }
        assert_eq!(v("1.0.0-x-y-z.--").pre(), Some("x-y-z.--"));
    }

    #[test]
    fn parses_spec_section_10_examples() {
        // §10 examples.
        assert_eq!(v("1.0.0-alpha+001").build(), Some("001"));
        assert_eq!(v("1.0.0+20130313144700").build(), Some("20130313144700"));
        let x = v("1.0.0-beta+exp.sha.5114f85");
        assert_eq!(x.pre(), Some("beta"));
        assert_eq!(x.build(), Some("exp.sha.5114f85"));
        let y = v("1.0.0+21AF26D3----117B344092BD");
        assert_eq!(y.pre(), None);
        assert_eq!(y.build(), Some("21AF26D3----117B344092BD"));
    }

    #[test]
    fn zero_components_are_valid() {
        let x = v("0.0.0");
        assert_eq!((x.major(), x.minor(), x.patch()), (0, 0, 0));
        assert!(Version::parse("1.0.0-0").is_ok());
        assert!(Version::parse("1.0.0-0a").is_ok(), "alphanumeric may start with 0");
    }

    #[test]
    fn u64_max_is_accepted_and_overflow_rejected() {
        let x = v("18446744073709551615.0.0");
        assert_eq!(x.major(), u64::MAX);
        assert_eq!(
            Version::parse("18446744073709551616.0.0"),
            Err(VersionError::NumericOverflow(VersionPart::Major))
        );
        assert_eq!(
            Version::parse("0.0.99999999999999999999"),
            Err(VersionError::NumericOverflow(VersionPart::Patch))
        );
    }

    #[test]
    fn rejects_malformed_versions() {
        use VersionError as E;
        use VersionPart as P;
        let cases: &[(&str, VersionError)] = &[
            ("", E::Empty),
            ("1", E::CoreComponentCount),
            ("1.2", E::CoreComponentCount),
            ("1.2.3.4", E::CoreComponentCount),
            ("-1.2.3", E::CoreComponentCount),
            ("v1.2.3", E::InvalidCharacter(P::Major)),
            (" 1.2.3", E::InvalidCharacter(P::Major)),
            ("1.2.x", E::InvalidCharacter(P::Patch)),
            ("1..3", E::EmptyIdentifier(P::Minor)),
            ("1.2.", E::EmptyIdentifier(P::Patch)),
            ("01.2.3", E::LeadingZero(P::Major)),
            ("1.02.3", E::LeadingZero(P::Minor)),
            ("1.2.03", E::LeadingZero(P::Patch)),
            ("1.2.3-", E::EmptyIdentifier(P::Prerelease)),
            ("1.2.3-a..b", E::EmptyIdentifier(P::Prerelease)),
            ("1.2.3-a.", E::EmptyIdentifier(P::Prerelease)),
            ("1.2.3-01", E::LeadingZero(P::Prerelease)),
            ("1.2.3-a_b", E::InvalidCharacter(P::Prerelease)),
            ("1.2.3-\u{e9}", E::InvalidCharacter(P::Prerelease)),
            ("1.2.3+", E::EmptyIdentifier(P::Build)),
            ("1.2.3+a+b", E::InvalidCharacter(P::Build)),
            ("1.2.3+a..b", E::EmptyIdentifier(P::Build)),
            ("1.2.3 ", E::InvalidCharacter(P::Patch)),
            ("0", E::CoreComponentCount),
            ("*", E::CoreComponentCount),
        ];
        for (input, expected) in cases {
            assert_eq!(Version::parse(input), Err(*expected), "input {input:?}");
        }
    }

    #[test]
    fn build_identifiers_may_have_leading_zeros() {
        assert!(Version::parse("1.2.3+01.007").is_ok());
    }

    #[test]
    fn length_limit_boundaries() {
        // "1.0.0-" is 6 bytes; pad the pre-release with 'a' to reach exact lengths.
        let mut buf = [b'a'; MAX_VERSION_LEN + 1];
        buf[..6].copy_from_slice(b"1.0.0-");
        let at_max = core::str::from_utf8(&buf[..MAX_VERSION_LEN]).unwrap_or("");
        let over = core::str::from_utf8(&buf[..]).unwrap_or("");
        assert!(Version::parse(at_max).is_ok());
        assert_eq!(Version::parse(over), Err(VersionError::TooLong));
    }

    #[test]
    fn build_metadata_is_ignored_for_equality_and_order() {
        assert_eq!(v("1.0.0+a"), v("1.0.0+b"));
        assert_eq!(v("1.0.0+a").cmp(&v("1.0.0")), Ordering::Equal);
        assert_eq!(v("1.0.0-rc.1+x"), v("1.0.0-rc.1"));
    }

    #[test]
    fn numeric_identifiers_compare_numerically_even_when_long() {
        assert!(v("1.0.0-2") < v("1.0.0-10"));
        assert!(v("1.0.0-99999999999999999999999") < v("1.0.0-100000000000000000000000"));
        assert!(v("1.0.0-9") < v("1.0.0-a"), "numeric < alphanumeric");
        assert!(v("1.0.0-Z") < v("1.0.0-a"), "ASCII order: uppercase first");
        assert!(v("1.0.0--") < v("1.0.0-0a"), "'-' (0x2D) < '0' (0x30)");
    }

    #[test]
    fn display_round_trips_input() {
        let s = "1.0.0-beta+exp.sha.5114f85";
        let x = v(s);
        let mut out = std::string::String::new();
        use core::fmt::Write as _;
        assert!(write!(out, "{x}").is_ok());
        assert_eq!(out, s);
    }
}
