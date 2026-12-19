//! Bounded DNS-ID matching (RFC 6125 §6.4, tightened per RFC 9525 §6.3).
//!
//! Rules implemented (paraphrased):
//! - Comparison is ASCII case-insensitive; one trailing dot is ignored on
//!   both sides. Non-ASCII input never matches (callers must convert
//!   U-labels to A-labels first; IDNA is out of scope).
//! - A wildcard is only recognised as the complete left-most label `*`,
//!   followed by at least two further non-empty labels (so `*.test` and
//!   `*.` never match). It matches exactly one non-empty left-most label of
//!   the reference identifier; it never spans dots.
//! - Any other `*` (partial label such as `w*.example.test`, or a wildcard
//!   in a non-left-most label) makes the pattern match nothing.
//! - Inputs longer than [`MAX_HOSTNAME_LEN`] never match.

use crate::Error;

/// Maximum hostname length in octets (RFC 1035 §2.3.4, without trailing dot).
pub const MAX_HOSTNAME_LEN: usize = 253;
/// Maximum label length in octets (RFC 1035 §2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Kind of reference identifier accepted by [`validate_reference_hostname`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReferenceKind {
    /// A syntactically valid DNS hostname.
    DnsName,
    /// An IP address literal (contains `:` or ends in an all-digit label).
    /// DNS-ID matching does not apply; IP-ID checks are out of scope.
    IpLiteral,
}

fn strip_trailing_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

/// Validates a reference hostname (the name the client intended to reach).
///
/// Labels must be 1..=63 ASCII letters, digits or interior hyphens; the
/// whole name at most 253 octets after removing one trailing dot.
///
/// # Errors
///
/// Returns the first syntax problem found.
pub fn validate_reference_hostname(host: &str) -> Result<ReferenceKind, Error> {
    let host = strip_trailing_dot(host);
    if host.is_empty() {
        return Err(Error::EmptyHostname);
    }
    if host.len() > MAX_HOSTNAME_LEN {
        return Err(Error::HostnameTooLong);
    }
    if host.contains(':') {
        return Ok(ReferenceKind::IpLiteral);
    }
    let mut last_label_numeric = false;
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            return Err(Error::EmptyLabel);
        }
        if bytes.len() > MAX_LABEL_LEN {
            return Err(Error::LabelTooLong);
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            || bytes.first() == Some(&b'-')
            || bytes.last() == Some(&b'-')
        {
            return Err(Error::InvalidHostnameCharacter);
        }
        last_label_numeric = bytes.iter().all(u8::is_ascii_digit);
    }
    if last_label_numeric {
        Ok(ReferenceKind::IpLiteral)
    } else {
        Ok(ReferenceKind::DnsName)
    }
}

/// Returns `true` if the presented identifier `pattern` (a SAN `dNSName` or,
/// where policy allows, a CN) matches the reference hostname `reference`.
///
/// See the module documentation for the exact rules.
#[must_use]
pub fn hostname_matches(pattern: &str, reference: &str) -> bool {
    let pattern = strip_trailing_dot(pattern);
    let reference = strip_trailing_dot(reference);
    if pattern.is_empty()
        || reference.is_empty()
        || pattern.len() > MAX_HOSTNAME_LEN
        || reference.len() > MAX_HOSTNAME_LEN
        || !pattern.is_ascii()
        || !reference.is_ascii()
        || reference.contains('*')
    {
        return false;
    }

    if let Some(rest) = pattern.strip_prefix("*.") {
        if rest.contains('*') {
            return false;
        }
        let mut labels: usize = 0;
        for label in rest.split('.') {
            if label.is_empty() {
                return false;
            }
            labels = labels.saturating_add(1);
        }
        if labels < 2 {
            return false;
        }
        let Some((first, after)) = reference.split_once('.') else {
            return false;
        };
        return !first.is_empty() && after.eq_ignore_ascii_case(rest);
    }

    if pattern.contains('*') {
        return false;
    }
    pattern.eq_ignore_ascii_case(reference)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_is_case_insensitive() {
        assert!(hostname_matches("Example.Test", "example.test"));
        assert!(hostname_matches("example.test.", "EXAMPLE.TEST"));
        assert!(!hostname_matches("example.test", "example.tes"));
        assert!(!hostname_matches("", ""));
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        assert!(hostname_matches("*.example.test", "a.example.test"));
        assert!(hostname_matches("*.example.test", "A-1.Example.Test"));
        assert!(!hostname_matches("*.example.test", "example.test"));
        assert!(!hostname_matches("*.example.test", "a.b.example.test"));
        assert!(!hostname_matches("*.example.test", ".example.test"));
    }

    #[test]
    fn wildcard_restrictions() {
        assert!(!hostname_matches("*.test", "a.test"));
        assert!(!hostname_matches("*", "test"));
        assert!(!hostname_matches("*.", "a."));
        assert!(!hostname_matches("w*.example.test", "www.example.test"));
        assert!(!hostname_matches("a.*.example.test", "a.b.example.test"));
        assert!(!hostname_matches("*.*.example.test", "a.b.example.test"));
        assert!(!hostname_matches("*.example..test", "a.example..test"));
        assert!(!hostname_matches("*.example.test", "*.example.test"));
    }

    #[test]
    fn non_ascii_and_oversized_never_match() {
        assert!(!hostname_matches("bücher.example.test", "bücher.example.test"));
        let long = "a".repeat(254);
        assert!(!hostname_matches(&long, &long));
        let ok = "a".repeat(253);
        assert!(hostname_matches(&ok, &ok));
    }

    #[test]
    fn reference_validation() {
        assert_eq!(validate_reference_hostname("example.test"), Ok(ReferenceKind::DnsName));
        assert_eq!(validate_reference_hostname("example.test."), Ok(ReferenceKind::DnsName));
        assert_eq!(validate_reference_hostname("192.0.2.1"), Ok(ReferenceKind::IpLiteral));
        assert_eq!(validate_reference_hostname("2001:db8::1"), Ok(ReferenceKind::IpLiteral));
        assert_eq!(validate_reference_hostname(""), Err(Error::EmptyHostname));
        assert_eq!(validate_reference_hostname("."), Err(Error::EmptyHostname));
        assert_eq!(validate_reference_hostname("a..b"), Err(Error::EmptyLabel));
        assert_eq!(validate_reference_hostname("-a.test"), Err(Error::InvalidHostnameCharacter));
        assert_eq!(validate_reference_hostname("a_b.test"), Err(Error::InvalidHostnameCharacter));
        assert_eq!(validate_reference_hostname("*.test"), Err(Error::InvalidHostnameCharacter));
        let label64 = std::format!("{}.test", "a".repeat(64));
        assert_eq!(validate_reference_hostname(&label64), Err(Error::LabelTooLong));
        let label63 = std::format!("{}.test", "a".repeat(63));
        assert_eq!(validate_reference_hostname(&label63), Ok(ReferenceKind::DnsName));
        let too_long = std::format!("{}.test", ["a"; 125].join("."));
        assert_eq!(too_long.len(), 254);
        assert_eq!(validate_reference_hostname(&too_long), Err(Error::HostnameTooLong));
    }
}
