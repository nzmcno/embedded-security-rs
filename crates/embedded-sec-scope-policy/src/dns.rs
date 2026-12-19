//! DNS names with label-aware, ASCII case-insensitive suffix matching
//! (RFC 1035 section 2.3.1, RFC 1123 section 2.1, RFC 4343 case rules).

use core::fmt;

use crate::ScopeError;

/// Maximum DNS name length in text form without the trailing dot.
pub const MAX_DNS_NAME_LEN: usize = 253;
/// Maximum label length.
pub const MAX_LABEL_LEN: usize = 63;

/// A validated DNS name (borrowed).
///
/// Rules (fail closed): one optional trailing dot is accepted and ignored;
/// total length 1..=253; labels 1..=63 bytes of `A-Z a-z 0-9 - _`, not
/// starting or ending with `-`; the last label must not be all digits (so an
/// IPv4 literal is never treated as a name). Wildcards (`*`), spaces, empty
/// labels and non-ASCII (use A-labels/punycode) are rejected.
///
/// Equality is ASCII case-insensitive.
#[derive(Clone, Copy)]
pub struct DnsName<'a> {
    // Invariant: validated, without trailing dot.
    name: &'a str,
}

fn valid_label(label: &[u8]) -> bool {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return false;
    }
    if label.first() == Some(&b'-') || label.last() == Some(&b'-') {
        return false;
    }
    label
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl<'a> DnsName<'a> {
    /// Validates `text`.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidDnsName`].
    pub fn new(text: &'a str) -> Result<Self, ScopeError> {
        let name = text.strip_suffix('.').unwrap_or(text);
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_DNS_NAME_LEN {
            return Err(ScopeError::InvalidDnsName);
        }
        let mut last: &[u8] = &[];
        // Bounded: at most 127 labels in 253 bytes.
        for label in bytes.split(|&b| b == b'.') {
            if !valid_label(label) {
                return Err(ScopeError::InvalidDnsName);
            }
            last = label;
        }
        if last.iter().all(u8::is_ascii_digit) {
            return Err(ScopeError::InvalidDnsName);
        }
        Ok(Self { name })
    }

    /// The name without trailing dot, as supplied (case preserved).
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.name
    }

    /// `true` if `self` equals `suffix` or is a subdomain of it, comparing
    /// whole labels ASCII case-insensitively (`a.example.test` is within
    /// `example.test`; `badexample.test` is not).
    #[must_use]
    pub fn is_within(&self, suffix: &DnsName<'_>) -> bool {
        let n = self.name.as_bytes();
        let s = suffix.name.as_bytes();
        let Some(split) = n.len().checked_sub(s.len()) else {
            return false;
        };
        let Some(tail) = n.get(split..) else {
            return false;
        };
        if !tail.eq_ignore_ascii_case(s) {
            return false;
        }
        match split.checked_sub(1) {
            None => true,
            Some(dot) => n.get(dot) == Some(&b'.'),
        }
    }
}

impl PartialEq for DnsName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name.eq_ignore_ascii_case(other.name)
    }
}

impl Eq for DnsName<'_> {}

impl fmt::Debug for DnsName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DnsName").field(&self.name).finish()
    }
}

impl fmt::Display for DnsName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> DnsName<'_> {
        DnsName::new(s).unwrap()
    }

    #[test]
    fn validation() {
        for ok in [
            "example.test",
            "EXAMPLE.test.",
            "a",
            "_http._tcp.example.test",
            "xn--bcher-kva.example",
            "a-b.c1",
            "1.2.3.example",
        ] {
            assert!(DnsName::new(ok).is_ok(), "{ok}");
        }
        let long_label = "a".repeat(MAX_LABEL_LEN);
        assert!(DnsName::new(&long_label).is_ok());
        let too_long_label = "a".repeat(MAX_LABEL_LEN + 1);
        assert_eq!(DnsName::new(&too_long_label), Err(ScopeError::InvalidDnsName));

        // 4 labels of 63 + 3 dots = 255 > 253; 253 exactly is accepted.
        let l63 = "a".repeat(63);
        let l61 = "a".repeat(61);
        let max = std::format!("{l63}.{l63}.{l63}.{l61}");
        assert_eq!(max.len(), 253);
        assert!(DnsName::new(&max).is_ok());
        let max_dot = std::format!("{max}.");
        assert!(DnsName::new(&max_dot).is_ok());
        let over = std::format!("{l63}.{l63}.{l63}.{l61}a");
        assert_eq!(DnsName::new(&over), Err(ScopeError::InvalidDnsName));

        for bad in [
            "",
            ".",
            "..",
            ".example.test",
            "example..test",
            "example.test..",
            "*.example.test",
            "-a.test",
            "a-.test",
            "exa mple.test",
            "bücher.example",
            "192.0.2.1",
            "example.123",
            "a/b.test",
        ] {
            assert_eq!(DnsName::new(bad), Err(ScopeError::InvalidDnsName), "{bad}");
        }
    }

    #[test]
    fn suffix_matching_is_label_aware() {
        let suffix = n("example.test");
        assert!(n("example.test").is_within(&suffix));
        assert!(n("a.example.test").is_within(&suffix));
        assert!(n("a.b.EXAMPLE.Test.").is_within(&suffix));
        assert!(!n("badexample.test").is_within(&suffix));
        assert!(!n("example.test.evil").is_within(&suffix));
        assert!(!n("test").is_within(&suffix));
        assert!(!n("xample.test").is_within(&suffix));
        assert!(n("a.example.test").is_within(&n("test")));
        assert!(!n("a.example.test").is_within(&n("st")));
    }

    #[test]
    fn equality_ignores_case_and_trailing_dot() {
        assert_eq!(n("Example.TEST."), n("example.test"));
        assert_ne!(n("a.example.test"), n("example.test"));
        assert_eq!(n("Example.TEST.").as_str(), "Example.TEST");
    }
}
