//! Allocation-free URI shape analysis over `prefix ++ remainder`.
//!
//! Only what the policy needs: scheme class, presence of userinfo and whether
//! the host is an IP literal. Generic URI syntax follows RFC 3986 §3
//! (scheme, `//` authority, `userinfo@`, host, `:port`). This is not a full
//! URI validator.

/// Two slices viewed as one contiguous sequence without copying.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Joined<'a> {
    head: &'a [u8],
    tail: &'a [u8],
}

impl<'a> Joined<'a> {
    pub(crate) const fn new(head: &'a [u8], tail: &'a [u8]) -> Self {
        Self { head, tail }
    }

    pub(crate) fn len(&self) -> usize {
        self.head.len().saturating_add(self.tail.len())
    }

    pub(crate) fn get(&self, index: usize) -> Option<u8> {
        if index < self.head.len() {
            self.head.get(index).copied()
        } else {
            // index >= head.len(), so this cannot underflow.
            self.tail.get(index - self.head.len()).copied()
        }
    }

    fn eq_ignore_case_at(&self, start: usize, pattern: &[u8]) -> bool {
        pattern.iter().enumerate().all(|(i, p)| {
            start
                .checked_add(i)
                .and_then(|at| self.get(at))
                .is_some_and(|b| b.eq_ignore_ascii_case(p))
        })
    }
}

/// Scheme classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemeClass {
    /// `https` (case-insensitive).
    Https,
    /// Any other syntactically valid scheme.
    Other,
    /// No `scheme:` prefix found.
    Missing,
}

/// Facts extracted from a URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UriFacts {
    pub(crate) scheme: SchemeClass,
    pub(crate) userinfo: bool,
    pub(crate) ip_literal_host: bool,
}

pub(crate) fn analyze(uri: &Joined<'_>) -> UriFacts {
    let len = uri.len();
    let mut facts = UriFacts {
        scheme: SchemeClass::Missing,
        userinfo: false,
        ip_literal_host: false,
    };
    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"
    let mut colon = None;
    let mut i = 0_usize;
    while i < len {
        let Some(b) = uri.get(i) else { break };
        if b == b':' {
            if i > 0 {
                colon = Some(i);
            }
            break;
        }
        let ok = if i == 0 {
            b.is_ascii_alphabetic()
        } else {
            b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.'
        };
        if !ok {
            break;
        }
        i = i.saturating_add(1);
    }
    let Some(colon) = colon else {
        return facts;
    };
    facts.scheme = if colon == 5 && uri.eq_ignore_case_at(0, b"https") {
        SchemeClass::Https
    } else {
        SchemeClass::Other
    };
    // Authority only when "//" follows the colon.
    let slash = colon.saturating_add(1);
    if uri.get(slash) != Some(b'/') || uri.get(slash.saturating_add(1)) != Some(b'/') {
        return facts;
    }
    let start = slash.saturating_add(2);
    let mut end = start;
    while end < len {
        match uri.get(end) {
            Some(b'/' | b'?' | b'#') | None => break,
            Some(_) => end = end.saturating_add(1),
        }
    }
    // userinfo: everything up to the last '@' in the authority.
    let mut host_start = start;
    let mut k = start;
    while k < end {
        if uri.get(k) == Some(b'@') {
            host_start = k.saturating_add(1);
        }
        k = k.saturating_add(1);
    }
    facts.userinfo = host_start != start;
    if uri.get(host_start) == Some(b'[') {
        // IP-literal (IPv6 or IPvFuture), RFC 3986 §3.2.2.
        facts.ip_literal_host = true;
        return facts;
    }
    let mut host_end = host_start;
    while host_end < end && uri.get(host_end) != Some(b':') {
        host_end = host_end.saturating_add(1);
    }
    facts.ip_literal_host = is_ipv4_dotted(uri, host_start, host_end);
    facts
}

/// Dotted-decimal IPv4 check over `uri[start..end]`: exactly four parts of
/// one to three digits, each at most 255.
fn is_ipv4_dotted(uri: &Joined<'_>, start: usize, end: usize) -> bool {
    if end <= start {
        return false;
    }
    let mut dots = 0_u8;
    let mut digits = 0_u8;
    let mut value = 0_u16;
    let mut i = start;
    while i < end {
        let Some(b) = uri.get(i) else { return false };
        if b.is_ascii_digit() {
            digits = digits.saturating_add(1);
            if digits > 3 {
                return false;
            }
            value = value.saturating_mul(10).saturating_add(u16::from(b - b'0'));
        } else if b == b'.' {
            if digits == 0 || value > 255 {
                return false;
            }
            dots = dots.saturating_add(1);
            if dots > 3 {
                return false;
            }
            digits = 0;
            value = 0;
        } else {
            return false;
        }
        i = i.saturating_add(1);
    }
    dots == 3 && digits > 0 && value <= 255
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(prefix: &str, rest: &str) -> UriFacts {
        analyze(&Joined::new(prefix.as_bytes(), rest.as_bytes()))
    }

    #[test]
    fn joined_indexing() {
        let j = Joined::new(b"ab", b"cd");
        assert_eq!(j.len(), 4);
        assert_eq!(j.get(0), Some(b'a'));
        assert_eq!(j.get(2), Some(b'c'));
        assert_eq!(j.get(4), None);
    }

    #[test]
    fn scheme_classes() {
        assert_eq!(facts("https://", "example.test/").scheme, SchemeClass::Https);
        assert_eq!(facts("", "HTTPS://example.test").scheme, SchemeClass::Https);
        assert_eq!(facts("http://", "example.test").scheme, SchemeClass::Other);
        assert_eq!(facts("tel:", "+10000000000").scheme, SchemeClass::Other);
        assert_eq!(facts("", "example.test").scheme, SchemeClass::Missing);
        assert_eq!(facts("", ":nothing").scheme, SchemeClass::Missing);
        assert_eq!(facts("", "1abc:x").scheme, SchemeClass::Missing);
        assert_eq!(facts("", "httpsx://a").scheme, SchemeClass::Other);
    }

    #[test]
    fn ip_literals() {
        assert!(facts("http://", "192.0.2.1/x").ip_literal_host);
        assert!(facts("https://", "192.0.2.1:8443").ip_literal_host);
        assert!(facts("https://", "[2001:db8::1]/").ip_literal_host);
        assert!(!facts("https://", "example.test").ip_literal_host);
        assert!(!facts("https://", "256.0.0.1").ip_literal_host);
        assert!(!facts("https://", "1.2.3").ip_literal_host);
        assert!(!facts("https://", "1.2.3.4.5").ip_literal_host);
        assert!(!facts("https://", "1.2.3.").ip_literal_host);
        assert!(!facts("https://", "1234.2.3.4").ip_literal_host);
        // No authority → no host analysis.
        assert!(!facts("tel:", "192.0.2.1").ip_literal_host);
    }

    #[test]
    fn userinfo_detection() {
        assert!(facts("ftp://anonymous:anonymous@", "ftp.example.test").userinfo);
        assert!(facts("https://", "user@192.0.2.7/").userinfo);
        assert!(facts("https://", "user@192.0.2.7/").ip_literal_host);
        assert!(!facts("https://", "example.test/@path").userinfo);
    }
}
