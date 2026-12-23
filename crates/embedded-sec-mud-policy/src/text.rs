//! Checks on the text values of a MUD file: `https` URLs and `yang:date-and-time`.

/// Why a URL has no usable `https` authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlProblem {
    NotHttps,
    Invalid,
}

/// Returns the authority of an `https` URL.
pub(crate) fn https_authority(url: &str) -> Result<&str, UrlProblem> {
    const SCHEME: &str = "https://";
    let (scheme, rest) = url
        .split_at_checked(SCHEME.len())
        .ok_or(UrlProblem::NotHttps)?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return Err(UrlProblem::NotHttps);
    }
    if !rest.bytes().all(is_uri_byte) {
        return Err(UrlProblem::Invalid);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // User information hides the real host and is an error in URLs from untrusted sources
    // (RFC 7230 section 2.7.1). A leading `:` means an empty host.
    if authority.is_empty() || authority.starts_with(':') || authority.contains('@') {
        return Err(UrlProblem::Invalid);
    }
    Ok(authority)
}

/// The authority component (host and optional port) of an `https` MUD URL, as written.
///
/// This is what `same-manufacturer` and `manufacturer` compare (RFC 8520 sections 4.1 and
/// 4.2). Compare authorities without regard to ASCII case. `None` if the URL is not `https`,
/// has no host, contains user information, or contains characters that RFC 3986 does not
/// allow.
///
/// ```rust
/// use embedded_sec_mud_policy::mud_url_authority;
///
/// assert_eq!(mud_url_authority("https://b1.example.com/ThingV1"), Some("b1.example.com"));
/// assert_eq!(mud_url_authority("http://b1.example.com/ThingV1"), None);
/// ```
#[must_use]
pub fn mud_url_authority(url: &str) -> Option<&str> {
    https_authority(url).ok()
}

/// Bytes that may appear in a URI (RFC 3986 section 2): visible ASCII except delimiters that
/// the grammar does not use.
fn is_uri_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(
            byte,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

/// Checks the `yang:date-and-time` pattern (RFC 6991 section 3) and the field ranges of
/// RFC 3339 section 5.6. A seconds value of 60 is accepted (leap second).
pub(crate) fn is_date_and_time(text: &str) -> bool {
    let [y1, y2, y3, y4, b'-', mo1, mo2, b'-', d1, d2, b'T', h1, h2, b':', mi1, mi2, b':', s1, s2, rest @ ..] =
        text.as_bytes()
    else {
        return false;
    };
    let (Some(century), Some(year), Some(month), Some(day)) = (
        two_digits(*y1, *y2),
        two_digits(*y3, *y4),
        two_digits(*mo1, *mo2),
        two_digits(*d1, *d2),
    ) else {
        return false;
    };
    let year = u16::from(century) * 100 + u16::from(year);
    day >= 1
        && day <= days_in_month(year, month)
        && is_time(*h1, *h2, *mi1, *mi2)
        && two_digits(*s1, *s2).is_some_and(|s| s <= 60)
        && is_offset(skip_fraction(rest))
}

fn two_digits(tens: u8, ones: u8) -> Option<u8> {
    // Both are ASCII digits, so the result is at most 99.
    (tens.is_ascii_digit() && ones.is_ascii_digit()).then(|| (tens - b'0') * 10 + (ones - b'0'))
}

/// Zero for an invalid month, so that no day is valid.
fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_time(h1: u8, h2: u8, m1: u8, m2: u8) -> bool {
    two_digits(h1, h2).is_some_and(|h| h <= 23) && two_digits(m1, m2).is_some_and(|m| m <= 59)
}

/// Skips `.` and at least one digit; anything else is returned unchanged.
fn skip_fraction(rest: &[u8]) -> &[u8] {
    let [b'.', first, tail @ ..] = rest else {
        return rest;
    };
    if !first.is_ascii_digit() {
        return rest;
    }
    let digits = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    tail.get(digits..).unwrap_or(&[])
}

fn is_offset(rest: &[u8]) -> bool {
    match rest {
        [b'Z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => is_time(*h1, *h2, *m1, *m2),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_of_valid_urls() {
        for (url, authority) in [
            ("https://b1.example.com", "b1.example.com"),
            ("https://b1.example.com/ThingV1", "b1.example.com"),
            ("https://b1.example.com?x=1", "b1.example.com"),
            ("https://b1.example.com#x", "b1.example.com"),
            ("HTTPS://b1.example.com:8443/x@y", "b1.example.com:8443"),
            ("https://[2001:db8::1]/x", "[2001:db8::1]"),
        ] {
            assert_eq!(https_authority(url), Ok(authority), "{url:?}");
        }
    }

    #[test]
    fn urls_without_usable_authority() {
        for url in ["", "https", "https:/", "http://b1.example.com/x", "//b1.example.com", "éééé://x"] {
            assert_eq!(https_authority(url), Err(UrlProblem::NotHttps), "{url:?}");
        }
        for url in [
            "https://",
            "https:///x",
            "https://:443/x",
            "https://b1.example.com@other.example/x",
            "https://b1.example.com\\@other.example/x",
            "https://b1.example.com/a b",
            "https://b1.example.com/\n",
            "https://bücher.example/x",
        ] {
            assert_eq!(https_authority(url), Err(UrlProblem::Invalid), "{url:?}");
        }
    }

    #[test]
    fn valid_timestamps() {
        for text in [
            "2026-01-28T11:20:51+01:00",
            "2026-01-28T11:20:51Z",
            "2026-01-28T11:20:51.5Z",
            "2026-01-28T11:20:51.123456789-23:59",
            "2016-12-31T23:59:60Z",
            "2024-02-29T00:00:00Z",
            "2000-02-29T00:00:00Z",
            "0000-01-01T00:00:00-00:00",
        ] {
            assert!(is_date_and_time(text), "{text:?}");
        }
    }

    #[test]
    fn invalid_timestamps() {
        for text in [
            "",
            "2026-01-28",
            "2026-01-28T11:20:51",
            "2026-01-28 11:20:51Z",
            "2026-01-28t11:20:51Z",
            "2026-01-28T11:20:51z",
            "2026-01-28T11:20:51.Z",
            "2026-01-28T11:20:51.5",
            "2026-01-28T11:20:51ZZ",
            "2026-01-28T11:20:51+0100",
            "2026-01-28T11:20:51+24:00",
            "2026-01-28T11:20:51+01:60",
            "2026-01-28T24:00:00Z",
            "2026-01-28T11:60:51Z",
            "2026-01-28T11:20:61Z",
            "2026-00-28T11:20:51Z",
            "2026-13-28T11:20:51Z",
            "2026-01-00T11:20:51Z",
            "2026-01-32T11:20:51Z",
            "2026-04-31T11:20:51Z",
            "2026-02-29T11:20:51Z",
            "1900-02-29T11:20:51Z",
            "+026-01-28T11:20:51Z",
        ] {
            assert!(!is_date_and_time(text), "{text:?}");
        }
    }
}
