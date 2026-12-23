//! How a URL protects a connection.

use crate::text::{Bytes, Text};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protection {
    /// `https`
    Tls,
    /// `http`, or no scheme. libcurl, which SWUpdate uses, then takes `http` in
    /// most cases.
    None,
    /// The same, but the connection stays on the device.
    Loopback,
    /// Another scheme.
    Unknown,
}

pub(crate) fn protection(url: Text<'_>) -> Protection {
    if after_prefix(url.bytes(), "https://").is_some() {
        return Protection::Tls;
    }
    let rest = match after_prefix(url.bytes(), "http://") {
        Some(rest) => rest,
        None if has_scheme(url) => return Protection::Unknown,
        None => url.bytes(),
    };
    if is_loopback(rest) {
        Protection::Loopback
    } else {
        Protection::None
    }
}

fn after_prefix<'a>(mut bytes: Bytes<'a>, prefix: &str) -> Option<Bytes<'a>> {
    for expected in prefix.bytes() {
        if bytes.next()?.to_ascii_lowercase() != expected {
            return None;
        }
    }
    Some(bytes)
}

fn has_scheme(url: Text<'_>) -> bool {
    let mut rest = url.bytes();
    let is_part = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-');
    rest.find(|byte| !is_part(byte)) == Some(b':') && rest.take(2).eq(*b"//")
}

/// `true` only for names and addresses that cannot mean another machine.
fn is_loopback(rest: Bytes<'_>) -> bool {
    let mut buffer = [0u8; 32];
    let mut length = 0;
    for byte in rest.take_while(|byte| !matches!(byte, b'/' | b'?' | b'#')) {
        let Some(place) = buffer.get_mut(length) else {
            return false;
        };
        *place = byte;
        length += 1;
    }
    let authority = buffer.get(..length).unwrap_or_default();
    let (host, port) = match authority.strip_prefix(b"[::1]") {
        Some(after) => (&b"127.0.0.1"[..], after),
        None => {
            let colon = authority.iter().position(|byte| *byte == b':');
            authority.split_at(colon.unwrap_or(length))
        }
    };
    let is_port = match port {
        [] => true,
        [b':', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    is_port && (host.eq_ignore_ascii_case(b"localhost") || is_loopback_v4(host))
}

/// `127.0.0.0/8`, with four decimal numbers. Anything else may be a name.
fn is_loopback_v4(host: &[u8]) -> bool {
    let is_number = |part: &[u8]| {
        let has_right_form = match part {
            [b'0'] => true,
            [b'1'..=b'9', rest @ ..] => rest.len() < 3 && rest.iter().all(u8::is_ascii_digit),
            _ => false,
        };
        let value = part.iter().fold(0u32, |value, byte| {
            let digit = u32::from(byte.saturating_sub(b'0'));
            value.saturating_mul(10).saturating_add(digit)
        });
        has_right_form && value <= 255
    };
    host.starts_with(b"127.")
        && host.split(|byte| *byte == b'.').count() == 4
        && host.split(|byte| *byte == b'.').all(is_number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Style;

    #[test]
    fn schemes_and_hosts() {
        for (url, expected) in [
            ("https://example.com", Protection::Tls),
            ("HTTPS://localhost", Protection::Tls),
            ("http://example.com:8080/a", Protection::None),
            ("example.com", Protection::None),
            ("example.com:8080/https://x", Protection::None),
            ("https:/example.com", Protection::None),
            ("httpsx://example.com", Protection::Unknown),
            ("ftp://example.com", Protection::Unknown),
            ("", Protection::None),
            ("localhost:8080", Protection::Loopback),
            ("http://LocalHost/", Protection::Loopback),
            ("http://127.0.0.1", Protection::Loopback),
            ("http://127.1.2.3:80?x", Protection::Loopback),
            ("http://[::1]:8080/", Protection::Loopback),
            ("http://127.0.0.1.example.com", Protection::None),
            ("http://127.0.0", Protection::None),
            ("http://127.255.0.255", Protection::Loopback),
            ("http://127.0.0.256", Protection::None),
            ("http://127.0.0.01", Protection::None),
            ("http://127.0.0.", Protection::None),
            ("http://localhost.example.com", Protection::None),
            ("http://localhost@example.com", Protection::None),
            ("http://localhost:80@example.com", Protection::None),
            ("http://[::1].example.com", Protection::None),
            ("http://localhost\\@example.com", Protection::None),
            ("http://localhost-with-a-name-of-more-than-32", Protection::None),
        ] {
            let text = Text::new(url.as_bytes(), Style::Bare);
            assert_eq!(protection(text), expected, "{url}");
        }
    }
}
