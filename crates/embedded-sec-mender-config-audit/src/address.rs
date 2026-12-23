//! What a server address means for the connection.

use crate::context::Dialect;
use crate::text::{after_prefix, Text};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Address {
    /// `true` for `http://` in any letter case.
    pub(crate) is_plain: bool,
    /// `false` if the update client cannot connect to it.
    pub(crate) is_usable: bool,
    /// The connection does not leave the device.
    pub(crate) is_on_device: bool,
    /// Reserved for examples, or used by the documentation of Mender.
    pub(crate) is_example: bool,
}

/// Names that exist for examples and tests (RFC 2606), and names in the
/// documentation and the demonstration setup of Mender. Names below them count
/// too.
const EXAMPLES: [&str; 9] = [
    "example",
    "test",
    "invalid",
    "example.com",
    "example.net",
    "example.org",
    "docker.mender.io",
    "mender-server.com",
    "mymenderserver.net",
];

/// Names have at most 253 characters. A longer text is not judged as a host.
const MAX_AUTHORITY: usize = 320;

pub(crate) fn read(url: Text<'_>, dialect: Dialect) -> Address {
    let after_http = after_prefix(url.chars(), "http://");
    let is_plain = after_http.is_some();
    let after_scheme = after_http.or_else(|| after_prefix(url.chars(), "https://"));
    let has_scheme = after_scheme.is_some();
    let has_exact_scheme = url.starts_with("http://") || url.starts_with("https://");

    let mut buffer = [0u8; MAX_AUTHORITY];
    let mut length = 0;
    let mut fits = true;
    let rest = after_scheme.unwrap_or_else(|| url.chars());
    for char in rest.take_while(|char| !matches!(char, '/' | '?' | '#')) {
        match buffer.get_mut(length) {
            Some(place) => {
                // Other characters are not allowed in names. `?` cannot occur.
                *place = u8::try_from(char).ok().filter(u8::is_ascii).unwrap_or(b'?');
                length += 1;
            }
            None => fits = false,
        }
    }
    let authority = if fits {
        str::from_utf8(buffer.get(..length).unwrap_or_default()).unwrap_or_default()
    } else {
        ""
    };
    let (user, host_and_port) = match authority.rsplit_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, authority),
    };
    let (host, port) = match host_and_port.strip_prefix('[') {
        Some(rest) => rest.split_once(']').unwrap_or((rest, "")),
        None => match host_and_port.find(':') {
            Some(colon) => host_and_port.split_at(colon),
            None => (host_and_port, ""),
        },
    };
    let is_ipv6 = host_and_port.starts_with('[');
    let host = host.strip_suffix('.').unwrap_or(host);

    // The client up to 3.5 puts `https://` before anything without a scheme.
    // The newer one splits the text itself and knows fewer forms.
    let has_space = url
        .chars()
        .any(|char| char.is_whitespace() || char.is_control());
    let is_usable = !has_space
        && !host.is_empty()
        && match dialect {
            Dialect::Go => has_exact_scheme || (!has_scheme && !url.contains("://")),
            Dialect::Cpp | Dialect::Unknown => {
                has_exact_scheme && user.is_none() && !is_ipv6 && is_port(port)
            }
        };
    Address {
        is_plain,
        is_usable,
        is_on_device: is_on_device(host, is_ipv6),
        is_example: EXAMPLES.iter().any(|name| is_name_or_below(host, name)),
    }
}

/// Nothing, or a colon with a number.
fn is_port(port: &str) -> bool {
    match port.strip_prefix(':') {
        Some(number) => number.parse::<u16>().is_ok(),
        None => port.is_empty(),
    }
}

/// `true` only for names and addresses that cannot mean another device.
fn is_on_device(host: &str, is_ipv6: bool) -> bool {
    if is_ipv6 {
        host.parse::<Ipv6Addr>().is_ok_and(|host| host.is_loopback())
    } else {
        is_name_or_below(host, "localhost")
            || host.parse::<Ipv4Addr>().is_ok_and(|host| host.is_loopback())
    }
}

fn is_name_or_below(host: &str, name: &str) -> bool {
    let start = host.len().checked_sub(name.len());
    let Some((before, end)) = start.and_then(|start| host.split_at_checked(start)) else {
        return false;
    };
    end.eq_ignore_ascii_case(name) && (before.is_empty() || before.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn is_usable(url: &str) -> [bool; 2] {
        [Dialect::Go, Dialect::Cpp].map(|dialect| read(Text::new(url), dialect).is_usable)
    }

    #[test]
    fn plain() {
        let is_plain = |url| read(Text::new(url), Dialect::Unknown).is_plain;
        for url in ["http://a", "HTTP://a", r"http:\/\/a", r"\u0068ttp://a", "http://u:p@a"] {
            assert!(is_plain(url), "{url}");
        }
        for url in ["https://a", "a", "", "http:/a", "ftp://a", " http://a"] {
            assert!(!is_plain(url), "{url}");
        }
    }

    #[test]
    fn usable() {
        for url in ["https://a", "http://a:8080/x", "https://a/", "https://10.0.0.1:443"] {
            assert_eq!(is_usable(url), [true, true], "{url}");
        }
        for url in ["a", "a:443", "https://u:p@a", "https://[2001:db8::1]", "https://a:"] {
            assert_eq!(is_usable(url), [true, false], "{url}");
        }
        for url in ["", "https://", "HTTPS://a", "ftp://a", " https://a", "https://a b", "//a"] {
            assert_eq!(is_usable(url), [false, false], "{url}");
        }
    }

    #[test]
    fn on_the_device() {
        let is_on_device = |url| read(Text::new(url), Dialect::Unknown).is_on_device;
        for url in [
            "http://localhost",
            "https://LocalHost:8443/x",
            "http://localhost.",
            "http://a.localhost",
            "http://127.0.0.1:80",
            "http://127.9.8.7",
            "http://[::1]:80",
        ] {
            assert!(is_on_device(url), "{url}");
        }
        for url in [
            "http://localhost.a",
            "http://alocalhost",
            "http://127.0.0.1.a",
            "http://localhost@a",
            "http://a#localhost",
            "http://[::2]",
            "http://10.0.0.1",
            "",
        ] {
            assert!(!is_on_device(url), "{url}");
        }
        let long = format!("http://{}.localhost", "a".repeat(MAX_AUTHORITY));
        assert!(!is_on_device(&long));
    }

    #[test]
    fn examples() {
        let is_example = |url| read(Text::new(url), Dialect::Unknown).is_example;
        for url in ["https://example.com", "https://a.Example.org:1/", "https://docker.mender.io"] {
            assert!(is_example(url), "{url}");
        }
        for url in ["https://hosted.mender.io", "https://myexample.com", "https://example.com.a"] {
            assert!(!is_example(url), "{url}");
        }
    }
}
