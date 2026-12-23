//! Values: switches, numbers, lists, addresses, kinds of VPN.

/// Longest value in all versions. OCPP 1.6 allows 500.
pub(crate) const MAX_VALUE: usize = 2500;

/// `true` or `false`, in any case. Everything else cannot be read.
pub(crate) fn boolean(value: &str) -> Option<bool> {
    let value = value.trim_ascii();
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// An integer without a plus sign and without leading zeros.
pub(crate) fn integer(value: &str) -> Option<i32> {
    let value = value.trim_ascii();
    let digits = value.strip_prefix('-').unwrap_or(value);
    let is_plain = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'));
    if is_plain {
        value.parse().ok()
    } else {
        None
    }
}

/// An integer that is not negative.
pub(crate) fn natural(value: &str) -> Option<i32> {
    integer(value).filter(|number| *number >= 0)
}

/// The members of a list. An empty text has no members.
pub(crate) fn members(value: &str) -> impl Iterator<Item = &str> {
    let value = value.trim_ascii();
    value
        .split(',')
        .map(str::trim_ascii)
        .filter(move |_| !value.is_empty())
}

/// What the address of the central system says about TLS, from weak to strong.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Scheme {
    Plain,
    Unclear,
    Tls,
}

pub(crate) fn scheme(address: &str) -> Scheme {
    let begins_with = |start: &str| {
        address
            .get(..start.len())
            .is_some_and(|begin| begin.eq_ignore_ascii_case(start))
    };
    if begins_with("ws://") {
        Scheme::Plain
    } else if begins_with("wss://") {
        Scheme::Tls
    } else {
        Scheme::Unclear
    }
}

/// Whether the address has a user name or password in front of the host.
pub(crate) fn has_login(address: &str) -> bool {
    let rest = address
        .split_once("://")
        .map_or(address, |(_, rest)| rest);
    rest.split(['/', '?', '#'])
        .next()
        .is_some_and(|host| host.contains('@'))
}

/// What a VPN is worth, from weak to strong.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Tunnel {
    /// PPTP, or L2TP alone.
    Weak,
    Unclear,
    Encrypted,
}

pub(crate) fn tunnel(kind: &str) -> Tunnel {
    let is_one_of = |names: [&str; 2]| {
        names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(kind.trim_ascii()))
    };
    if is_one_of(["IKEv2", "IPSec"]) {
        Tunnel::Encrypted
    } else if is_one_of(["L2TP", "PPTP"]) {
        Tunnel::Weak
    } else {
        Tunnel::Unclear
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn booleans() {
        assert_eq!(boolean("true"), Some(true));
        assert_eq!(boolean(" False "), Some(false));
        for text in ["", "1", "yes", "truee", "true,false"] {
            assert_eq!(boolean(text), None, "{text:?}");
        }
    }

    #[test]
    fn integers() {
        for (text, expected) in [
            ("0", Some(0)),
            (" 12 ", Some(12)),
            ("-1", Some(-1)),
            ("2147483647", Some(i32::MAX)),
            ("2147483648", None),
            ("02", None),
            ("+2", None),
            ("--2", None),
            ("-", None),
            ("", None),
            ("2.0", None),
            ("0x2", None),
        ] {
            assert_eq!(integer(text), expected, "{text:?}");
        }
        assert_eq!(natural("-1"), None);
        assert_eq!(natural("0"), Some(0));
    }

    #[test]
    fn lists() {
        let list = |text| members(text).collect::<Vec<_>>();
        assert_eq!(list("FTP, HTTPS"), ["FTP", "HTTPS"]);
        assert_eq!(list("1,,2"), ["1", "", "2"]);
        assert!(list("  ").is_empty());
    }

    #[test]
    fn addresses() {
        assert_eq!(scheme("ws://csms.example.test"), Scheme::Plain);
        assert_eq!(scheme("WSS://csms.example.test"), Scheme::Tls);
        for text in ["", "csms.example.test", "https://csms.example.test", " wss://x", "wsé"] {
            assert_eq!(scheme(text), Scheme::Unclear, "{text:?}");
        }
        assert!(has_login("wss://a:b@csms.example.test/x"));
        assert!(has_login("a@csms.example.test"));
        assert!(!has_login("wss://csms.example.test/a@b"));
        assert!(!has_login("wss://csms.example.test?a@b"));
        assert!(!has_login(""));
    }

    #[test]
    fn tunnels() {
        assert_eq!(tunnel("ikev2"), Tunnel::Encrypted);
        assert_eq!(tunnel("PPTP"), Tunnel::Weak);
        assert_eq!(tunnel("WireGuard"), Tunnel::Unclear);
    }
}
