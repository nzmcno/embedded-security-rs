//! Words, numbers, addresses, identities and paths.
//!
//! No type here implements `Debug` or `Display`: the content may be secret.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// White space inside a line.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | 0x0B | 0x0C)
}

/// Removes white space at the start.
pub(crate) fn trim_start(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    text
}

/// Removes white space at both ends.
pub(crate) fn trim(text: &[u8]) -> &[u8] {
    let mut text = trim_start(text);
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// The first word of a line, and the rest without white space around it.
pub(crate) fn first_word(line: &[u8]) -> (&[u8], &[u8]) {
    let line = trim(line);
    let end = line
        .iter()
        .position(|byte| is_blank(*byte))
        .unwrap_or(line.len());
    let (word, rest) = line.split_at_checked(end).unwrap_or((line, &[]));
    (word, trim(rest))
}

/// The entries of a list with commas, without white space around them.
pub(crate) fn list(text: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    text.split(|byte| *byte == b',').map(trim)
}

/// Position of the quote that ends a text which began after a quote. A backslash
/// protects the byte after it. `None` if there is none before the end of the line.
pub(crate) fn quote_end(text: &[u8]) -> Option<usize> {
    let mut is_escaped = false;
    for (index, byte) in text.iter().enumerate() {
        match byte {
            b'\n' => return None,
            _ if is_escaped => is_escaped = false,
            b'\\' => is_escaped = true,
            b'"' => return Some(index),
            _ => {}
        }
    }
    None
}

/// Reads a decimal number without a sign.
pub(crate) fn decimal(word: &[u8]) -> Option<u32> {
    let mut number = None;
    for byte in word {
        let digit = u32::from(byte.checked_sub(b'0').filter(|digit| *digit < 10)?);
        number = Some(number.unwrap_or(0_u32).checked_mul(10)?.checked_add(digit)?);
    }
    number
}

/// Reads a decimal number, or a hexadecimal one after `0x`.
pub(crate) fn number(word: &[u8]) -> Option<u32> {
    let Some(digits) = strip_prefix_ignoring_case(word, b"0x") else {
        return decimal(word);
    };
    let mut number = None;
    for byte in digits {
        let digit = char::from(*byte).to_digit(16)?;
        number = Some(number.unwrap_or(0_u32).checked_mul(16)?.checked_add(digit)?);
    }
    number
}

/// Whether a time such as `1h` or `0s`, or a number of any size, is zero. `None` if it
/// cannot be read.
pub(crate) fn is_zero(word: &[u8]) -> Option<bool> {
    let digits = match word {
        [digits @ .., b's' | b'm' | b'h' | b'd'] => digits,
        _ => word,
    };
    if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        Some(digits.iter().all(|digit| *digit == b'0'))
    } else {
        number(digits).map(|number| number == 0)
    }
}

/// Reads `yes` or `no`, the only spellings in the manual.
pub(crate) fn switch(word: &[u8]) -> Option<bool> {
    match word {
        b"yes" => Some(true),
        b"no" => Some(false),
        _ => None,
    }
}

/// Removes a prefix whose letters may have any case.
pub(crate) fn strip_prefix_ignoring_case<'a>(text: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// How much a list of networks covers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extent {
    /// An entry covers so much that it cannot be a network of the owner: more than
    /// the largest one that is ever handed out. Two halves of everything count, too.
    Everything,
    /// Only the device itself.
    Loopback,
    /// Something smaller, or an address that is filled in later.
    Limited,
    /// An entry cannot be read.
    Unclear,
}

/// Extent of one address, network or range.
fn extent_of_network(word: &[u8]) -> Extent {
    let address = |text: &[u8]| {
        core::str::from_utf8(trim(text))
            .ok()?
            .parse::<IpAddr>()
            .ok()
    };
    if let Some(dash) = word.iter().position(|byte| *byte == b'-') {
        let start = word.get(..dash).and_then(address);
        let end = word.get(dash + 1..).and_then(address);
        return match (start, end) {
            (Some(IpAddr::V4(start)), Some(IpAddr::V4(end))) if start <= end => {
                extent_v4(start, u32::from(end) - u32::from(start) >= 1 << 24, end.is_loopback())
            }
            (Some(IpAddr::V6(start)), Some(IpAddr::V6(end))) if start <= end => {
                extent_v6(start, u128::from(end) - u128::from(start) >= 1 << 112, start == end)
            }
            _ => Extent::Unclear,
        };
    }
    let mut halves = word.splitn(2, |byte| *byte == b'/');
    let start = halves.next().and_then(address);
    let length = halves.next().map(decimal);
    match (start, length) {
        (Some(IpAddr::V4(start)), None | Some(Some(32))) => extent_v4(start, false, true),
        (Some(IpAddr::V4(start)), Some(Some(length @ 0..=31))) => {
            extent_v4(start, length < 8, length >= 8)
        }
        (Some(IpAddr::V6(start)), None | Some(Some(128))) => extent_v6(start, false, true),
        (Some(IpAddr::V6(start)), Some(Some(length @ 0..=127))) => {
            // The private and link-local ranges are not everybody's.
            let [first, second, ..] = start.octets();
            let is_private = first & 0xFE == 0xFC && length >= 7;
            let is_link_local = first == 0xFE && second & 0xC0 == 0x80 && length >= 10;
            extent_v6(start, length < 16 && !is_private && !is_link_local, false)
        }
        _ => Extent::Unclear,
    }
}

const fn extent_v4(start: Ipv4Addr, is_broad: bool, may_be_loopback: bool) -> Extent {
    if is_broad {
        Extent::Everything
    } else if may_be_loopback && start.is_loopback() {
        Extent::Loopback
    } else {
        Extent::Limited
    }
}

const fn extent_v6(start: Ipv6Addr, is_broad: bool, is_single: bool) -> Extent {
    if is_broad {
        Extent::Everything
    } else if is_single && start.is_loopback() {
        Extent::Loopback
    } else {
        Extent::Limited
    }
}

/// Extent of a list of traffic selectors. An entry with a protocol or port in square
/// brackets counts as limited.
pub(crate) fn extent_of_selectors(text: &[u8]) -> Extent {
    combine(list(text).map(|entry| {
        let mut parts = entry.splitn(2, |byte| *byte == b'[');
        let network = trim(parts.next().unwrap_or(entry));
        let extent = match network {
            b"dynamic" | b"%dynamic" => Extent::Limited,
            _ => extent_of_network(network),
        };
        match parts.next().map(|rest| rest.strip_suffix(b"]")) {
            None => extent,
            Some(None) => Extent::Unclear,
            Some(Some(ports)) => {
                let is_open = ports
                    .split(|byte| *byte == b'/')
                    .all(|part| matches!(trim(part), b"" | b"%any" | b"any"));
                if is_open || extent != Extent::Everything {
                    extent
                } else {
                    Extent::Limited
                }
            }
        }
    }))
}

fn combine(extents: impl Iterator<Item = Extent>) -> Extent {
    let mut result = Extent::Loopback;
    for extent in extents {
        result = match (result, extent) {
            (Extent::Everything, _) | (_, Extent::Everything) => Extent::Everything,
            (Extent::Unclear, _) | (_, Extent::Unclear) => Extent::Unclear,
            (Extent::Limited, _) | (_, Extent::Limited) => Extent::Limited,
            (Extent::Loopback, Extent::Loopback) => Extent::Loopback,
        };
    }
    result
}

/// Who may connect, by a list of addresses for IKE.
#[derive(Clone, Copy)]
pub(crate) struct Peers {
    /// Whether there is an address or a host name to which this device can connect.
    pub(crate) have_host: bool,
    /// Whether peers at more than the named addresses are let in: from a network, a
    /// range, or anywhere.
    pub(crate) are_many: bool,
}

impl Peers {
    /// The meaning of a missing list.
    pub(crate) const ANY: Self = Self {
        have_host: false,
        are_many: true,
    };
}

/// Reads a list of addresses for IKE. An entry that is neither an address nor a
/// network counts as the name of a host.
pub(crate) fn peers(text: &[u8]) -> Peers {
    let mut peers = Peers {
        have_host: false,
        are_many: false,
    };
    for entry in list(text) {
        let is_network = entry.iter().any(|byte| matches!(byte, b'/' | b'-'))
            && extent_of_network(entry) != Extent::Unclear;
        match entry {
            b"" | b"%any" | b"%any4" | b"%any6" | b"%defaultroute" | b"0.0.0.0" | b"::"
            | b"0::0" => peers.are_many = true,
            // A network with one address.
            [.., b'/', b'3', b'2'] | [.., b'/', b'1', b'2', b'8'] if is_network => {
                peers.are_many |= !entry.ends_with(b"/128") && entry.contains(&b':');
            }
            _ if is_network => peers.are_many = true,
            // `%` in front of a host lets others in, too. A slash without a network
            // cannot be read.
            _ => {
                peers.have_host = true;
                peers.are_many |= entry.starts_with(b"%") || entry.contains(&b'/');
            }
        }
    }
    peers
}

/// Types that can stand in front of an identity, with a colon.
const IDENTITY_TYPES: [&[u8]; 14] = [
    b"asn1dn",
    b"asn1gn",
    b"dns",
    b"email",
    b"fqdn",
    b"ipv4",
    b"ipv4net",
    b"ipv4range",
    b"ipv6",
    b"ipv6net",
    b"ipv6range",
    b"keyid",
    b"rfc822",
    b"userfqdn",
];

/// Whether an identity stands for every identity, or for every one of its type.
pub(crate) fn is_any_identity(text: &[u8]) -> bool {
    let text = trim(text);
    // Regular expressions with a type in front, since version 6.0.2.
    if let Some(colon) = text.windows(2).position(|pair| pair == b":^") {
        let pattern = text.get(colon + 2..).unwrap_or(&[]);
        return matches!(pattern, b".*$" | b".+$" | b"(.*)$" | b"(.+)$");
    }
    let mut halves = text.splitn(2, |byte| *byte == b':');
    let text = match (halves.next(), halves.next()) {
        (Some(kind), Some(rest))
            if IDENTITY_TYPES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(kind)) =>
        {
            trim(rest)
        }
        _ => text,
    };
    if matches!(
        text,
        b"" | b"%any" | b"%any4" | b"%any6" | b"0.0.0.0" | b"::" | b"0::0" | b"*" | b"@*" | b"*@*"
    ) {
        return true;
    }
    // Networks and ranges match the addresses in them, since version 5.4.0.
    if extent_of_network(text) == Extent::Everything {
        return true;
    }
    // Names of certificates in which every part is a wildcard.
    text.contains(&b'=')
        && text
            .split(|byte| matches!(byte, b',' | b'/'))
            .map(trim)
            .filter(|part| !part.is_empty())
            .all(|part| {
                let value = part.splitn(2, |byte| *byte == b'=').nth(1);
                value.is_some_and(|value| trim(value) == b"*")
            })
}

/// Directories in which every user can create files, or that are often set up so.
const SHARED: [&[&[u8]]; 12] = [
    &[b"tmp"],
    &[b"dev", b"mqueue"],
    &[b"dev", b"shm"],
    &[b"run", b"lock"],
    &[b"run", b"shm"],
    &[b"run", b"user"],
    &[b"usr", b"tmp"],
    &[b"var", b"lock"],
    &[b"var", b"run", b"lock"],
    &[b"var", b"run", b"shm"],
    &[b"var", b"run", b"user"],
    &[b"var", b"tmp"],
];

/// Whether the path lies in such a directory, or contains `..`.
pub(crate) fn is_shared_path(path: &[u8]) -> bool {
    let parts = || {
        path.split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty() && *part != b".")
    };
    let is_absolute = path.starts_with(b"/");
    parts().any(|part| part == b"..")
        || is_absolute
            && SHARED
                .iter()
                .any(|directory| parts().take(directory.len()).eq(directory.iter().copied()))
}

/// Whether the text is UTF-16, by its byte order mark or by a NUL byte next to the
/// first character.
pub(crate) const fn is_utf16(text: &[u8]) -> bool {
    match text {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => true,
        [0, second, ..] => *second != 0,
        [first, 0, ..] => *first != 0,
        _ => false,
    }
}

/// Whether the line has characters that an editor hides or that change the order
/// of the text around them.
pub(crate) fn is_misleading(line: &[u8]) -> bool {
    let mut rest = line.strip_suffix(b"\r").unwrap_or(line);
    while let [_, tail @ ..] = rest {
        if matches!(
            rest,
            [0x01..=0x08 | 0x0A..=0x1F | 0x7F, ..]
                | [0xC2, 0x80..=0x9F, ..]
                | [0xD8, 0x9C, ..]
                | [0xE2, 0x80, 0x8B..=0x8F | 0xA8..=0xAE, ..]
                | [0xE2, 0x81, 0xA0..=0xA9, ..]
                | [0xEF, 0xBB, 0xBF, ..]
        ) {
            return true;
        }
        rest = tail;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn splitting() {
        assert_eq!(trim(b" a b \r"), b"a b");
        assert_eq!(trim(b"  "), b"");
        assert_eq!(first_word(b" a\tb c "), (&b"a"[..], &b"b c"[..]));
        assert_eq!(first_word(b""), (&b""[..], &b""[..]));
        let entries: Vec<&[u8]> = list(b"a , b,,").collect();
        let expected: [&[u8]; 4] = [b"a", b"b", b"", b""];
        assert_eq!(entries, expected);
    }

    #[test]
    fn quotes() {
        assert_eq!(quote_end(b"ab\" c"), Some(2));
        assert_eq!(quote_end(b"a\\\"b\""), Some(4));
        assert_eq!(quote_end(b"a\\\\\"b"), Some(3));
        assert_eq!(quote_end(b"a\n\""), None);
        assert_eq!(quote_end(b"a\\\n\""), None);
        assert_eq!(quote_end(b""), None);
    }

    #[test]
    fn numbers() {
        assert_eq!(number(b"4294967295"), Some(u32::MAX));
        assert_eq!(number(b"0xFf"), Some(255));
        for bad in ["", "4294967296", "-1", "1.0", "0x", "0x100000000", "0xg"] {
            assert_eq!(number(bad.as_bytes()), None, "{bad}");
        }
        for (text, is_zero) in [
            ("0", Some(true)),
            ("0s", Some(true)),
            ("00h", Some(true)),
            ("4h", Some(false)),
            ("3600", Some(false)),
            ("1000000000000", Some(false)),
            ("0x0", Some(true)),
            ("", None),
            ("s", None),
            ("1w", None),
        ] {
            assert_eq!(super::is_zero(text.as_bytes()), is_zero, "{text}");
        }
        assert_eq!(switch(b"yes"), Some(true));
        assert_eq!(switch(b"no"), Some(false));
        assert_eq!(switch(b"Yes"), None);
    }

    #[test]
    fn extents() {
        let is = |text: &str, extent: Extent| {
            assert!(extent_of_selectors(text.as_bytes()) == extent, "{text}");
        };
        for text in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0/1,128.0.0.0/1",
            "2000::/3",
            "0.0.0.0-255.255.255.255",
            "10.0.0.0-11.0.0.0",
            "::-ffff::",
            "192.0.2.0/24, 0.0.0.0/0[%any]",
            "0.0.0.0/0[/]",
            "what,0.0.0.0/0",
            "127.0.0.0/7",
        ] {
            is(text, Extent::Everything);
        }
        for text in [
            "10.0.0.0/8",
            "10.0.0.0-10.255.255.255",
            "2001:db8::/32",
            "fc00::/7",
            "fe80::/10",
            "dynamic",
            "%dynamic[udp/53]",
            "0.0.0.0/0[udp/1701]",
            "127.0.0.1,192.0.2.1",
            "::1/64",
        ] {
            is(text, Extent::Limited);
        }
        for text in ["127.0.0.1", "127.0.0.0/8", "::1", "127.0.0.1/32,::1/128"] {
            is(text, Extent::Loopback);
        }
        for text in ["", "0/0", "host.example", "192.0.2.0/33", "::/129", "192.0.2.1[udp", "9.0.0.0-1.0.0.0"] {
            is(text, Extent::Unclear);
        }
    }

    #[test]
    fn addresses() {
        for (texts, have_host, are_many) in [
            (&["", "%any", "%any6", "0.0.0.0", "::", "0.0.0.0/0", "%any,0.0.0.0/0"][..], false, true),
            (&["192.0.2.0/24", "10.0.0.0-10.0.0.9", "2001:db8::/32"][..], false, true),
            (&["192.0.2.1", "gw.example", "2001:db8::1", "a-b.example", "a,b"][..], true, false),
            (&["192.0.2.1,%any", "gw.example, 0.0.0.0/0", "%host.example", "a/b"][..], true, true),
            (&["192.0.2.1/32", "2001:db8::1/128"][..], false, false),
        ] {
            for text in texts {
                let peers = peers(text.as_bytes());
                assert_eq!((peers.have_host, peers.are_many), (have_host, are_many), "{text}");
            }
        }
    }

    #[test]
    fn identities() {
        for text in [
            "", "%any", "%any6", "0.0.0.0", "::", "*", "@*", "fqdn:^.*$", "asn1dn:^.+$", "CN=*",
            "C=*, O = * ,CN=*", "/C=*/CN=*", "0.0.0.0/0", "::/0", "0.0.0.0-255.255.255.255",
            "fqdn:*", "EMAIL:*@*", "asn1dn:CN=*",
        ] {
            assert!(is_any_identity(text.as_bytes()), "{text}");
        }
        for text in [
            "gw.example", "*.example", "*@site.example", "C=CH, O=Site, CN=*", "192.0.2.1",
            "fqdn:^gw[0-9]\\.example$", "2001:db8::1", "=", "a=", "192.0.2.0/24", "other:*",
            "fqdn:gw.example", "a-b.example",
        ] {
            assert!(!is_any_identity(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn paths() {
        for shared in ["/tmp/a", "//tmp/./a", "/var/tmp", "/etc/../a", "../a", "/run/user/1/a"] {
            assert!(is_shared_path(shared.as_bytes()), "{shared}");
        }
        for good in ["/etc/ipsec.d/a.pem", "/var/lib/tmp/a", "/tmpfiles/a", "tmp/a", "a.pem", "", "/"] {
            assert!(!is_shared_path(good.as_bytes()), "{good}");
        }
    }

    #[test]
    fn encodings() {
        assert!(is_utf16(b"\xFF\xFEa\0") && is_utf16(b"a\0b\0") && is_utf16(b"\0a"));
        assert!(!is_utf16(b"") && !is_utf16(b"a") && !is_utf16(b"ab\0") && !is_utf16(b"\0\0"));
        for good in ["", "a\tb", "a\r", "caf\u{E9}", "\u{2010}"] {
            assert!(!is_misleading(good.as_bytes()), "{good:?}");
        }
        for bad in ["a\rb", "\u{1B}", "\u{7F}", "\u{85}", "\u{202E}", "\u{2066}", "a\u{200B}"] {
            assert!(is_misleading(bad.as_bytes()), "{bad:?}");
        }
    }
}
