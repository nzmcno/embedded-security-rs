//! Words, numbers, networks and paths.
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

/// The words of a line, separated by white space.
#[derive(Clone)]
pub(crate) struct Words<'a>(&'a [u8]);

pub(crate) const fn words(line: &[u8]) -> Words<'_> {
    Words(line)
}

impl<'a> Iterator for Words<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let text = trim_start(self.0);
        let end = text
            .iter()
            .position(|byte| is_blank(*byte))
            .unwrap_or(text.len());
        let (word, rest) = text.split_at_checked(end)?;
        self.0 = rest;
        (!word.is_empty()).then_some(word)
    }
}

/// Reads a decimal number without a sign.
pub(crate) fn number(word: &[u8]) -> Option<u32> {
    let mut number = None;
    for byte in word {
        let digit = u32::from(byte.checked_sub(b'0').filter(|digit| *digit < 10)?);
        number = Some(number.unwrap_or(0_u32).checked_mul(10)?.checked_add(digit)?);
    }
    number
}

/// Reads a decimal number with sign and fraction, in thousandths. Digits after the
/// third only matter if they are all that keeps the value from being zero.
pub(crate) fn thousandths(word: &[u8]) -> Option<i64> {
    let (is_negative, digits) = match word {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, word),
    };
    let mut value = 0_i64;
    let mut has_digit = false;
    let mut has_rest = false;
    let mut decimals = None;
    for byte in digits {
        if *byte == b'.' && decimals.is_none() {
            decimals = Some(0_u8);
            continue;
        }
        let digit = byte.checked_sub(b'0').filter(|digit| *digit < 10)?;
        has_digit = true;
        match &mut decimals {
            Some(count) if *count >= 3 => {
                has_rest |= digit != 0;
                continue;
            }
            Some(count) => *count += 1,
            None => {}
        }
        value = value.checked_mul(10)?.checked_add(i64::from(digit))?;
    }
    if !has_digit {
        return None;
    }
    for _ in decimals.unwrap_or(0)..3 {
        value = value.checked_mul(10)?;
    }
    if value == 0 && has_rest {
        value = 1;
    }
    Some(if is_negative { -value } else { value })
}

/// An address with the length of its network part.
#[derive(Clone, Copy)]
pub(crate) struct Network {
    pub(crate) address: IpAddr,
    pub(crate) length: u8,
}

impl Network {
    pub(crate) const fn is_v6(self) -> bool {
        self.address.is_ipv6()
    }

    pub(crate) const fn is_loopback(self) -> bool {
        match self.address {
            IpAddr::V4(address) => address.is_loopback() && self.length >= 8,
            IpAddr::V6(address) => address.is_loopback() && self.length == 128,
        }
    }

    /// Whether the network is so large that it cannot be the owner's: more than the
    /// largest network that is ever handed out. The private and link-local ranges of
    /// IPv6 are not meant.
    pub(crate) fn is_broad(self) -> bool {
        match self.address {
            IpAddr::V4(_) => self.length < 8,
            IpAddr::V6(address) => {
                let [first, second, ..] = address.octets();
                let is_private = first & 0xFE == 0xFC && self.length >= 7;
                let is_link_local = first == 0xFE && second & 0xC0 == 0x80 && self.length >= 10;
                self.length < 16 && !is_private && !is_link_local
            }
        }
    }
}

/// Reads `192.0.2.0/24`, `192.0.2`, `0/0` or `2001:db8::/32`. Without a length, it is
/// that of the parts that are there.
pub(crate) fn network(word: &[u8]) -> Option<Network> {
    let mut halves = word.splitn(2, |byte| *byte == b'/');
    let address = halves.next()?;
    let given = match halves.next() {
        Some(length) => Some(u8::try_from(number(length)?).ok()?),
        None => None,
    };
    let (address, length, longest) = if address.contains(&b':') {
        let address: Ipv6Addr = core::str::from_utf8(address).ok()?.parse().ok()?;
        (IpAddr::V6(address), 128, 128)
    } else {
        let mut octets = [0_u8; 4];
        let mut length = 0_u8;
        for part in address.split(|byte| *byte == b'.') {
            let octet = octets.get_mut(usize::from(length / 8))?;
            *octet = u8::try_from(number(part)?).ok()?;
            length += 8;
        }
        (IpAddr::V4(Ipv4Addr::from(octets)), length, 32)
    };
    let length = given.unwrap_or(length);
    (length <= longest).then_some(Network { address, length })
}

/// Reads an address with a mask such as `255.255.255.0`.
pub(crate) fn masked(address: &[u8], mask: &[u8]) -> Option<Network> {
    let address = network(address)?.address;
    let (ones, zeros, longest) = match (address, network(mask)?.address) {
        (IpAddr::V4(_), IpAddr::V4(mask)) => {
            let bits = u32::from(mask);
            (bits.leading_ones(), bits.trailing_zeros(), 32)
        }
        (IpAddr::V6(_), IpAddr::V6(mask)) => {
            let bits = u128::from(mask);
            (bits.leading_ones(), bits.trailing_zeros(), 128)
        }
        _ => return None,
    };
    let length = u8::try_from(ones).ok()?;
    (ones + zeros == longest).then_some(Network { address, length })
}

/// Removes a pair of quotes around a word.
pub(crate) fn unquoted(word: &[u8]) -> &[u8] {
    match word {
        [b'"', inner @ .., b'"'] => inner,
        _ => word,
    }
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
        unquoted(path)
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty() && *part != b".")
    };
    parts().any(|part| part == b"..")
        || SHARED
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
        let split = |text: &'static str| words(text.as_bytes()).collect::<Vec<_>>();
        assert_eq!(split(" a\t b\r"), [b"a", b"b"]);
        assert!(split("").is_empty() && split(" \t ").is_empty());
        assert_eq!(trim(b" a b \r"), b"a b");
        assert_eq!(trim(b"  "), b"");
    }

    #[test]
    fn numbers() {
        assert_eq!(number(b"4294967295"), Some(u32::MAX));
        for bad in ["", "4294967296", "-1", "1.0", "0x1"] {
            assert_eq!(number(bad.as_bytes()), None, "{bad}");
        }
        for (text, value) in [
            ("0", Some(0)),
            ("-1", Some(-1000)),
            ("+2.5", Some(2500)),
            (".25", Some(250)),
            ("1.", Some(1000)),
            ("0.128", Some(128)),
            ("0.0001", Some(1)),
            ("-0.0001", Some(-1)),
            ("1.0009", Some(1000)),
            ("0.0000", Some(0)),
            ("", None),
            (".", None),
            ("-", None),
            ("1.2.3", None),
            ("1e3", None),
            ("99999999999999999999", None),
        ] {
            assert_eq!(thousandths(text.as_bytes()), value, "{text}");
        }
    }

    #[test]
    fn networks() {
        let read = |text: &str| network(text.as_bytes()).map(|net| (net.address, net.length));
        let address = |text: &str| text.parse::<IpAddr>().expect("valid");
        for (text, start, length) in [
            ("192.0.2.1", "192.0.2.1", 32),
            ("192.0.2", "192.0.2.0", 24),
            ("192.0.2.0/25", "192.0.2.0", 25),
            ("0/0", "0.0.0.0", 0),
            ("128/1", "128.0.0.0", 1),
            ("::/0", "::", 0),
            ("2001:db8::/32", "2001:db8::", 32),
            ("::1", "::1", 128),
        ] {
            assert_eq!(read(text), Some((address(start), length)), "{text}");
        }
        for bad in ["", "/", "a.example", "1.2.3.4.5", "256", "0/33", "::/129", "::/", "1..2"] {
            assert!(read(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn sizes_of_networks() {
        let is_broad = |text: &str| network(text.as_bytes()).expect("valid").is_broad();
        for broad in ["0/0", "0/1", "128/1", "0/7", "::/0", "2000::/3", "2001::/15", "fc00::/6"] {
            assert!(is_broad(broad), "{broad}");
        }
        for narrow in ["10/8", "192.0.2.1", "2001:db8::/32", "fc00::/7", "fd00::/8", "fe80::/10"] {
            assert!(!is_broad(narrow), "{narrow}");
        }
        let is_loopback = |text: &str| network(text.as_bytes()).expect("valid").is_loopback();
        assert!(is_loopback("127.0.0.1") && is_loopback("127/8") && is_loopback("::1"));
        assert!(!is_loopback("127/7") && !is_loopback("::1/0") && !is_loopback("192.0.2.1"));
    }

    #[test]
    fn masks() {
        let length = |address: &str, mask: &str| {
            masked(address.as_bytes(), mask.as_bytes()).map(|net| net.length)
        };
        assert_eq!(length("192.0.2.0", "255.255.255.0"), Some(24));
        assert_eq!(length("0.0.0.0", "0.0.0.0"), Some(0));
        assert_eq!(length("192.0.2.1", "255.255.255.255"), Some(32));
        assert_eq!(length("::", "::"), Some(0));
        assert_eq!(length("2001:db8::", "ffff:ffff::"), Some(32));
        assert_eq!(length("192.0.2.0", "255.0.255.0"), None);
        assert_eq!(length("192.0.2.0", "::"), None);
    }

    #[test]
    fn paths() {
        for shared in [
            "/tmp/a",
            "//tmp/./a",
            "\"/tmp/a\"",
            "/var/tmp",
            "/etc/../a",
            "/run/user/1/a",
        ] {
            assert!(is_shared_path(shared.as_bytes()), "{shared}");
        }
        for good in ["/etc/chrony.keys", "/var/lib/tmp/a", "/tmpfiles/a", "/run/chrony", "", "/"] {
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
