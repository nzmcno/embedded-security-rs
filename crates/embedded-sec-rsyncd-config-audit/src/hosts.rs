//! Lists of hosts.

use core::net::IpAddr;

use crate::text::{Split, Text};
use crate::MAX_LIST_ENTRIES;

/// What a list of hosts covers.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Hosts {
    /// Every IPv4 address.
    all_v4: bool,
    /// Every IPv6 address.
    all_v6: bool,
    /// A very large range.
    is_large: bool,
    /// Names, patterns of names or netgroups.
    pub(crate) has_names: bool,
    /// An entry that is none of the documented forms.
    pub(crate) is_unclear: bool,
    has_loopback: bool,
    has_addresses: bool,
}

impl Hosts {
    pub(crate) fn read(list: Text<'_>) -> Self {
        let mut hosts = Self::default();
        for word in list.words(Split::BlanksAndCommas).take(MAX_LIST_ENTRIES) {
            hosts.add(word);
        }
        hosts
    }

    fn add(&mut self, word: Text<'_>) {
        let is_number = |byte: u8| byte.is_ascii_digit() || matches!(byte, b'.' | b'/');
        if word.bytes().all(|byte| byte == b'*') {
            // A pattern for the name, but it fits every name.
            self.all_v4 = true;
            self.all_v6 = true;
        } else if word.bytes().any(|byte| byte == b'*')
            && word.bytes().all(|byte| matches!(byte, b'*' | b'?' | b'.'))
        {
            // `*.*` does not fit a name without a dot, so as a list of refused hosts
            // it is not everybody.
            self.has_names = true;
            self.is_large = true;
        } else if word.has_variable() {
            // It can stand for anything.
            self.is_large = true;
        } else if word.first() == Some(b'@') {
            self.has_names = true;
        } else if word.bytes().any(|byte| byte == b':') || word.bytes().all(is_number) {
            match Network::read(word) {
                Some(network) => self.add_network(&network),
                None => self.add_unclear(word),
            }
        } else if word.bytes().any(|byte| byte == b'/')
            || !word.bytes().any(|byte| byte.is_ascii_alphabetic() || !byte.is_ascii())
        {
            // Not a name. Also `192.168.1.*`, which is a pattern for names.
            self.add_unclear(word);
        } else {
            self.has_names = true;
            self.is_large |= has_open_end(word);
        }
    }

    /// An entry with a mask that cannot be read, such as `0/0`, may cover
    /// everybody.
    fn add_unclear(&mut self, word: Text<'_>) {
        self.is_unclear = true;
        self.is_large |= word.bytes().any(|byte| byte == b'/') || has_open_end(word);
    }

    fn add_network(&mut self, network: &Network) {
        match network.address {
            IpAddr::V4(address) => match network.prefix {
                0 => self.all_v4 = true,
                1..=7 => self.is_large = true,
                32 if address.is_unspecified() => self.is_unclear = true,
                _ if address.is_loopback() => self.has_loopback = true,
                _ => self.has_addresses = true,
            },
            IpAddr::V6(address) => {
                let [first, second, ..] = address.octets();
                // fc00::/7 and fe80::/10.
                let is_private = first & 0xfe == 0xfc || (first == 0xfe && second & 0xc0 == 0x80);
                // ::ffff:0:0/96 stands for all IPv4 addresses. Whether it counts for
                // IPv4 clients is not documented.
                let other_bits = u128::from(address) ^ (0xffff_u128 << 32);
                let has_all_v4 = matches!(network.prefix, 1..=96)
                    && other_bits >> (128 - network.prefix) == 0;
                match network.prefix {
                    0 => self.all_v6 = true,
                    _ if has_all_v4 => self.is_large = true,
                    1..=6 => self.is_large = true,
                    7..=15 if !is_private => self.is_large = true,
                    128 if address.is_unspecified() => self.is_unclear = true,
                    128 if address.is_loopback() => self.has_loopback = true,
                    _ => self.has_addresses = true,
                }
            }
        }
    }

    pub(crate) const fn is_everybody(self) -> bool {
        self.all_v4 && self.all_v6
    }

    /// Everybody of one kind, or a very large range.
    pub(crate) const fn is_wide(self) -> bool {
        self.all_v4 || self.all_v6 || self.is_large
    }

    /// Only this machine itself.
    const fn is_loopback(self) -> bool {
        self.has_loopback
            && !self.is_wide()
            && !self.has_names
            && !self.has_addresses
            && !self.is_unclear
    }
}

/// Whether a pattern fits names of every domain, such as `nas*`. The owner of an
/// address chooses its name.
fn has_open_end(pattern: Text<'_>) -> bool {
    let mut is_open = false;
    let mut before = 0;
    for byte in pattern.bytes() {
        if byte == b'*' {
            is_open = true;
        } else if before == b'.' && !matches!(byte, b'?' | b'[' | b'.') {
            is_open = false;
        }
        before = byte;
    }
    is_open
}

struct Network {
    address: IpAddr,
    prefix: u32,
}

impl Network {
    /// Reads an address, an address with a number of bits or one with a mask.
    fn read(word: Text<'_>) -> Option<Self> {
        let (address, mask) = word
            .split_once(b'/')
            .map_or((word, None), |(address, mask)| (address, Some(mask)));
        // The name of a link behind an address.
        let address = address.split_once(b'%').map_or(address, |(address, _)| address);
        let address = read_address(address)?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match mask {
            None => width,
            Some(mask) => read_mask(mask, address.is_ipv4())?,
        };
        if prefix > width {
            return None;
        }
        if let (IpAddr::V6(v6), 97..) = (address, prefix) {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Some(Self {
                    address: IpAddr::V4(v4),
                    prefix: prefix.saturating_sub(96),
                });
            }
        }
        Some(Self { address, prefix })
    }
}

pub(crate) fn read_address(text: Text<'_>) -> Option<IpAddr> {
    // The longest form of an IPv6 address has 45 characters.
    let mut buffer = [0; 45];
    let bytes = text.copy(&mut buffer)?;
    core::str::from_utf8(bytes).ok()?.parse().ok()
}

/// Number of bits of `24` or `255.255.255.0`. `None` if the mask has gaps.
fn read_mask(mask: Text<'_>, is_v4: bool) -> Option<u32> {
    if mask.bytes().all(|byte| byte.is_ascii_digit()) {
        let mut buffer = [0; 3];
        let digits = mask.copy(&mut buffer)?;
        return core::str::from_utf8(digits).ok()?.parse().ok();
    }
    let (ones, zeros, width) = match read_address(mask)? {
        IpAddr::V4(mask) if is_v4 => {
            let bits = u32::from(mask);
            (bits.leading_ones(), bits.trailing_zeros(), 32)
        }
        IpAddr::V6(mask) if !is_v4 => {
            let bits = u128::from(mask);
            (bits.leading_ones(), bits.trailing_zeros(), 128)
        }
        _ => return None,
    };
    (ones.saturating_add(zeros) == width).then_some(ones)
}

/// What the two lists of a module mean together.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Limit {
    /// There is no list.
    Everybody,
    /// Everybody is refused.
    Nobody,
    DenyOnly,
    /// Hosts in neither list get in.
    Gap,
    /// The list of allowed hosts is too large.
    Wide,
    Listed,
    /// Only this machine itself.
    Loopback,
}

impl Limit {
    pub(crate) fn new(allow: Option<Hosts>, deny: Option<Hosts>) -> Self {
        let denies_all = deny.is_some_and(Hosts::is_everybody);
        match allow {
            None if denies_all => Self::Nobody,
            None if deny.is_some() => Self::DenyOnly,
            None => Self::Everybody,
            Some(allow) if allow.is_wide() => Self::Wide,
            Some(_) if deny.is_some() && !denies_all => Self::Gap,
            Some(allow) if allow.is_loopback() => Self::Loopback,
            Some(_) => Self::Listed,
        }
    }
}

/// Whether the daemon listens for this machine only.
pub(crate) fn is_loopback(address: Text<'_>) -> bool {
    address.is_word("localhost") || read_address(address).is_some_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(list: &str) -> Hosts {
        Hosts::read(Text::new(list.as_bytes()))
    }

    #[test]
    fn everybody() {
        for list in ["*", "**", "0.0.0.0/0 ::/0", "10.0.0.1, 0/0 *"] {
            assert!(read(list).is_everybody(), "{list}");
        }
        for list in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0/1 128.0.0.0/1",
            "0.0.0.0/0.0.0.0",
            "2000::/3",
            "::ffff:0.0.0.0/96",
            "::/64",
            "%A%",
            "*.*",
            "nas*",
            "*.[a-z]*",
        ] {
            assert!(read(list).is_wide() && !read(list).is_everybody(), "{list}");
        }
    }

    #[test]
    fn ranges() {
        for list in [
            "10.0.0.0/8",
            "192.168.1.0/24",
            "192.168.1.0/255.255.255.0",
            "192.0.2.7",
            "fd00::/8",
            "fe80::/10",
            "fe80::%link1/64",
            "2001:db8::/ffff:ffff::",
            "::ffff:192.0.2.0/120",
        ] {
            let expected = Hosts {
                has_addresses: true,
                ..Hosts::default()
            };
            assert_eq!(read(list), expected, "{list}");
        }
    }

    #[test]
    fn unclear_entries() {
        for (list, is_wide) in [
            ("192.168.1.", false),
            ("192.168.1", false),
            ("0.0.0.0", false),
            ("::", false),
            ("?", false),
            // A name such as 192.168.1.host.example fits.
            ("192.168.1.*", true),
            ("0/0", true),
            ("10.0.0.0/", true),
            ("10.0.0.0/33", true),
            ("0.0.0.0/0.0.0.1", true),
            ("host.example/24", true),
        ] {
            let hosts = read(list);
            assert!(hosts.is_unclear && !hosts.has_names, "{list}");
            assert_eq!(hosts.is_wide(), is_wide, "{list}");
            assert!(!hosts.is_everybody(), "{list}");
        }
    }

    #[test]
    fn names() {
        for list in ["host.example", "*.example.com", "@machines", "nas", "3com", "nas?"] {
            let hosts = read(list);
            assert!(hosts.has_names && !hosts.is_unclear, "{list}");
            assert!(!hosts.is_wide(), "{list}");
        }
    }

    #[test]
    fn both_lists() {
        let limit = |allow: &str, deny: &str| {
            let list = |list: &str| (!list.is_empty()).then(|| read(list));
            Limit::new(list(allow), list(deny))
        };
        assert_eq!(limit("", ""), Limit::Everybody);
        assert_eq!(limit("", "*"), Limit::Nobody);
        assert_eq!(limit("", "*.*"), Limit::DenyOnly);
        assert_eq!(limit("192.0.2.1", "*.*"), Limit::Gap);
        assert_eq!(limit("", "0.0.0.0/0"), Limit::DenyOnly);
        assert_eq!(limit("", "192.0.2.1"), Limit::DenyOnly);
        assert_eq!(limit("192.0.2.1", ""), Limit::Listed);
        assert_eq!(limit("192.0.2.1", "*"), Limit::Listed);
        assert_eq!(limit("192.0.2.1", "0.0.0.0/0"), Limit::Gap);
        assert_eq!(limit("192.0.2.1", "192.0.2.0/24"), Limit::Gap);
        assert_eq!(limit("*", "192.0.2.0/24"), Limit::Wide);
        assert_eq!(limit("127.0.0.1 ::1", ""), Limit::Loopback);
        assert_eq!(limit("127.0.0.1 192.0.2.1", ""), Limit::Listed);
        assert_eq!(limit("127.0.0.1 192.0.2.", ""), Limit::Listed);
        assert_eq!(limit("::ffff:127.0.0.1", ""), Limit::Loopback);
    }

    #[test]
    fn listening_address() {
        assert!(is_loopback(Text::new(b"127.0.0.1")));
        assert!(is_loopback(Text::new(b"::1")));
        assert!(is_loopback(Text::new(b"localhost")));
        assert!(!is_loopback(Text::new(b"0.0.0.0")));
        assert!(!is_loopback(Text::new(b"127.0.0.1 192.0.2.1")));
    }
}
