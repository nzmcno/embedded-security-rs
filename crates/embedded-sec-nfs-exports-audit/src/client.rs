//! Who a share is for.

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::options::Flavour;

/// How many machines a client can be, from few to all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reach {
    /// Programs on the device itself.
    Own,
    One,
    Network,
    /// A large network, names of a whole domain, or not clear.
    Many,
    All,
}

/// A network of IPv6 addresses. IPv4 is kept as the addresses that stand for it in
/// IPv6 (`::ffff:0:0/96`), so both forms of one network are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Network {
    /// Without the bits behind the length.
    bits: u128,
    length: u8,
}

const V4_START: u128 = 0xFFFF << 32;
const V4_LENGTH: u8 = 96;

const fn mask(length: u8) -> u128 {
    // A shift by 128 is none that the type can do.
    match u128::MAX.checked_shl(128_u32.saturating_sub(length as u32)) {
        Some(mask) => mask,
        None => 0,
    }
}

impl Network {
    const fn new(bits: u128, length: u8) -> Self {
        Self {
            bits: bits & mask(length),
            length,
        }
    }

    const fn v4(address: [u8; 4], length: u8) -> Self {
        Self::new(
            V4_START | u32::from_be_bytes(address) as u128,
            V4_LENGTH.saturating_add(length),
        )
    }

    const fn v6(first: u16, length: u8) -> Self {
        Self::new((first as u128) << 112, length)
    }

    const fn is_v4(self) -> bool {
        self.length >= V4_LENGTH && self.bits & mask(V4_LENGTH) == V4_START
    }

    const fn is_single(self) -> bool {
        self.length == 128
    }

    /// Whether `other` lies in this network or is the same.
    const fn includes(self, other: Self) -> bool {
        self.is_v4() == other.is_v4()
            && self.length <= other.length
            && other.bits & mask(self.length) == self.bits
    }

    fn is_in(self, networks: &[Self]) -> bool {
        networks.iter().any(|network| network.includes(self))
    }

    fn reach(self) -> Reach {
        if self.is_in(&LOOPBACK) {
            return Reach::Own;
        }
        // Two halves of all addresses are as good as all of them.
        let (open, large) = if self.is_v4() {
            (V4_LENGTH + 8, V4_LENGTH + 16)
        } else {
            (16, 48)
        };
        // Such as `::/64`, which has the IPv6 form of every IPv4 address.
        let has_all_v4 = !self.is_v4() && V4_START & mask(self.length) == self.bits;
        if self.is_single() {
            Reach::One
        } else if has_all_v4 {
            Reach::All
        } else if self.is_in(&LINK_LOCAL) {
            Reach::Network
        } else if self.length < open && !self.is_in(&PRIVATE) {
            Reach::All
        } else if self.length < large || self.is_public() {
            Reach::Many
        } else {
            Reach::Network
        }
    }

    /// An IPv4 network that is not private. In IPv6, public addresses are usual in every
    /// network, so they say nothing.
    fn is_public(self) -> bool {
        self.is_v4() && !self.is_single() && !self.is_in(&PRIVATE) && !self.is_in(&LINK_LOCAL)
    }
}

const LOOPBACK: [Network; 2] = [Network::v4([127, 0, 0, 0], 8), Network::new(1, 128)];
const LINK_LOCAL: [Network; 2] = [Network::v4([169, 254, 0, 0], 16), Network::v6(0xFE80, 10)];
const PRIVATE: [Network; 5] = [
    Network::v4([10, 0, 0, 0], 8),
    Network::v4([172, 16, 0, 0], 12),
    Network::v4([192, 168, 0, 0], 16),
    Network::v4([100, 64, 0, 0], 10),
    Network::v6(0xFC00, 7),
];

/// A client as the manual describes them. Texts are parts of the input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Client<'a> {
    /// `*`, or nothing before the bracket.
    Everyone,
    Address {
        network: Network,
        /// Written without `/`. Such a client comes before networks.
        is_host: bool,
        /// Bits behind the length are set.
        is_loose: bool,
    },
    /// A name of the device itself.
    Own,
    Name(&'a [u8]),
    Pattern {
        text: &'a [u8],
        /// Fits names of any domain.
        is_open: bool,
        /// Looks like a pattern for addresses.
        is_address: bool,
    },
    Netgroup(&'a [u8]),
    Gss(Flavour),
    Unclear,
}

impl<'a> Client<'a> {
    pub(crate) fn parse(word: &'a [u8]) -> Self {
        if matches!(word, b"" | b"*") {
            return Self::Everyone;
        }
        if let Some(group) = word.strip_prefix(b"@") {
            return if !group.is_empty() && group.iter().all(|byte| byte.is_ascii_graphic()) {
                Self::Netgroup(group)
            } else {
                Self::Unclear
            };
        }
        if let Some(name) = word.strip_prefix(b"gss/") {
            return match Flavour::parse(name) {
                Some(flavour) if flavour.is_strong() => Self::Gss(flavour),
                _ => Self::Unclear,
            };
        }
        if word.iter().any(|byte| b"*?[]".contains(byte)) {
            return pattern(word);
        }
        let address = match word.iter().position(|byte| *byte == b'/') {
            Some(slash) => {
                let length = word.get(slash.saturating_add(1)..).unwrap_or_default();
                network(word.get(..slash).unwrap_or_default(), length)
            }
            None if is_numeric(word) => address(word).map(|bits| (Network::new(bits, 128), false)),
            None => return name(word),
        };
        match address {
            // The address that stands for all or none.
            Some((network, _)) if network.is_single() && matches!(network.bits, 0 | V4_START) => {
                Self::Unclear
            }
            Some((network, is_loose)) => Self::Address {
                network,
                is_host: !word.contains(&b'/'),
                is_loose,
            },
            None => Self::Unclear,
        }
    }

    pub(crate) fn reach(&self) -> Reach {
        match self {
            Self::Everyone | Self::Gss(_) | Self::Pattern { is_open: true, .. } => Reach::All,
            Self::Address { network, .. } => network.reach(),
            Self::Own => Reach::Own,
            Self::Name(_) => Reach::One,
            Self::Pattern { .. } | Self::Unclear => Reach::Many,
            Self::Netgroup(_) => Reach::Network,
        }
    }

    /// A network of public IPv4 addresses.
    pub(crate) fn is_public(&self) -> bool {
        matches!(self, Self::Address { network, .. } if network.is_public())
    }

    /// Whether both words mean the same client. `false` for what is not clear.
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Address { network, .. }, Self::Address { network: second, .. }) => {
                network == second
            }
            (Self::Name(name), Self::Name(second))
            | (Self::Pattern { text: name, .. }, Self::Pattern { text: second, .. }) => {
                name.eq_ignore_ascii_case(second)
            }
            (Self::Unclear, Self::Unclear) => false,
            _ => self == other,
        }
    }

    /// Whether `later` on the same line never counts, since this network comes first.
    pub(crate) fn hides(&self, later: &Self) -> bool {
        match (self, later) {
            (
                Self::Address {
                    network,
                    is_host: false,
                    ..
                },
                Self::Address {
                    network: second,
                    is_host: false,
                    ..
                },
            ) => network != second && network.includes(*second),
            _ => false,
        }
    }
}

/// Whether a word can only be an address: digits and dots, or something with a colon.
fn is_numeric(word: &[u8]) -> bool {
    word.contains(&b':') || word.iter().all(|byte| byte.is_ascii_digit() || *byte == b'.')
}

fn address(word: &[u8]) -> Option<u128> {
    let text = core::str::from_utf8(word).ok()?;
    if let Ok(address) = text.parse::<Ipv4Addr>() {
        return Some(V4_START | u128::from(u32::from(address)));
    }
    text.parse::<Ipv6Addr>().ok().map(u128::from)
}

/// An address and a length or a mask. The second value says whether bits behind the
/// length are set.
fn network(start: &[u8], length: &[u8]) -> Option<(Network, bool)> {
    let bits = address(start)?;
    let length = if start.contains(&b':') {
        decimal(length).filter(|length| *length <= 128)?
    } else if length.contains(&b'.') {
        let mask = core::str::from_utf8(length).ok()?.parse::<Ipv4Addr>().ok()?;
        let mask = u32::from(mask);
        let ones = mask.leading_ones();
        // Holes in a mask have no meaning.
        if ones.saturating_add(mask.trailing_zeros()) < 32 {
            return None;
        }
        ones.saturating_add(u32::from(V4_LENGTH))
    } else {
        decimal(length)
            .filter(|length| *length <= 32)?
            .saturating_add(u32::from(V4_LENGTH))
    };
    let network = Network::new(bits, u8::try_from(length).ok()?);
    Some((network, network.bits != bits))
}

/// Digits only: no sign, no blank, no overflow.
pub(crate) fn decimal(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u32, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value
            .checked_mul(10)?
            .checked_add(u32::from(byte.wrapping_sub(b'0')))
    })
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
}

fn name(word: &[u8]) -> Client<'_> {
    if !word.iter().all(|byte| is_name_byte(*byte)) {
        return Client::Unclear;
    }
    let bare = word.strip_suffix(b".").unwrap_or(word);
    if ["localhost", "localhost.localdomain", "ip6-localhost"]
        .iter()
        .any(|own| bare.eq_ignore_ascii_case(own.as_bytes()))
    {
        return Client::Own;
    }
    Client::Name(word)
}

/// Endings that are used for names inside of a house or company. Other endings with one
/// part, such as `.com`, are open to everybody.
const LOCAL_ENDINGS: [&str; 8] = [
    "lan",
    "local",
    "home",
    "internal",
    "intranet",
    "localdomain",
    "corp",
    "private",
];

fn pattern(word: &[u8]) -> Client<'_> {
    let mut in_class = false;
    for byte in word {
        let fits = match byte {
            b'[' => !core::mem::replace(&mut in_class, true),
            b']' => core::mem::replace(&mut in_class, false),
            b'!' | b'^' => in_class,
            b'*' | b'?' => true,
            byte => is_name_byte(*byte),
        };
        if !fits {
            return Client::Unclear;
        }
    }
    if in_class {
        return Client::Unclear;
    }
    let is_address = word.contains(&b'.')
        && word.iter().any(u8::is_ascii_digit)
        && !word.iter().any(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
    Client::Pattern {
        text: word,
        is_open: word.contains(&b'*') && !has_fixed_domain(word),
        is_address,
    }
}

/// Whether every name that fits ends with the same domain. `*` also fits dots, so what
/// stands before it does not matter.
fn has_fixed_domain(word: &[u8]) -> bool {
    let ending = word
        .iter()
        .rposition(|byte| b"*?]".contains(byte))
        .and_then(|last| word.get(last.saturating_add(1)..))
        .unwrap_or(word);
    let ending = ending.strip_suffix(b".").unwrap_or(ending);
    let Some(dot) = ending.iter().position(|byte| *byte == b'.') else {
        return false;
    };
    let domain = ending.get(dot.saturating_add(1)..).unwrap_or_default();
    // An ending of digits is a part of an address, not a domain.
    if domain.is_empty() || domain.iter().all(|byte| byte.is_ascii_digit() || *byte == b'.') {
        return false;
    }
    domain.contains(&b'.')
        || LOCAL_ENDINGS
            .iter()
            .any(|local| domain.eq_ignore_ascii_case(local.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(word: &str) -> Reach {
        Client::parse(word.as_bytes()).reach()
    }

    fn is_unclear(word: &str) -> bool {
        Client::parse(word.as_bytes()) == Client::Unclear
    }

    #[test]
    fn everybody_in_many_spellings() {
        for word in [
            "", "*", "**", "*.*", "?*", "*?", "[a-z]*", "*[!x]", "node*", "*a", "*.com", "*.", "*.org.",
            "0.0.0.0/0", "0.0.0.0/0.0.0.0", "192.168.1.5/0", "0.0.0.0/1", "128.0.0.0/1", "8.0.0.0/7",
            "::/0", "::/1", "8000::/1", "2000::/3", "::ffff:0:0/96", "::ffff:0.0.0.0/97",
            "::ffff:0:0/90", "::/64", "192.168.1.*", "*.1.1", "gss/krb5",
        ] {
            assert_eq!(reach(word), Reach::All, "{word}");
        }
    }

    #[test]
    fn fewer_machines() {
        for (word, expected) in [
            ("127.0.0.1", Reach::Own),
            ("127.0.0.0/8", Reach::Own),
            ("::1", Reach::Own),
            ("localhost", Reach::Own),
            ("LOCALHOST.", Reach::Own),
            ("192.168.1.10", Reach::One),
            ("192.168.1.10/32", Reach::One),
            ("192.168.1.10/255.255.255.255", Reach::One),
            ("203.0.113.5", Reach::One),
            ("2001:db8::5", Reach::One),
            ("nas-client", Reach::One),
            ("192.168.1.0/24", Reach::Network),
            ("192.168.0.0/16", Reach::Network),
            ("169.254.0.0/16", Reach::Network),
            ("10.1.0.0/255.255.0.0", Reach::Network),
            ("fe80::/64", Reach::Network),
            ("fe80::/10", Reach::Network),
            ("fd00:1:2::/48", Reach::Network),
            ("2001:db8:1::/48", Reach::Network),
            ("@trusted", Reach::Network),
            ("10.0.0.0/15", Reach::Many),
            ("10.0.0.0/8", Reach::Many),
            ("172.16.0.0/12", Reach::Many),
            ("203.0.113.0/24", Reach::Many),
            ("8.0.0.0/8", Reach::Many),
            ("fc00::/7", Reach::Many),
            ("2001:db8::/32", Reach::Many),
            ("2001:db8::/47", Reach::Many),
            ("2001::/16", Reach::Many),
            ("*.example.com", Reach::Many),
            ("*.lan", Reach::Many),
            ("node?", Reach::Many),
            ("node[0-9].example.com", Reach::Many),
            ("10.0.0", Reach::Many),
        ] {
            assert_eq!(reach(word), expected, "{word}");
        }
    }

    #[test]
    fn unclear() {
        for word in [
            "@", "@\u{e4}", "gss/", "gss/sys", "gss/krb5x", "10.0.0", "10.0.0.256", "010.0.0.1", "1",
            "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/+8", "10.0.0.0/ 8", "10.0.0.0/255.0.255.0",
            "10.0.0.0/0.0.0.255", "10.0.0.0/4294967304", "10.0.0/24", "host/24", "2001:db8::/129",
            "2001:db8::/255.255.0.0", "fe80::1%eth0", "2001:db8::1::2", "0.0.0.0", "::", "[fe80::1]",
            "node[1", "node]1", "node[[1]]", "a!b*", "a,b", "a)", "a\\040b", "\"a\"", "a:b", "0.0.0.0/32",
        ] {
            assert!(is_unclear(word), "{word}");
        }
    }

    #[test]
    fn bits_behind_the_length() {
        for (word, expected) in [
            ("192.168.1.0/24", false),
            ("192.168.1.5/24", true),
            ("192.168.1.5/32", false),
            ("192.168.1.5/0", true),
            ("2001:db8::1/64", true),
            ("2001:db8::/64", false),
        ] {
            let Client::Address { is_loose, .. } = Client::parse(word.as_bytes()) else {
                panic!("{word}");
            };
            assert_eq!(is_loose, expected, "{word}");
        }
    }

    #[test]
    fn patterns_for_addresses() {
        for (word, expected) in [
            ("192.168.1.*", true),
            ("192.168.1.[0-9]", true),
            ("*.1.*", true),
            ("*.*", false),
            ("node1.*", false),
            ("*1", false),
        ] {
            let Client::Pattern { is_address, .. } = Client::parse(word.as_bytes()) else {
                panic!("{word}");
            };
            assert_eq!(is_address, expected, "{word}");
        }
    }

    #[test]
    fn same_and_hidden() {
        let same = |first: &str, second: &str| {
            Client::parse(first.as_bytes()).is_same(&Client::parse(second.as_bytes()))
        };
        assert!(same("*", ""));
        assert!(same("Host.example.com", "host.EXAMPLE.com"));
        assert!(same("10.0.0.0/24", "10.0.0.9/255.255.255.0"));
        assert!(same("10.0.0.1", "::ffff:10.0.0.1"));
        assert!(same("*.a.example", "*.A.example"));
        assert!(!same("10.0.0.0/24", "10.0.0.0/25"));
        assert!(!same("@a", "@b"));
        assert!(!same("a", "@a"));
        assert!(!same("[", "["));

        let hides = |first: &str, second: &str| {
            Client::parse(first.as_bytes()).hides(&Client::parse(second.as_bytes()))
        };
        assert!(hides("10.0.0.0/8", "10.1.0.0/16"));
        assert!(hides("0.0.0.0/0", "10.1.0.0/16"));
        assert!(hides("2001:db8::/32", "2001:db8:1::/48"));
        // A single host comes before every network.
        assert!(!hides("10.0.0.0/8", "10.1.0.1"));
        assert!(!hides("10.1.0.0/16", "10.0.0.0/8"));
        assert!(!hides("10.0.0.0/8", "10.0.0.0/8"));
        assert!(!hides("10.0.0.0/8", "11.0.0.0/16"));
        assert!(!hides("::/0", "10.1.0.0/16"));
        assert!(!hides("*", "10.1.0.0/16"));
    }

    #[test]
    fn numbers() {
        assert_eq!(decimal(b"0"), Some(0));
        assert_eq!(decimal(b"4294967295"), Some(u32::MAX));
        assert_eq!(decimal(b"4294967296"), None);
        assert_eq!(decimal(b"99999999999999999999"), None);
        assert_eq!(decimal(b""), None);
        assert_eq!(decimal(b"-1"), None);
    }

    #[test]
    fn masks() {
        assert_eq!(mask(0), 0);
        assert_eq!(mask(1), 1 << 127);
        assert_eq!(mask(128), u128::MAX);
        assert_eq!(mask(255), u128::MAX);
    }
}
