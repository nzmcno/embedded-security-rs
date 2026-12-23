//! What the caller knows beyond the text.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::text::Text;

/// A release of Samba or of ksmbd-tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
}

impl Version {
    /// For example `Version::new(4, 20, 1)` for 4.20.1.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// The program that reads the text. Both use the same names for many settings and
/// read them differently.
///
/// Without a version, defaults are judged like those of the worst version that this
/// crate knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Program {
    /// Samba, as `smbd --version` prints it.
    Samba(Option<Version>),
    /// ksmbd, the file server in the Linux kernel, with the version of ksmbd-tools.
    Ksmbd(Option<Version>),
}

/// Facts that the text does not contain.
///
/// An interface or address that is in neither list is unknown, and a server on it
/// gives a finding. If something is in both lists, it counts as outside.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy<'a> {
    program: Program,
    outside: &'a [&'a str],
    inside: &'a [&'a str],
    firewall: bool,
}

impl<'a> Policy<'a> {
    /// Names the program, the outside and the inside. An entry is the name of an
    /// interface, perhaps with a wildcard `*` at the end (`ppp*`), or an IP address
    /// of this machine.
    ///
    /// Outside is every network that you do not control: the uplink, mobile
    /// modems, a network for guests. `lo` and loopback addresses count as inside. A
    /// public IPv4 address counts as outside unless it is listed as inside.
    #[must_use]
    pub const fn new(program: Program, outside: &'a [&'a str], inside: &'a [&'a str]) -> Self {
        Self {
            program,
            outside,
            inside,
            firewall: false,
        }
    }

    /// States that a firewall refuses SMB and NetBIOS from outside, for IPv4 and
    /// IPv6. Findings about interfaces are Low then. Findings about guests stay as
    /// they are, since the inner network can still connect.
    #[must_use]
    pub const fn with_firewall(mut self) -> Self {
        self.firewall = true;
        self
    }

    pub(crate) const fn program(&self) -> Program {
        self.program
    }

    pub(crate) const fn is_samba(&self) -> bool {
        matches!(self.program, Program::Samba(_))
    }

    pub(crate) const fn version(&self) -> Option<Version> {
        match self.program {
            Program::Samba(version) | Program::Ksmbd(version) => version,
        }
    }

    /// Whether the version is older than this one, or unknown.
    pub(crate) fn may_be_before(&self, major: u8, minor: u8, patch: u8) -> bool {
        match self.version() {
            Some(version) => version < Version::new(major, minor, patch),
            None => true,
        }
    }

    pub(crate) const fn has_firewall(&self) -> bool {
        self.firewall
    }

    pub(crate) const fn names_outside(&self) -> bool {
        !self.outside.is_empty()
    }

    /// Where an entry of the setting `interfaces` belongs.
    pub(crate) fn reach(&self, entry: Text<'_>) -> Reach {
        // Samba allows options behind a semicolon, inside quotes.
        let (entry, _) = entry.cut(b';');
        match entry.network() {
            Some(network) => self.network_reach(network),
            None => self.interface_reach(Pattern::new(entry)),
        }
    }

    fn interface_reach(&self, name: Pattern<'_>) -> Reach {
        if interfaces(self.outside).any(|outside| outside.overlaps(name)) {
            Reach::Outside
        } else if interfaces(self.inside)
            .chain(interfaces(&["lo"]))
            .any(|inside| inside.covers(name))
        {
            Reach::Inside
        } else {
            Reach::Unknown
        }
    }

    fn network_reach(&self, network: (IpAddr, u32)) -> Reach {
        let is_listed = |list: &[&str]| {
            list.iter()
                .filter_map(|entry| Text::new(entry.as_bytes()).network())
                .any(|(address, _)| includes(network, address))
        };
        let (address, _) = network;
        if address.is_unspecified() || is_listed(self.outside) {
            Reach::Outside
        } else if address.is_loopback() || is_listed(self.inside) {
            Reach::Inside
        } else {
            match address {
                IpAddr::V4(address) => {
                    // RFC 6598, for the networks of providers.
                    let is_shared = matches!(address.octets(), [100, 64..=127, _, _]);
                    if address.is_private() || address.is_link_local() || is_shared {
                        Reach::Unknown
                    } else {
                        Reach::Outside
                    }
                }
                // Hosts in the inner network have public IPv6 addresses, too.
                IpAddr::V6(_) => Reach::Unknown,
            }
        }
    }
}

impl fmt::Debug for Policy<'_> {
    /// Leaves out names and addresses.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("program", &self.program)
            .field("outside", &self.outside.len())
            .field("inside", &self.inside.len())
            .field("firewall", &self.firewall)
            .finish()
    }
}

/// Where an interface or address belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Outside,
    Inside,
    Unknown,
}

/// Whether an entry of `interfaces` means the loopback interface.
pub(crate) fn is_loopback(entry: Text<'_>) -> bool {
    let (entry, _) = entry.cut(b';');
    match entry.network() {
        Some((address, _)) => address.is_loopback(),
        None => Pattern::new(entry).covers(Pattern::new(Text::new(b"lo"))),
    }
}

/// Whether `address` is in the network.
fn includes((network, prefix): (IpAddr, u32), address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let differs = Ipv4Addr::to_bits(network) ^ Ipv4Addr::to_bits(address);
            differs.leading_zeros() >= prefix
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let differs = Ipv6Addr::to_bits(network) ^ Ipv6Addr::to_bits(address);
            differs.leading_zeros() >= prefix
        }
        _ => false,
    }
}

/// The entries that are not addresses.
fn interfaces<'a>(list: &'a [&'a str]) -> impl Iterator<Item = Pattern<'a>> + 'a {
    list.iter()
        .map(|entry| Text::new(entry.as_bytes()))
        .filter(|entry| !entry.is_empty() && entry.network().is_none())
        .map(Pattern::new)
}

/// Name of an interface, perhaps with wildcards as in a shell.
#[derive(Clone, Copy)]
struct Pattern<'a> {
    name: Text<'a>,
    /// Bytes before the first wildcard.
    stem: usize,
    is_open: bool,
}

impl<'a> Pattern<'a> {
    /// What follows the first wildcard is not used, so the pattern may mean more
    /// interfaces than the text.
    fn new(name: Text<'a>) -> Self {
        let is_wildcard = |byte: &u8| matches!(byte, b'*' | b'?' | b'[');
        Self {
            name,
            stem: name.bytes().take_while(|byte| !is_wildcard(byte)).count(),
            is_open: name.bytes().any(|byte| is_wildcard(&byte)),
        }
    }

    /// Whether every interface that `other` means is meant by `self`.
    fn covers(self, other: Pattern<'_>) -> bool {
        let fits = if self.is_open {
            other.stem >= self.stem
        } else {
            other.stem == self.stem && !other.is_open
        };
        fits && other
            .name
            .bytes()
            .take(self.stem)
            .eq(self.name.bytes().take(self.stem))
    }

    fn overlaps(self, other: Pattern<'_>) -> bool {
        self.covers(other) || other.covers(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const SAMBA: Program = Program::Samba(None);

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn patterns() {
        for (wide, narrow, covers) in [
            ("eth0", "eth0", true),
            ("eth*", "eth0", true),
            ("eth*", "eth", true),
            ("eth*", "eth1*", true),
            ("*", "eth0", true),
            ("eth0", "eth*", false),
            ("eth1*", "eth*", false),
            ("eth0", "eth0.10", false),
            ("eth0", "Eth0", false),
            ("eth*", "wlan0", false),
        ] {
            let covered = Pattern::new(text(wide)).covers(Pattern::new(text(narrow)));
            assert_eq!(covered, covers, "{wide} {narrow}");
        }
    }

    #[test]
    fn reach_of_interfaces() {
        let policy = Policy::new(SAMBA, &["wan0", "ppp*", "192.0.2.1"], &["br-lan", "wlan*"]);
        for (name, reach) in [
            ("wan0", Reach::Outside),
            ("ppp3", Reach::Outside),
            ("wan*", Reach::Outside),
            ("w?n0", Reach::Outside),
            ("*", Reach::Outside),
            ("br-lan", Reach::Inside),
            ("wlan1", Reach::Inside),
            ("lo", Reach::Inside),
            ("\"br-lan;speed=1000\"", Reach::Inside),
            ("br-*", Reach::Unknown),
            ("eth5", Reach::Unknown),
        ] {
            assert_eq!(policy.reach(text(name)), reach, "{name}");
        }
    }

    #[test]
    fn reach_of_addresses() {
        let inside = ["192.168.1.1", "198.51.100.1", "fd00::1"];
        let policy = Policy::new(SAMBA, &["wan0", "10.0.0.2"], &inside);
        for (address, reach) in [
            ("0.0.0.0", Reach::Outside),
            ("::/0", Reach::Outside),
            ("10.0.0.2", Reach::Outside),
            ("10.0.0.0/24", Reach::Outside),
            ("203.0.113.1", Reach::Outside),
            ("192.168.1.0/24", Reach::Inside),
            ("192.168.1.1/255.255.255.0", Reach::Inside),
            ("198.51.100.1", Reach::Inside),
            ("127.0.0.1", Reach::Inside),
            ("::1", Reach::Inside),
            ("fd00::/64", Reach::Inside),
            ("10.0.1.0/24", Reach::Unknown),
            ("100.64.0.1", Reach::Unknown),
            ("169.254.1.1", Reach::Unknown),
            ("2001:db8::1", Reach::Unknown),
        ] {
            assert_eq!(policy.reach(text(address)), reach, "{address}");
        }
    }

    #[test]
    fn loopback() {
        for name in ["lo", "127.0.0.1", "127.0.0.0/8", "::1", "l*", "*", "\"lo;speed=1\""] {
            assert!(is_loopback(text(name)), "{name}");
        }
        for name in ["lo0", "eth0", "192.0.2.1", "0.0.0.0"] {
            assert!(!is_loopback(text(name)), "{name}");
        }
    }

    #[test]
    fn versions() {
        let policy = |version| Policy::new(Program::Samba(version), &[], &[]);
        assert!(policy(None).may_be_before(4, 11, 0));
        assert!(policy(Some(Version::new(4, 10, 18))).may_be_before(4, 11, 0));
        assert!(!policy(Some(Version::new(4, 11, 0))).may_be_before(4, 11, 0));
        assert!(!policy(Some(Version::new(5, 0, 0))).may_be_before(4, 11, 0));
    }

    #[test]
    fn debug_has_no_names() {
        let policy = Policy::new(SAMBA, &["secret0"], &["secret1"]);
        assert!(!format!("{policy:?}").contains("secret"));
    }
}
