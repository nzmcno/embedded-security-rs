//! What the caller knows beyond the texts.

use core::fmt;
use core::net::IpAddr;

use crate::text::Word;

/// A release of dnsmasq, as `dnsmasq --version` prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
}

impl Version {
    /// For example `Version::new(2, 90)` for 2.90.
    #[must_use]
    pub const fn new(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }
}

/// Facts that the texts do not contain.
///
/// An interface or address that is in neither list is unknown, and a service on it
/// gives a finding. If something is in both lists, it counts as outside.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy<'a> {
    outside: &'a [&'a str],
    inside: &'a [&'a str],
    version: Option<Version>,
    firewall: bool,
    all_files: bool,
}

impl<'a> Policy<'a> {
    /// Names the outside and the inside. An entry is the name of an interface,
    /// perhaps with a wildcard `*` at the end (`ppp*`), or an IP address of this
    /// machine.
    ///
    /// Outside is every network that you do not control: the uplink, mobile
    /// modems, tunnels of a VPN provider, a network for guests. `lo` and `lo0`
    /// count as inside, and so do loopback addresses. A public IPv4 address counts
    /// as outside unless it is listed as inside.
    #[must_use]
    pub const fn new(outside: &'a [&'a str], inside: &'a [&'a str]) -> Self {
        Self {
            outside,
            inside,
            version: None,
            firewall: false,
            all_files: false,
        }
    }

    /// Sets the version. Without it, the oldest one is assumed where defaults
    /// changed.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// States that a firewall refuses DNS and TFTP from outside, for IPv4 and
    /// IPv6. Findings about these services outside are Low then.
    #[must_use]
    pub const fn with_firewall(mut self) -> Self {
        self.firewall = true;
        self
    }

    /// States that the audited texts include everything that `conf-file`,
    /// `conf-dir`, `servers-file` and `conf-script` read. These options are Info
    /// then.
    #[must_use]
    pub const fn with_all_files(mut self) -> Self {
        self.all_files = true;
        self
    }

    pub(crate) const fn has_firewall(&self) -> bool {
        self.firewall
    }

    pub(crate) const fn has_all_files(&self) -> bool {
        self.all_files
    }

    pub(crate) const fn version(&self) -> Option<Version> {
        self.version
    }

    /// Whether the version is older than `minor` of 2.x, or unknown.
    pub(crate) fn may_be_before(&self, minor: u8) -> bool {
        match self.version {
            Some(version) => version < Version::new(2, minor),
            None => true,
        }
    }

    /// The interfaces outside.
    pub(crate) fn outside_interfaces(&self) -> impl Iterator<Item = Pattern<'a>> + 'a {
        interfaces(self.outside)
    }

    pub(crate) fn interface_reach(&self, name: Pattern<'_>) -> Reach {
        if interfaces(self.outside).any(|outside| outside.overlaps(name)) {
            Reach::Outside
        } else if interfaces(self.inside)
            .chain(interfaces(&["lo", "lo0"]))
            .any(|inside| inside.covers(name))
        {
            Reach::Inside
        } else {
            Reach::Unknown
        }
    }

    pub(crate) fn address_reach(&self, address: IpAddr) -> Reach {
        let is_listed = |list: &[&str]| {
            list.iter()
                .any(|entry| Word::new(entry.as_bytes()).address() == Some(address))
        };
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
            .field("outside", &self.outside.len())
            .field("inside", &self.inside.len())
            .field("version", &self.version)
            .field("firewall", &self.firewall)
            .field("all_files", &self.all_files)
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

/// The entries that are not addresses.
fn interfaces<'a>(list: &'a [&'a str]) -> impl Iterator<Item = Pattern<'a>> + 'a {
    list.iter()
        .map(|entry| Word::new(entry.as_bytes()))
        .filter(|entry| !entry.is_empty() && entry.address().is_none())
        .map(Pattern::new)
}

/// Name of an interface, perhaps with a `*` at the end.
#[derive(Clone, Copy)]
pub(crate) struct Pattern<'a> {
    name: Word<'a>,
    /// Bytes before the `*`.
    stem: usize,
    is_open: bool,
}

impl<'a> Pattern<'a> {
    pub(crate) fn new(name: Word<'a>) -> Self {
        let (len, last) = name
            .bytes()
            .fold((0_usize, 0), |(len, _), byte| (len.saturating_add(1), byte));
        let is_open = last == b'*';
        Self {
            name,
            stem: len.saturating_sub(usize::from(is_open)),
            is_open,
        }
    }

    /// `*` alone.
    pub(crate) const fn is_everything(self) -> bool {
        self.is_open && self.stem == 0
    }

    /// Whether every interface that `other` means is meant by `self`.
    pub(crate) fn covers(self, other: Pattern<'_>) -> bool {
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

    pub(crate) fn overlaps(self, other: Pattern<'_>) -> bool {
        self.covers(other) || other.covers(self)
    }

    /// The interfaces that both mean.
    pub(crate) fn common(self, other: Self) -> Option<Self> {
        if self.covers(other) {
            Some(other)
        } else if other.covers(self) {
            Some(self)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn pattern(name: &str) -> Pattern<'_> {
        Pattern::new(Word::new(name.as_bytes()))
    }

    #[test]
    fn patterns() {
        for (wide, narrow, covers) in [
            ("eth0", "eth0", true),
            ("eth*", "eth0", true),
            ("eth*", "eth", true),
            ("eth*", "eth1*", true),
            ("*", "eth0", true),
            ("*", "*", true),
            ("eth0", "eth*", false),
            ("eth1*", "eth*", false),
            ("eth0", "eth0.10", false),
            ("eth0", "Eth0", false),
            ("eth*", "wlan0", false),
        ] {
            assert_eq!(pattern(wide).covers(pattern(narrow)), covers, "{wide} {narrow}");
        }
        assert!(pattern("eth0").overlaps(pattern("eth*")));
        assert!(!pattern("eth0").overlaps(pattern("eth1")));
        assert!(pattern("*").is_everything() && !pattern("a*").is_everything());
        let common = pattern("eth*").common(pattern("eth0"));
        assert!(common.is_some_and(|common| common.name.is("eth0")));
        assert!(pattern("eth0").common(pattern("wlan0")).is_none());
    }

    #[test]
    fn reach_of_interfaces() {
        let policy = Policy::new(&["wan0", "ppp*", "192.0.2.1"], &["br-lan", "wlan*"]);
        for (name, reach) in [
            ("wan0", Reach::Outside),
            ("ppp3", Reach::Outside),
            ("wan*", Reach::Outside),
            ("p*", Reach::Outside),
            ("br-lan", Reach::Inside),
            ("wlan1", Reach::Inside),
            ("lo", Reach::Inside),
            ("br-*", Reach::Unknown),
            ("eth5", Reach::Unknown),
        ] {
            assert_eq!(policy.interface_reach(pattern(name)), reach, "{name}");
        }
        assert_eq!(policy.outside_interfaces().count(), 2);
    }

    #[test]
    fn reach_of_addresses() {
        let inside = ["192.168.1.1", "198.51.100.1", "fd00::1"];
        let policy = Policy::new(&["wan0", "10.0.0.2"], &inside);
        for (address, reach) in [
            ("0.0.0.0", Reach::Outside),
            ("::", Reach::Outside),
            ("10.0.0.2", Reach::Outside),
            ("203.0.113.1", Reach::Outside),
            ("192.168.1.1", Reach::Inside),
            ("198.51.100.1", Reach::Inside),
            ("127.0.0.1", Reach::Inside),
            ("::1", Reach::Inside),
            ("fd00::1", Reach::Inside),
            ("10.0.0.3", Reach::Unknown),
            ("100.64.0.1", Reach::Unknown),
            ("169.254.1.1", Reach::Unknown),
            ("2001:db8::1", Reach::Unknown),
        ] {
            let parsed = address.parse().expect("valid");
            assert_eq!(policy.address_reach(parsed), reach, "{address}");
        }
    }

    #[test]
    fn versions() {
        let policy = Policy::new(&[], &[]);
        assert!(policy.may_be_before(80));
        assert!(policy.with_version(Version::new(2, 79)).may_be_before(80));
        assert!(!policy.with_version(Version::new(2, 80)).may_be_before(80));
        assert!(!policy.with_version(Version::new(3, 0)).may_be_before(80));
    }

    #[test]
    fn debug_has_no_names() {
        let policy = Policy::new(&["secret0"], &["secret1"]);
        assert!(!format!("{policy:?}").contains("secret"));
    }
}
