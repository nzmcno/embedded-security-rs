//! What the caller supplies: the texts, and what it knows beyond them.

use core::fmt;
use core::net::IpAddr;

use crate::text;

/// One text with its name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct File<'a> {
    pub(crate) name: &'a str,
    pub(crate) text: &'a [u8],
}

impl<'a> File<'a> {
    /// `name` is the path on the device, for example
    /// `/etc/lighttpd/conf.d/auth.conf`. `include` statements find the text by it.
    #[must_use]
    pub const fn new(name: &'a str, text: &'a [u8]) -> Self {
        Self { name, text }
    }
}

impl fmt::Debug for File<'_> {
    /// Leaves out name and text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// A release of lighttpd, as `lighttpd -v` prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
}

impl Version {
    /// For example `Version::new(1, 4, 85)` for 1.4.85.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// Facts that the texts do not contain.
///
/// An address in neither list counts as outside if it is a public IPv4 address, and
/// otherwise as unknown, which gives a finding. If something is in both lists, it
/// counts as outside.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy<'a> {
    outside: &'a [&'a str],
    inside: &'a [&'a str],
    version: Option<Version>,
    firewall: bool,
    all_files: bool,
}

impl<'a> Policy<'a> {
    /// Names the addresses of this machine: those that lead outside, and those in
    /// your own network.
    ///
    /// Outside is every network that you do not control, also a network for guests.
    /// Loopback addresses count as local. "All addresses" always counts as outside.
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

    /// States that a firewall refuses the web server from outside, for IPv4 and
    /// IPv6. The web server counts as reachable from inside only then.
    #[must_use]
    pub const fn with_firewall(mut self) -> Self {
        self.firewall = true;
        self
    }

    /// States that the texts include everything that `include` and `include_shell`
    /// read. An `include` without a text is Info then, `include_shell` is Low.
    #[must_use]
    pub const fn with_all_files(mut self) -> Self {
        self.all_files = true;
        self
    }

    pub(crate) const fn has_all_files(&self) -> bool {
        self.all_files
    }

    /// Whether the version is older than 1.4.`patch`, or unknown.
    pub(crate) fn may_be_before(&self, patch: u8) -> bool {
        self.version
            .map_or(true, |version| version < Version::new(1, 4, patch))
    }

    /// Whether the version is 1.4.`patch` or newer, or unknown.
    pub(crate) fn may_be_since(&self, patch: u8) -> bool {
        self.version
            .map_or(true, |version| version >= Version::new(1, 4, patch))
    }

    pub(crate) fn is_older_than(&self, version: Version) -> bool {
        self.version.is_some_and(|known| known < version)
    }

    pub(crate) const fn knows_version(&self) -> bool {
        self.version.is_some()
    }

    /// Who can reach the web server at an address of this machine.
    pub(crate) fn reach(&self, address: IpAddr) -> Reach {
        self.behind_firewall(self.reach_without_firewall(address))
    }

    /// Who can reach an address of this machine. The firewall is stated for the web
    /// server only.
    pub(crate) fn reach_without_firewall(&self, address: IpAddr) -> Reach {
        let is_listed = |list: &[&str]| {
            list.iter()
                .any(|entry| text::address(entry.as_bytes()) == Some(address))
        };
        if address.is_unspecified() || is_listed(self.outside) {
            Reach::Outside
        } else if address.is_loopback() {
            Reach::Local
        } else if is_listed(self.inside) {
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

    /// What is left of a reach if there is a firewall.
    pub(crate) const fn behind_firewall(&self, reach: Reach) -> Reach {
        match reach {
            Reach::Outside | Reach::Unknown if self.firewall => Reach::Inside,
            _ => reach,
        }
    }
}

impl fmt::Debug for Policy<'_> {
    /// Leaves out addresses.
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

/// Who can reach a socket, from few to many.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reach {
    /// Programs on this machine.
    Local,
    Inside,
    /// Judged like [`Outside`](Self::Outside).
    Unknown,
    Outside,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn reach_of_addresses() {
        let policy = Policy::new(&["10.0.0.2", "192.168.1.1"], &["192.168.1.1", "fd00::1"]);
        for (address, reach) in [
            ("0.0.0.0", Reach::Outside),
            ("::", Reach::Outside),
            ("10.0.0.2", Reach::Outside),
            // In both lists.
            ("192.168.1.1", Reach::Outside),
            ("203.0.113.1", Reach::Outside),
            ("fd00::1", Reach::Inside),
            ("127.0.0.1", Reach::Local),
            ("::1", Reach::Local),
            ("10.0.0.3", Reach::Unknown),
            ("100.64.0.1", Reach::Unknown),
            ("2001:db8::1", Reach::Unknown),
        ] {
            let parsed = address.parse().expect("valid");
            assert_eq!(policy.reach(parsed), reach, "{address}");
        }
        let policy = policy.with_firewall();
        for (address, reach) in [
            ("0.0.0.0", Reach::Inside),
            ("10.0.0.3", Reach::Inside),
            ("127.0.0.1", Reach::Local),
        ] {
            let parsed = address.parse().expect("valid");
            assert_eq!(policy.reach(parsed), reach, "{address}");
        }
    }

    #[test]
    fn versions() {
        let policy = Policy::new(&[], &[]);
        assert!(policy.may_be_before(56) && policy.may_be_since(56));
        assert!(!policy.knows_version());
        let old = policy.with_version(Version::new(1, 4, 55));
        assert!(old.may_be_before(56) && !old.may_be_since(56));
        let new = policy.with_version(Version::new(1, 4, 56));
        assert!(!new.may_be_before(56) && new.may_be_since(56));
        let next = policy.with_version(Version::new(1, 5, 0));
        assert!(!next.may_be_before(56) && next.knows_version());
    }

    #[test]
    fn debug_has_no_values() {
        let policy = Policy::new(&["198.51.100.1"], &["198.51.100.2"]);
        assert!(!format!("{policy:?}").contains("198.51"));
        let file = File::new("private-name", b"private text");
        assert_eq!(format!("{file:?}"), "File { bytes: 12, .. }");
    }
}
