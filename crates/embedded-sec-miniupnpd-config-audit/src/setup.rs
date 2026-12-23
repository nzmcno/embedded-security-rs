//! What the caller knows beyond the text.

use core::fmt;

use crate::net::{self, Net};

/// A release of miniupnpd.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u32,
}

impl Version {
    /// For example `Version::new(2, 3, 9)` for 2.3.9, and `Version::new(2, 1, 0)`
    /// for 2.1.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// The firewall that miniupnpd was built for. Some settings exist only for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Firewall {
    /// iptables or nftables, the usual case on Linux.
    Netfilter,
    /// pf, as in OpenBSD, FreeBSD, pfSense and OPNsense.
    Pf,
    /// ipf or ipfw.
    Other,
}

/// An IPv4 network at home, for example `192.168.1.0/24`.
///
/// `Debug` does not show the address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Network(Net);

impl Network {
    /// An address in the network and the length of its prefix. `None` if the prefix
    /// is longer than 32.
    ///
    /// The address may be that of the router; the bits behind the prefix do not
    /// count.
    #[must_use]
    pub const fn new(address: [u8; 4], prefix: u8) -> Option<Self> {
        match net::prefix_mask(prefix as u32) {
            Some(mask) => Some(Self(Net::new(u32::from_be_bytes(address), mask))),
            None => None,
        }
    }

    pub(crate) const fn net(self) -> Net {
        self.0
    }
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Network(..)")
    }
}

/// Facts that the text does not contain.
///
/// What is not stated is judged like the worst case. `Debug` shows how many home
/// networks there are, not which.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Setup<'a> {
    version: Option<Version>,
    firewall: Option<Firewall>,
    home: &'a [Network],
}

impl<'a> Setup<'a> {
    /// Nothing is known.
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            version: None,
            firewall: None,
            home: &[],
        }
    }

    /// States the version, as `miniupnpd --version` prints it. It decides above all
    /// whether `secure_mode` is on by default.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// States the firewall that the program was built for.
    #[must_use]
    pub const fn with_firewall(mut self, firewall: Firewall) -> Self {
        self.firewall = Some(firewall);
        self
    }

    /// States the IPv4 networks whose devices may ask for ports. An empty list is
    /// the same as nothing stated.
    #[must_use]
    pub const fn with_home_networks(mut self, networks: &'a [Network]) -> Self {
        self.home = networks;
        self
    }

    pub(crate) const fn version(&self) -> Option<Version> {
        self.version
    }

    /// Whether the version is older than this one, or unknown.
    pub(crate) fn may_be_before(&self, major: u8, minor: u8, patch: u32) -> bool {
        match self.version {
            Some(version) => version < Version::new(major, minor, patch),
            None => true,
        }
    }

    pub(crate) const fn firewall(&self) -> Option<Firewall> {
        self.firewall
    }

    pub(crate) const fn home(&self) -> &'a [Network] {
        self.home
    }
}

impl fmt::Debug for Setup<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Setup")
            .field("version", &self.version)
            .field("firewall", &self.firewall)
            .field("home_networks", &self.home.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn versions() {
        let setup = Setup::unknown().with_version(Version::new(2, 3, 9));
        assert!(setup.may_be_before(2, 3, 10) && !setup.may_be_before(2, 3, 9));
        assert!(!setup.may_be_before(2, 1, 20_000));
        assert!(Setup::unknown().may_be_before(1, 0, 0));
    }

    #[test]
    fn networks() {
        assert!(Network::new([192, 168, 1, 0], 33).is_none());
        // The address of the router stands for its network.
        assert!(Network::new([192, 168, 1, 1], 24) == Network::new([192, 168, 1, 0], 24));
        assert!(Network::new([192, 168, 1, 1], 24) != Network::new([192, 168, 1, 0], 25));
    }

    #[test]
    fn debug_shows_no_address() {
        let Some(network) = Network::new([192, 168, 7, 0], 24) else {
            panic!("prefix is valid");
        };
        let networks = [network];
        let setup = Setup::unknown()
            .with_firewall(Firewall::Pf)
            .with_home_networks(&networks);
        assert_eq!(
            format!("{setup:?} {network:?}"),
            "Setup { version: None, firewall: Some(Pf), home_networks: 1 } Network(..)"
        );
    }
}
