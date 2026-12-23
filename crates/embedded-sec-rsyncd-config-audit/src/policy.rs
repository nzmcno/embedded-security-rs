//! What the caller knows about the device.

use core::fmt;

use crate::text::Text;

/// Version of rsync on the device, as `rsync --version` prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
}

/// Which published fixes a version has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fixes {
    All,
    AllButOne,
    Few,
}

impl Version {
    /// For example `Version::new(3, 2, 8)`.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub(crate) const fn is_before(self, major: u8, minor: u8, patch: u8) -> bool {
        self.number() < Self::new(major, minor, patch).number()
    }

    const fn number(self) -> u32 {
        u32::from_be_bytes([0, self.major, self.minor, self.patch])
    }

    /// Whether this is 3.2.8 or a later one of that line, or 3.5.0 or later. These
    /// have the settings and most of the fixes of the year 2026.
    pub(crate) const fn is_hardened(self) -> bool {
        (!self.is_before(3, 2, 8) && self.is_before(3, 3, 0)) || !self.is_before(3, 5, 0)
    }

    /// State of 2026-12-23.
    pub(crate) const fn fixes(self) -> Fixes {
        if !self.is_hardened() {
            Fixes::Few
        } else if !self.is_before(3, 5, 0) && self.is_before(3, 5, 2) {
            Fixes::AllButOne
        } else {
            Fixes::All
        }
    }
}

/// Which networks lie between the clients and the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Reach {
    /// Not known. Judged like [`OtherNetworks`](Self::OtherNetworks).
    #[default]
    Unknown,
    /// Clients come from networks that the owner does not control.
    OtherNetworks,
    /// Only the owner's own network, for example because a firewall blocks the
    /// rest.
    LocalNetwork,
    /// All clients come through a TLS proxy, ssh or a VPN, and nothing else reaches
    /// the port.
    Tunnel,
}

/// What the caller knows and wants. The crate cannot check any of it.
///
/// `Debug` shows how many names there are, but not the names.
#[derive(Clone, Copy, Default)]
pub struct Policy<'a> {
    version: Option<Version>,
    public: &'a [&'a str],
    reach: Reach,
}

impl<'a> Policy<'a> {
    /// Nothing is known, and no module is meant to be public.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: None,
            public: &[],
            reach: Reach::Unknown,
        }
    }

    /// States the version. Without it, an old one is assumed.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// Names the modules that everybody may read, spelled as in the text. This
    /// changes nothing for modules that clients can write.
    #[must_use]
    pub const fn with_public_modules(mut self, names: &'a [&'a str]) -> Self {
        self.public = names;
        self
    }

    /// States which networks the clients come from.
    #[must_use]
    pub const fn with_reach(mut self, reach: Reach) -> Self {
        self.reach = reach;
        self
    }

    pub(crate) const fn version(&self) -> Option<Version> {
        self.version
    }

    pub(crate) const fn reach(&self) -> Reach {
        self.reach
    }

    pub(crate) const fn public(&self) -> &'a [&'a str] {
        self.public
    }

    pub(crate) fn is_public(&self, module: Text<'_>) -> bool {
        self.public.iter().any(|name| module.is(name))
    }
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("version", &self.version)
            .field("public_modules", &self.public.len())
            .field("reach", &self.reach)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes_of_versions() {
        let is = |major, minor, patch, fixes: Fixes| {
            assert!(Version::new(major, minor, patch).fixes() == fixes, "{minor}.{patch}");
        };
        is(2, 6, 9, Fixes::Few);
        is(3, 2, 7, Fixes::Few);
        is(3, 2, 8, Fixes::All);
        is(3, 2, 9, Fixes::All);
        is(3, 3, 0, Fixes::Few);
        is(3, 4, 4, Fixes::Few);
        is(3, 5, 0, Fixes::AllButOne);
        is(3, 5, 1, Fixes::AllButOne);
        is(3, 5, 2, Fixes::All);
        is(4, 0, 0, Fixes::All);
    }

    #[test]
    fn names_are_compared_exactly() {
        let policy = Policy::new().with_public_modules(&["a b"]);
        assert!(policy.is_public(Text::new(b"a b")));
        assert!(!policy.is_public(Text::new(b"A b")));
        assert!(!policy.is_public(Text::new(b"ab")));
    }
}
