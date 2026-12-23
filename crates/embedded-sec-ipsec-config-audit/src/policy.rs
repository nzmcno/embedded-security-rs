//! What the caller supplies: texts with their format, and facts beyond them.

use crate::finding::Severity;

/// The file that a text comes from. The same line means different things in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    /// `swanctl.conf` and the files in `conf.d` that it includes.
    Swanctl,
    /// `strongswan.conf` and the files in `strongswan.d`.
    Strongswan,
    /// `ipsec.conf` of strongSwan. Those of Libreswan and Openswan differ.
    IpsecConf,
    /// `ipsec.secrets` of strongSwan.
    IpsecSecrets,
}

/// One text to audit.
///
/// There is no `Debug`, since the text may hold secrets.
#[derive(Clone, Copy)]
pub struct Source<'a> {
    pub(crate) format: Format,
    pub(crate) text: &'a [u8],
    pub(crate) section: &'a str,
}

impl<'a> Source<'a> {
    /// A text that is read from the top of its format.
    #[must_use]
    pub const fn new(format: Format, text: &'a [u8]) -> Self {
        Self {
            format,
            text,
            section: "",
        }
    }

    /// States that the `include` that reads this text stands inside a section, with
    /// dots between the names. For the files in `strongswan.d/charon` that is usually
    /// `charon.plugins`.
    ///
    /// It has no effect for [`Format::IpsecConf`] and [`Format::IpsecSecrets`].
    #[must_use]
    pub const fn within(mut self, section: &'a str) -> Self {
        self.section = section;
        self
    }
}

/// A release of strongSwan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u16,
    minor: u16,
    patch: u16,
}

impl Version {
    /// For example `Version::new(5, 9, 14)`.
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// Oldest version whose documentation was compared.
const OLDEST: Version = Version::new(5, 5, 1);

/// Newest version whose documentation was compared, with later corrections of it.
const NEWEST: Version = Version::new(6, 2, u16::MAX);

/// 3DES, MD5 and a group with 1024 bits left the default proposals.
const BETTER_DEFAULTS: Version = Version::new(5, 6, 1);

/// IKEv1 has to be asked for.
const ONLY_IKEV2: Version = Version::new(6, 1, 0);

/// The default of `remote.auth` is applied, SHA-1 and 3DES left all default
/// proposals.
const STRICT_DEFAULTS: Version = Version::new(6, 2, 0);

/// One of the two sides of a connection in `ipsec.conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The settings that begin with `left`.
    Left,
    /// The settings that begin with `right`.
    Right,
}

/// Facts that the texts do not contain. What is left out is judged like the worse
/// case, except for [`with_own_side`](Self::with_own_side).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Policy {
    version: Option<Version>,
    all_files: bool,
    own_side: Option<Side>,
}

impl Policy {
    /// Nothing is known beyond the texts.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: None,
            all_files: false,
            own_side: None,
        }
    }

    /// Sets the version of strongSwan. Without it, the worst default of the versions
    /// from 5.5.1 to 6.2 is assumed where defaults changed.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// States that the audited texts include all files that strongSwan reads.
    /// Lines that read further files are Info then.
    #[must_use]
    pub const fn with_all_files(mut self) -> Self {
        self.all_files = true;
        self
    }

    /// States which side is this device in all connections of `ipsec.conf`. strongSwan
    /// finds that out by comparing both sides with its own addresses. Without this,
    /// `left` is taken, and [`FindingKind::SidesAssumed`](crate::FindingKind::SidesAssumed)
    /// tells if `left` names an address or a host.
    #[must_use]
    pub const fn with_own_side(mut self, side: Side) -> Self {
        self.own_side = Some(side);
        self
    }

    pub(crate) const fn own_side(&self) -> Option<Side> {
        self.own_side
    }

    /// Severity of a line that reads a further file.
    pub(crate) const fn further_file(&self) -> Severity {
        if self.all_files {
            Severity::Info
        } else {
            Severity::High
        }
    }

    pub(crate) fn is_older_than_known(&self) -> bool {
        self.version.is_some_and(|version| version < OLDEST)
    }

    pub(crate) fn is_newer_than_known(&self) -> bool {
        self.version.is_some_and(|version| version > NEWEST)
    }

    /// Whether the version is known and not older than this one.
    fn is_at_least(&self, version: Version) -> bool {
        self.version.is_some_and(|known| known >= version)
    }

    /// Whether IKEv1 is off unless a connection asks for it.
    pub(crate) fn is_ikev2_default(&self) -> bool {
        self.is_at_least(ONLY_IKEV2)
    }

    /// Whether a missing `remote.auth` means a certificate or public key.
    pub(crate) fn is_peer_key_default(&self) -> bool {
        self.is_at_least(STRICT_DEFAULTS)
    }

    /// Severity of the default proposals. `None` if they have no weak algorithm.
    pub(crate) fn default_proposals(&self) -> Option<Severity> {
        if self.is_at_least(STRICT_DEFAULTS) {
            None
        } else if self.is_at_least(BETTER_DEFAULTS) {
            Some(Severity::Low)
        } else {
            Some(Severity::Medium)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_version() {
        let facts = |policy: Policy| {
            (
                policy.is_ikev2_default(),
                policy.is_peer_key_default(),
                policy.default_proposals(),
            )
        };
        let with = |major, minor, patch| Policy::new().with_version(Version::new(major, minor, patch));
        let worst = (false, false, Some(Severity::Medium));
        assert_eq!(facts(Policy::new()), worst);
        assert_eq!(facts(with(5, 6, 0)), worst);
        assert_eq!(facts(with(5, 6, 1)), (false, false, Some(Severity::Low)));
        assert_eq!(facts(with(6, 0, 6)), (false, false, Some(Severity::Low)));
        assert_eq!(facts(with(6, 1, 0)), (true, false, Some(Severity::Low)));
        assert_eq!(facts(with(6, 2, 0)), (true, true, None));
    }

    #[test]
    fn known_versions() {
        let with = |major, minor, patch| Policy::new().with_version(Version::new(major, minor, patch));
        assert!(!Policy::new().is_older_than_known() && !Policy::new().is_newer_than_known());
        assert!(with(5, 5, 0).is_older_than_known() && !with(5, 5, 1).is_older_than_known());
        assert!(with(6, 3, 0).is_newer_than_known() && !with(6, 2, 9).is_newer_than_known());
    }

    #[test]
    fn own_side() {
        assert_eq!(Policy::new().own_side(), None);
        assert_eq!(Policy::new().with_own_side(Side::Right).own_side(), Some(Side::Right));
    }

    #[test]
    fn further_files() {
        assert_eq!(Policy::new().further_file(), Severity::High);
        assert_eq!(Policy::new().with_all_files().further_file(), Severity::Info);
        assert_eq!(Policy::new(), Policy::default());
    }
}
