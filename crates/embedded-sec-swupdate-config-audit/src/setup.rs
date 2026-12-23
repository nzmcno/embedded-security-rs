//! What the caller has to state, because the texts do not show it.

use crate::finding::{Finding, FindingKind, Report, Severity};

/// A version of SWUpdate, such as 2026.12.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SwupdateVersion {
    // The order of the fields is the order of comparison.
    year: u16,
    month: u8,
    patch: u8,
}

impl SwupdateVersion {
    /// The oldest version for which release notes were compared.
    pub const OLDEST_COMPARED: Self = Self::new(2019, 11, 0);
    /// The version whose documentation this crate follows.
    pub const NEWEST_COMPARED: Self = Self::new(2026, 12, 1);

    /// Creates a version. `swupdate` prints it when it starts.
    #[must_use]
    pub const fn new(year: u16, month: u8, patch: u8) -> Self {
        Self { year, month, patch }
    }
}

/// How the program on the device was built with regard to signatures. This is a
/// decision at build time (`CONFIG_SIGNED_IMAGES`), and neither text shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Signatures {
    /// Not known. Judged as if images did not have to be signed.
    Unknown,
    /// Images do not have to be signed.
    NotRequired,
    /// Images have to be signed; the kind of signature is not known.
    Required,
    /// Images have to be signed, checked with a public RSA key.
    Rsa,
    /// Images have to be signed, checked with certificates (CMS).
    Cms,
    /// Images have to be signed, checked by GnuPG.
    Gpg,
}

impl Signatures {
    /// `true` if it is certain that images have to be signed.
    pub(crate) const fn are_required(self) -> bool {
        !matches!(self, Self::Unknown | Self::NotRequired)
    }
}

/// Which part of the program reads the section `suricatta`. An option or the build
/// can decide this, so the text does not show it for certain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UpdateServer {
    /// Not known, or another one. A dangerous value counts for whichever reads it.
    Unknown,
    /// The client for hawkBit that is part of the program.
    Hawkbit,
    /// A module written in Lua: Mender, wfx or an own one.
    Lua,
}

/// What the caller knows about the program on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Setup {
    signatures: Signatures,
    version: Option<SwupdateVersion>,
    server: UpdateServer,
    has_web_tls: bool,
}

impl Setup {
    /// A setup without a version. Each finding then assumes the worst one. The
    /// update server is not known, and the web server has no TLS.
    #[must_use]
    pub const fn new(signatures: Signatures) -> Self {
        Self {
            signatures,
            version: None,
            server: UpdateServer::Unknown,
            has_web_tls: false,
        }
    }

    /// The same with the version of the program.
    #[must_use]
    pub const fn with_version(mut self, version: SwupdateVersion) -> Self {
        self.version = Some(version);
        self
    }

    /// The same with the part that reads the section `suricatta`.
    #[must_use]
    pub const fn with_server(mut self, server: UpdateServer) -> Self {
        self.server = server;
        self
    }

    /// The same for a web server that is started with the option for TLS (`-s` in
    /// the options of `-w`). State it only if you have seen this option in the
    /// command that starts SWUpdate: certificates in `swupdate.cfg` do not turn TLS
    /// on.
    #[must_use]
    pub const fn with_web_tls(mut self) -> Self {
        self.has_web_tls = true;
        self
    }

    pub(crate) const fn signatures(self) -> Signatures {
        self.signatures
    }

    pub(crate) const fn server(self) -> UpdateServer {
        self.server
    }

    pub(crate) const fn has_web_tls(self) -> bool {
        self.has_web_tls
    }

    /// `true` if the version is known and belongs to this release.
    pub(crate) fn is_release(self, year: u16, month: u8) -> bool {
        self.version
            .is_some_and(|version| version.year == year && version.month == month)
    }

    /// `true` if the version is known and older. For names that came later.
    pub(crate) fn is_older(self, than: SwupdateVersion) -> bool {
        self.version.is_some_and(|version| version < than)
    }

    /// `true` if the version is unknown or older. For errors repaired later.
    pub(crate) fn may_be_older(self, than: SwupdateVersion) -> bool {
        self.version.map_or(true, |version| version < than)
    }

    /// `without` if images may be unsigned, `with` if they must be signed.
    pub(crate) const fn severity(self, without: Severity, with: Severity) -> Severity {
        if self.signatures.are_required() {
            with
        } else {
            without
        }
    }

    /// Findings about the setup itself.
    pub(crate) fn audit(self, report: &mut Report<'_>) {
        match self.signatures {
            Signatures::Unknown => {
                let kind = FindingKind::SignaturesNotStated;
                report(Finding::new(Severity::High, kind, 0));
            }
            Signatures::NotRequired => {
                let kind = FindingKind::SignaturesNotRequired;
                report(Finding::new(Severity::High, kind, 0));
            }
            _ => {}
        }
        let is_compared = |version: SwupdateVersion| {
            (SwupdateVersion::OLDEST_COMPARED..=SwupdateVersion::NEWEST_COMPARED).contains(&version)
        };
        if self.version.is_some_and(|version| !is_compared(version)) {
            report(Finding::new(Severity::Low, FindingKind::VersionUnchecked, 0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        let version = SwupdateVersion::new;
        assert!(version(2025, 12, 0) < version(2026, 5, 0));
        assert!(version(2026, 5, 1) < version(2026, 5, 2));
        let stated = Setup::new(Signatures::Cms).with_version(version(2026, 5, 1));
        assert!(stated.is_older(version(2026, 5, 2)));
        assert!(stated.may_be_older(version(2026, 5, 2)));
        assert!(!stated.is_older(version(2026, 5, 1)));
        assert!(!stated.may_be_older(version(2026, 5, 1)));
        let open = Setup::new(Signatures::Cms);
        assert!(!open.is_older(version(2026, 5, 2)));
        assert!(open.may_be_older(version(2026, 5, 2)));
        assert!(stated.is_release(2026, 5));
        assert!(!stated.is_release(2026, 12) && !stated.is_release(2025, 5));
        assert!(!open.is_release(2026, 5));
    }

    /// Whatever is not stated counts as the worst case.
    #[test]
    fn defaults_and_statements() {
        let setup = Setup::new(Signatures::Cms);
        assert_eq!(setup.server(), UpdateServer::Unknown);
        assert!(!setup.has_web_tls());
        let stated = setup.with_server(UpdateServer::Lua).with_web_tls();
        assert_eq!(stated.server(), UpdateServer::Lua);
        assert!(stated.has_web_tls());
        assert_eq!(stated.signatures(), Signatures::Cms);
    }

    #[test]
    fn only_certain_signatures_count() {
        for (signatures, expected) in [
            (Signatures::Unknown, Severity::High),
            (Signatures::NotRequired, Severity::High),
            (Signatures::Required, Severity::Low),
            (Signatures::Rsa, Severity::Low),
            (Signatures::Cms, Severity::Low),
            (Signatures::Gpg, Severity::Low),
        ] {
            let setup = Setup::new(signatures);
            assert_eq!(setup.severity(Severity::High, Severity::Low), expected);
        }
    }
}
