//! What the caller supplies.

use core::fmt;

/// A version of nfs-utils, for example 2.8.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u16,
    minor: u16,
    patch: u16,
}

impl Version {
    /// `major.minor.patch`, as the package manager of the device names it. For 2.8.3-1
    /// of a distribution, that is `new(2, 8, 3)`.
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// What the texts do not say.
///
/// There is no setting for a firewall on purpose. A firewall can limit who reaches the
/// server, but the texts then still give away more than they need to.
#[derive(Clone, Copy, Default)]
pub struct Setup<'a> {
    pub(crate) version: Option<Version>,
    pub(crate) roots: &'a [&'a str],
}

impl<'a> Setup<'a> {
    /// Nothing is known. A setting whose meaning depends on the version is judged like
    /// in the worst version.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: None,
            roots: &[],
        }
    }

    /// The version of nfs-utils on the device.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// Directories that are the root of a file system of their own, for example
    /// `/srv/data` if a partition is mounted there. State only what you have checked
    /// on the device. A directory that is mounted on another place with
    /// `mount --bind` is **not** one of them. Write the paths without escapes, and with
    /// `rootdir` in front if `nfs.conf` has one.
    #[must_use]
    pub const fn with_file_system_roots(mut self, roots: &'a [&'a str]) -> Self {
        self.roots = roots;
        self
    }

    /// Whether the version is older than `first`. Unknown counts as older.
    pub(crate) fn may_be_older(&self, first: Version) -> bool {
        self.version.map_or(true, |version| version < first)
    }
}

impl fmt::Debug for Setup<'_> {
    /// Prints the number of directories, not their names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Setup")
            .field("version", &self.version)
            .field("roots", &self.roots.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Exports,
    Conf,
}

/// Whether the programs read a file with this name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading {
    /// Yes, or the name says nothing about it.
    Yes,
    /// No version reads it.
    Never,
    /// A drop-in file of `nfs.conf` or a file in `/usr/etc`, which are read from this
    /// version on.
    Since(Version),
}

/// Drop-in files of `nfs.conf`.
const FIRST_DROP_IN: Version = Version::new(2, 5, 3);
/// Files in `/usr/etc`.
const FIRST_USR_ETC: Version = Version::new(2, 7, 1);

/// One file of the device.
#[derive(Clone, Copy)]
pub struct SourceFile<'a> {
    pub(crate) format: Format,
    pub(crate) name: &'a str,
    pub(crate) text: &'a [u8],
}

impl<'a> SourceFile<'a> {
    /// `/etc/exports` or a file of `/etc/exports.d/`.
    ///
    /// `name` is the path on the device. It serves only to find out whether the
    /// programs read a file with this name. An empty name is allowed.
    #[must_use]
    pub const fn exports(name: &'a str, text: &'a [u8]) -> Self {
        Self {
            format: Format::Exports,
            name,
            text,
        }
    }

    /// `nfs.conf`, one of its drop-in files, or a file that it includes. For `name`
    /// see [`exports`](Self::exports).
    #[must_use]
    pub const fn nfs_conf(name: &'a str, text: &'a [u8]) -> Self {
        Self {
            format: Format::Conf,
            name,
            text,
        }
    }

    pub(crate) fn reading(&self) -> Reading {
        let Some((path, name)) = self.name.rsplit_once('/') else {
            return Reading::Yes;
        };
        let directory = path.rsplit('/').next().unwrap_or(path);
        let is_in_usr = path == "/usr/etc" || path.starts_with("/usr/etc/");
        match (self.format, directory) {
            (Format::Exports, "exports.d") => {
                if name.ends_with(".exports") && !name.starts_with('.') {
                    Reading::Yes
                } else {
                    Reading::Never
                }
            }
            (Format::Conf, "nfs.conf.d") if !name.ends_with(".conf") => Reading::Never,
            (Format::Conf, _) if is_in_usr => Reading::Since(FIRST_USR_ETC),
            (Format::Conf, "nfs.conf.d") => Reading::Since(FIRST_DROP_IN),
            _ => Reading::Yes,
        }
    }
}

impl fmt::Debug for SourceFile<'_> {
    /// Prints the format and sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceFile")
            .field("format", &self.format)
            .field("name_len", &self.name.len())
            .field("text_len", &self.text.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(Version::new(2, 6, 3) < Version::new(2, 6, 10));
        assert!(Version::new(1, 3, 4) < Version::new(2, 1, 1));
        let first = Version::new(2, 6, 3);
        assert!(Setup::new().may_be_older(first));
        assert!(Setup::new()
            .with_version(Version::new(2, 6, 2))
            .may_be_older(first));
        assert!(!Setup::new().with_version(first).may_be_older(first));
    }

    #[test]
    fn names() {
        for (name, expected) in [
            ("", Reading::Yes),
            ("/etc/exports", Reading::Yes),
            ("/etc/exports.d/data.exports", Reading::Yes),
            ("exports.d/data.exports", Reading::Yes),
            ("/etc/exports.d/data.exports.old", Reading::Never),
            ("/etc/exports.d/.data.exports", Reading::Never),
        ] {
            assert_eq!(SourceFile::exports(name, b"").reading(), expected, "{name}");
        }
        for (name, expected) in [
            ("/etc/nfs.conf", Reading::Yes),
            ("/etc/nfs.conf.d/local.conf", Reading::Since(FIRST_DROP_IN)),
            ("/etc/nfs.conf.d/local.conf~", Reading::Never),
            ("/usr/etc/nfs.conf", Reading::Since(FIRST_USR_ETC)),
            ("/usr/etc/nfs.conf.d/local.conf", Reading::Since(FIRST_USR_ETC)),
            ("/usr/etc/nfs.conf.d/local", Reading::Never),
        ] {
            assert_eq!(SourceFile::nfs_conf(name, b"").reading(), expected, "{name}");
        }
    }

    #[test]
    fn debug_prints_no_text() {
        let file = SourceFile::exports("private", b"text");
        assert_eq!(
            std::format!("{file:?}"),
            "SourceFile { format: Exports, name_len: 7, text_len: 4 }"
        );
        let setup = Setup::new().with_file_system_roots(&["/private"]);
        assert_eq!(std::format!("{setup:?}"), "Setup { version: None, roots: 1 }");
    }
}
