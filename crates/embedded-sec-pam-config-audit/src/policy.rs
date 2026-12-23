//! What the caller knows and the texts do not say.

use core::fmt;

/// A text and its place on the device.
#[derive(Clone, Copy)]
pub struct File<'a> {
    path: &'a str,
    text: &'a [u8],
}

impl<'a> File<'a> {
    /// Names a text. `path` is the full path on the device, such as
    /// `/etc/pam.d/login`. The directory and the name decide what the text means.
    #[must_use]
    pub const fn new(path: &'a str, text: &'a [u8]) -> Self {
        Self { path, text }
    }

    pub(crate) const fn path(&self) -> &'a [u8] {
        self.path.as_bytes()
    }

    pub(crate) const fn text(&self) -> &'a [u8] {
        self.text
    }
}

impl fmt::Debug for File<'_> {
    /// Prints the size only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// A version of Linux-PAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
}

impl Version {
    /// For example `Version::new(1, 7, 4)`. Use 0 for a number that is missing.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// Facts about the device.
#[derive(Debug, Clone, Copy, Default)]
pub struct Policy {
    version: Option<Version>,
    has_all_files: bool,
}

impl Policy {
    /// Nothing is known. Every version is possible, and files may be missing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: None,
            has_all_files: false,
        }
    }

    /// States the version of Linux-PAM on the device. Without it, each rule is judged
    /// for the version in which it is worst.
    #[must_use]
    pub const fn with_version(mut self, version: Version) -> Self {
        self.version = Some(version);
        self
    }

    /// States that the texts are all PAM service files of the device. A file that is
    /// included but not among them does not exist then, and the line always fails.
    #[must_use]
    pub const fn with_all_files(mut self) -> Self {
        self.has_all_files = true;
        self
    }

    pub(crate) const fn has_all_files(&self) -> bool {
        self.has_all_files
    }

    /// Whether the version on the device can be older than this one.
    pub(crate) fn may_be_before(&self, version: Version) -> bool {
        self.version.map_or(true, |own| own < version)
    }

    /// Whether the version on the device can be this one or a newer one.
    pub(crate) fn may_be_since(&self, version: Version) -> bool {
        self.version.map_or(true, |own| own >= version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn versions() {
        let limit = Version::new(1, 4, 0);
        let unknown = Policy::new();
        assert!(unknown.may_be_before(limit) && unknown.may_be_since(limit));
        let old = unknown.with_version(Version::new(1, 3, 1));
        assert!(old.may_be_before(limit) && !old.may_be_since(limit));
        let same = unknown.with_version(limit);
        assert!(!same.may_be_before(limit) && same.may_be_since(limit));
        let new = unknown.with_version(Version::new(2, 0, 0));
        assert!(!new.may_be_before(limit) && new.may_be_since(limit));
        assert!(!new.has_all_files() && new.with_all_files().has_all_files());
    }

    #[test]
    fn debug_has_no_text() {
        let file = File::new("/etc/pam.d/private-name", b"private text");
        assert_eq!(format!("{file:?}"), "File { bytes: 12, .. }");
    }
}
