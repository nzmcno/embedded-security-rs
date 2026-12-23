//! What the caller knows about the device.

use core::fmt;

/// A version of sudo, such as 1.9.17p2.
///
/// Distributions repair old versions without changing the number. This crate cannot
/// see that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    major: u8,
    minor: u8,
    patch: u8,
    level: u8,
}

impl Version {
    /// `Version::new(1, 9, 17, 2)` is 1.9.17p2. The last number is 0 if there is
    /// no `p`.
    #[must_use]
    pub const fn new(major: u8, minor: u8, patch: u8, level: u8) -> Self {
        Self {
            major,
            minor,
            patch,
            level,
        }
    }

    /// Reads a version such as `1.9.17p2` or `1.9.16`. Anything else, such as
    /// `1.9.17b1` or an addition of a distribution, gives `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let is_plain = |b: u8| b.is_ascii_digit() || matches!(b, b'.' | b'p');
        if !text.bytes().all(is_plain) {
            return None;
        }
        let (numbers, level) = match text.split_once('p') {
            Some((numbers, level)) => (numbers, level.parse().ok()?),
            None => (text, 0),
        };
        let mut parts = numbers.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = match parts.next() {
            Some(patch) => patch.parse().ok()?,
            None => 0,
        };
        match parts.next() {
            Some(_) => None,
            None => Some(Self::new(major, minor, patch, level)),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if self.level > 0 {
            write!(f, "p{}", self.level)?;
        }
        Ok(())
    }
}

/// The program that reads the sudoers file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Program {
    /// Not known. Judged like the worst version of sudo, for every finding.
    Unknown,
    /// The original sudo. `sudo -V` prints the version.
    Sudo(Version),
    /// sudo-rs. This crate knows version 0.2.16.
    SudoRs,
}

impl Program {
    /// Whether it may be a sudo older than this one.
    pub(crate) fn may_be_before(self, version: Version) -> bool {
        match self {
            Self::Unknown => true,
            Self::Sudo(own) => own < version,
            Self::SudoRs => false,
        }
    }

    /// Whether it may be one of these versions of sudo, both ends included.
    pub(crate) fn may_be_within(self, first: Version, last: Version) -> bool {
        match self {
            Self::Unknown => true,
            Self::Sudo(own) => first <= own && own <= last,
            Self::SudoRs => false,
        }
    }

    /// Whether it may not understand something that sudo has `since` this version.
    pub(crate) fn may_lack(self, since: Option<Version>, is_in_sudo_rs: bool) -> bool {
        match self {
            Self::SudoRs => !is_in_sudo_rs,
            Self::Unknown | Self::Sudo(_) => since.is_some_and(|since| self.may_be_before(since)),
        }
    }
}

/// What the text does not say.
///
/// `Debug` prints numbers of names, not the names.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub(crate) program: Program,
    pub(crate) administrators: &'a [&'a str],
    pub(crate) shared_groups: &'a [&'a str],
    pub(crate) has_all_files: bool,
}

impl<'a> Policy<'a> {
    /// A policy without further knowledge. For `doas.conf`, the program does not
    /// matter.
    #[must_use]
    pub const fn new(program: Program) -> Self {
        Self {
            program,
            administrators: &[],
            shared_groups: &[],
            has_all_files: false,
        }
    }

    /// Users and groups that are meant to have full rights with their password.
    /// Groups begin with `%`, also for `doas.conf`. Rights without a password stay a
    /// High finding.
    #[must_use]
    pub const fn with_administrators(mut self, names: &'a [&'a str]) -> Self {
        self.administrators = names;
        self
    }

    /// Groups that all or most users are in, without `%`. `users` and `everyone`
    /// always count as such.
    #[must_use]
    pub const fn with_shared_groups(mut self, names: &'a [&'a str]) -> Self {
        self.shared_groups = names;
        self
    }

    /// The texts include every file that sudo reads.
    #[must_use]
    pub const fn with_all_files(mut self) -> Self {
        self.has_all_files = true;
        self
    }
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("program", &self.program)
            .field("administrators", &self.administrators.len())
            .field("shared_groups", &self.shared_groups.len())
            .field("has_all_files", &self.has_all_files)
            .finish()
    }
}

/// The text of one file.
///
/// `Debug` prints the number of bytes, not the name or the text.
#[derive(Clone, Copy)]
pub struct File<'a> {
    pub(crate) name: &'a str,
    pub(crate) text: &'a [u8],
}

impl<'a> File<'a> {
    /// `name` is the full path on the device, such as `/etc/sudoers.d/web`. Includes
    /// find the text by it, and sudo skips some names in a directory.
    #[must_use]
    pub const fn new(name: &'a str, text: &'a [u8]) -> Self {
        Self { name, text }
    }
}

impl fmt::Debug for File<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    #[test]
    fn versions() {
        let version = Version::new(1, 9, 17, 2);
        assert_eq!(Version::parse("1.9.17p2"), Some(version));
        assert_eq!(version.to_string(), "1.9.17p2");
        assert_eq!(Version::parse("1.9"), Some(Version::new(1, 9, 0, 0)));
        assert_eq!(Version::new(1, 9, 0, 0).to_string(), "1.9.0");
        for text in ["", "1", "1.9.17b1", "1.9.17p", "1.9.1.7", "1.999.1", "+1.9.1", "1.9.5p2-3"] {
            assert_eq!(Version::parse(text), None, "{text}");
        }
        assert!(Version::new(1, 8, 31, 2) < Version::new(1, 9, 0, 0));
        assert!(Version::new(1, 9, 17, 0) < Version::new(1, 9, 17, 1));
    }

    #[test]
    fn unknown_is_every_version_of_sudo() {
        let old = Version::new(1, 8, 28, 0);
        assert!(Program::Unknown.may_be_before(old) && Program::Unknown.may_be_within(old, old));
        assert!(Program::Sudo(old).may_be_within(old, old));
        assert!(!Program::Sudo(old).may_be_before(old));
        assert!(!Program::SudoRs.may_be_before(old) && !Program::SudoRs.may_be_within(old, old));
        assert!(Program::Unknown.may_lack(Some(old), true));
        assert!(!Program::Unknown.may_lack(None, false) && Program::SudoRs.may_lack(None, false));
        assert!(!Program::Sudo(old).may_lack(Some(old), false));
    }

    #[test]
    fn debug_shows_no_names() {
        let policy = Policy::new(Program::SudoRs)
            .with_administrators(&["alice"])
            .with_shared_groups(&["staff"]);
        assert_eq!(
            format!("{policy:?}"),
            "Policy { program: SudoRs, administrators: 1, shared_groups: 1, \
             has_all_files: false }"
        );
        assert_eq!(format!("{:?}", File::new("/etc/x", b"abc")), "File { bytes: 3, .. }");
    }
}
