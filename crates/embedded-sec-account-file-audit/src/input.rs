//! What the caller supplies.

use core::fmt;

/// Largest file that is evaluated, in bytes.
pub const MAX_FILE_LEN: usize = 65_536;

/// Largest number of lines per file that is evaluated.
pub const MAX_LINES: usize = 512;

/// One of the three files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountFile {
    /// `/etc/passwd`
    Passwd,
    /// `/etc/shadow`
    Shadow,
    /// `/etc/group`
    Group,
}

impl fmt::Display for AccountFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Passwd => "passwd",
            Self::Shadow => "shadow",
            Self::Group => "group",
        })
    }
}

/// Content of a file, or the reason why there is none.
///
/// `Debug` prints the length, never the content.
#[derive(Clone, Copy)]
pub enum FileInput<'a> {
    /// The complete content of the file.
    Supplied(&'a [u8]),
    /// The image does not have this file.
    Absent,
    /// The caller does not know the content. Checks that need it are left out,
    /// and a finding says so.
    NotSupplied,
}

impl fmt::Debug for FileInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Supplied(bytes) => write!(f, "Supplied(<{} bytes>)", bytes.len()),
            Self::Absent => f.write_str("Absent"),
            Self::NotSupplied => f.write_str("NotSupplied"),
        }
    }
}

/// The three files of one image.
#[derive(Debug, Clone, Copy)]
pub struct AccountFiles<'a> {
    /// `/etc/passwd`
    pub passwd: FileInput<'a>,
    /// `/etc/shadow`
    pub shadow: FileInput<'a>,
    /// `/etc/group`
    pub group: FileInput<'a>,
}

impl<'a> AccountFiles<'a> {
    /// Creates the set of files.
    #[must_use]
    pub const fn new(passwd: FileInput<'a>, shadow: FileInput<'a>, group: FileInput<'a>) -> Self {
        Self {
            passwd,
            shadow,
            group,
        }
    }
}

/// Where the files come from. The files do not say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileOrigin {
    /// An image that is installed on many devices. A password in it is the same
    /// on all of them.
    ReleasedImage,
    /// One device in use, whose owner may have set the passwords.
    SingleDevice,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_prints_only_the_length() {
        let files = AccountFiles::new(
            FileInput::Supplied(b"root:x"),
            FileInput::Absent,
            FileInput::NotSupplied,
        );
        assert_eq!(
            format!("{files:?}"),
            "AccountFiles { passwd: Supplied(<6 bytes>), shadow: Absent, group: NotSupplied }"
        );
    }
}
