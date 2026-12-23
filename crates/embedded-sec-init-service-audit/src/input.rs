//! What the caller supplies.

use core::fmt;

/// Largest file that is evaluated, in bytes.
pub const MAX_FILE_LEN: usize = 65_536;

/// Largest number of lines per file that is evaluated.
pub const MAX_LINES: usize = 512;

/// Longest line that is evaluated, in bytes. In `inetd.conf` this applies to an
/// entry together with its continuation lines.
pub const MAX_LINE_LEN: usize = 1024;

/// One of the two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InitFile {
    /// `/etc/inittab`
    Inittab,
    /// `/etc/inetd.conf`
    InetdConf,
}

impl fmt::Display for InitFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inittab => "inittab",
            Self::InetdConf => "inetd.conf",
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
    /// The image does not have this file. For `inittab` this is a finding:
    /// BusyBox init then uses its built-in defaults.
    Absent,
    /// The caller does not know the content. A finding says that nothing was
    /// checked.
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

/// The two files of one image.
#[derive(Debug, Clone, Copy)]
pub struct InitFiles<'a> {
    /// `/etc/inittab`
    pub inittab: FileInput<'a>,
    /// `/etc/inetd.conf`
    pub inetd_conf: FileInput<'a>,
}

impl<'a> InitFiles<'a> {
    /// Creates the set of files.
    #[must_use]
    pub const fn new(inittab: FileInput<'a>, inetd_conf: FileInput<'a>) -> Self {
        Self {
            inittab,
            inetd_conf,
        }
    }
}

/// What the image is for. The files do not say so.
///
/// Only findings about access at the console depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImagePurpose {
    /// The image goes to users or customers.
    Release,
    /// The image stays with the developers. Access at the console is normal and
    /// reported as [`Severity::Info`](crate::Severity::Info).
    Development,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_prints_only_the_length() {
        let files = InitFiles::new(FileInput::Supplied(b"secret"), FileInput::Absent);
        assert_eq!(
            format!("{files:?}"),
            "InitFiles { inittab: Supplied(<6 bytes>), inetd_conf: Absent }"
        );
        assert_eq!(format!("{:?}", FileInput::NotSupplied), "NotSupplied");
    }
}
