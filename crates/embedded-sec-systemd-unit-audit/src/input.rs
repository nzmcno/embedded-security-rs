//! What the caller supplies.

use core::fmt;

/// Most files of one unit, drop-in files included.
pub const MAX_FILES: usize = 32;

/// Largest file that is evaluated, in bytes.
pub const MAX_FILE_LEN: usize = 65_536;

/// Largest number of lines per file that is evaluated.
pub const MAX_LINES: usize = 2048;

/// Longest line that is evaluated, in bytes, together with the lines that
/// continue it.
pub const MAX_LINE_LEN: usize = 2048;

/// Type of a unit, which is the ending of its file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnitKind {
    /// `.service`
    Service,
    /// `.socket`
    Socket,
}

/// Whether something in the image starts the unit. The text of the unit does not
/// say so: links in `.wants` directories, other units, timers, sockets and
/// generators decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Activation {
    /// Something starts the unit, at boot or later.
    Started,
    /// Nothing in the image starts the unit. Findings about what the unit does are
    /// then at most [`Severity::Low`](crate::Severity::Low). For a service, look
    /// for a socket or timer of the same name first.
    NotStarted,
    /// Not known. The unit is judged as if it were started, and a finding says so.
    Unknown,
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

/// One unit with its drop-in files.
///
/// `Debug` prints sizes, never the content.
#[derive(Clone, Copy)]
pub struct Unit<'a> {
    /// Type of the unit.
    pub kind: UnitKind,
    /// Complete content of the unit file, followed by its drop-in files in the
    /// order in which systemd applies them. The position in this slice is the file
    /// index in findings.
    ///
    /// An empty first file means that the unit is masked, so do not supply an
    /// empty one for a file that you could not read.
    pub files: &'a [&'a [u8]],
    /// Whether something starts the unit.
    pub activation: Activation,
}

impl<'a> Unit<'a> {
    /// Creates a unit.
    #[must_use]
    pub const fn new(kind: UnitKind, files: &'a [&'a [u8]], activation: Activation) -> Self {
        Self {
            kind,
            files,
            activation,
        }
    }
}

impl fmt::Debug for Unit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self
            .files
            .iter()
            .fold(0usize, |sum, file| sum.saturating_add(file.len()));
        write!(
            f,
            "Unit {{ kind: {:?}, files: <{} files, {bytes} bytes>, activation: {:?} }}",
            self.kind,
            self.files.len(),
            self.activation
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn debug_prints_only_sizes() {
        let files: [&[u8]; 2] = [b"secret", b"more"];
        let unit = Unit::new(UnitKind::Socket, &files, Activation::Unknown);
        assert_eq!(
            format!("{unit:?}"),
            "Unit { kind: Socket, files: <2 files, 10 bytes>, activation: Unknown }"
        );
    }
}
