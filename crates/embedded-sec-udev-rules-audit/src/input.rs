//! What the caller supplies, and the order in which udev reads it.

use core::fmt;

/// Most files of one audit.
pub const MAX_FILES: usize = 128;

/// Largest file that is evaluated, in bytes.
pub const MAX_FILE_LEN: usize = 262_144;

/// A rules file.
///
/// `Debug` prints sizes, never the content or the name.
#[derive(Clone, Copy)]
pub struct RulesFile<'a> {
    /// Path or file name, such as `/etc/udev/rules.d/50-usb.rules`. The path may begin
    /// with the root directory of an image. The directory decides which of two files
    /// with the same name counts.
    pub name: &'a str,
    /// Complete content. For a link to `/dev/null`, supply an empty text.
    pub text: &'a [u8],
}

impl<'a> RulesFile<'a> {
    /// Creates a file.
    #[must_use]
    pub const fn new(name: &'a str, text: &'a [u8]) -> Self {
        Self { name, text }
    }

    /// Whether udev reads a file of this name.
    pub(crate) fn is_read(&self) -> bool {
        self.name.ends_with(".rules")
    }

    /// The name without directories.
    pub(crate) fn base(&self) -> &'a str {
        self.name.rsplit('/').next().unwrap_or_default()
    }

    /// The rank of the directory; 0 is the highest. [`UNKNOWN`] if it is none of udev.
    pub(crate) fn rank(&self) -> u8 {
        const DIRECTORIES: [(&str, u8); 5] = [
            ("etc/udev/rules.d", 0),
            ("run/udev/rules.d", 1),
            // Precedes the shorter names, which are ends of it.
            ("usr/local/lib/udev/rules.d", 2),
            ("usr/lib/udev/rules.d", 3),
            ("lib/udev/rules.d", 3),
        ];
        let directory = self.name.rsplit_once('/').map_or("", |(front, _)| front);
        let is_end = |end: &str| {
            directory
                .strip_suffix(end)
                .is_some_and(|front| front.is_empty() || front.ends_with('/'))
        };
        DIRECTORIES
            .iter()
            .find(|(end, _)| is_end(end))
            .map_or(UNKNOWN, |(_, rank)| *rank)
    }
}

pub(crate) const UNKNOWN: u8 = 4;

impl fmt::Debug for RulesFile<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RulesFile {{ name: <{} bytes>, text: <{} bytes> }}",
            self.name.len(),
            self.text.len()
        )
    }
}

/// The position of the file that udev reads behind `previous`. Files with the same
/// name follow each other, the one that counts first.
pub(crate) fn next_file(files: &[RulesFile<'_>], previous: Option<usize>) -> Option<usize> {
    let key = |index: usize| {
        files
            .get(index)
            .map(|file| (file.base(), file.rank(), index))
    };
    let previous = previous.and_then(key);
    (0..files.len())
        .filter_map(key)
        .filter(|key| previous.map_or(true, |previous| *key > previous))
        .min()
        .map(|(_, _, index)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    #[test]
    fn debug_prints_only_sizes() {
        let file = RulesFile::new("secret.rules", b"more");
        assert_eq!(
            format!("{file:?}"),
            "RulesFile { name: <12 bytes>, text: <4 bytes> }"
        );
    }

    #[test]
    fn ranks() {
        for (name, rank) in [
            ("/etc/udev/rules.d/a.rules", 0),
            ("etc/udev/rules.d/a.rules", 0),
            ("/mnt/image/run/udev/rules.d/a.rules", 1),
            ("/usr/local/lib/udev/rules.d/a.rules", 2),
            ("/usr/lib/udev/rules.d/a.rules", 3),
            ("/lib/udev/rules.d/a.rules", 3),
            ("/srv/myetc/udev/rules.d/a.rules", UNKNOWN),
            ("/etc/udev/a.rules", UNKNOWN),
            ("a.rules", UNKNOWN),
        ] {
            assert_eq!(RulesFile::new(name, b"").rank(), rank, "{name}");
        }
    }

    #[test]
    fn order() {
        let files = [
            RulesFile::new("/usr/lib/udev/rules.d/50-b.rules", b""),
            RulesFile::new("90-c.rules", b""),
            RulesFile::new("/etc/udev/rules.d/50-b.rules", b""),
            RulesFile::new("/usr/lib/udev/rules.d/10-a.rules", b""),
            RulesFile::new("90-c.rules", b""),
        ];
        let mut found = Vec::new();
        let mut previous = None;
        while let Some(index) = next_file(&files, previous) {
            found.push(index);
            previous = Some(index);
        }
        assert_eq!(found, [3, 2, 0, 1, 4]);
    }
}
