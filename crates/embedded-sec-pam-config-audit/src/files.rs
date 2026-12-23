//! The texts by their paths, the way Linux-PAM looks for them, and the budget for
//! reading them.

use crate::policy::File;
use crate::text::{is_utf16, split_path, Rules, Word};

/// Texts that are read. More are not judged.
pub(crate) const MAX_FILES: usize = 64;
/// Bytes of one text. A longer one is not judged.
const MAX_BYTES: usize = 65_536;
/// Bytes that all services together may read, with a surcharge for each text.
const BUDGET: usize = 8_388_608;
const SURCHARGE: usize = 64;

/// Set of texts by their index.
#[derive(Clone, Copy, Default)]
pub(crate) struct Set(u64);

impl Set {
    /// Indices of [`MAX_FILES`] and more are left out.
    pub(crate) fn insert(&mut self, index: usize) {
        self.0 |= bit(index);
    }

    pub(crate) fn contains(self, index: usize) -> bool {
        self.0 & bit(index) != 0
    }
}

fn bit(index: usize) -> u64 {
    u32::try_from(index)
        .ok()
        .and_then(|index| 1_u64.checked_shl(index))
        .unwrap_or(0)
}

/// Where a text lies, in the order in which Linux-PAM looks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Directory {
    Etc,
    UsrLib,
    Vendor,
    /// Not in a directory for services. It can still be included by its full path.
    Elsewhere,
}

/// The part of a text that can be judged.
fn readable(text: &[u8]) -> Option<&[u8]> {
    if text.len() > MAX_BYTES || is_utf16(text) {
        return None;
    }
    text.split(|byte| *byte == 0).next()
}

fn directory(path: &[u8]) -> Directory {
    let directory = split_path(path).0;
    let is = |name: &str| {
        directory
            .strip_suffix(name.as_bytes())
            .is_some_and(|rest| rest.is_empty() || rest.ends_with(b"/"))
    };
    if is("usr/lib/pam.d") {
        Directory::UsrLib
    } else if is("usr/etc/pam.d") {
        Directory::Vendor
    } else if is("etc/pam.d") || directory == b"pam.d" {
        Directory::Etc
    } else if is("pam.d") {
        Directory::Vendor
    } else {
        Directory::Elsewhere
    }
}

pub(crate) struct Files<'a> {
    files: &'a [File<'a>],
    texts: [Option<&'a [u8]>; MAX_FILES],
    /// There were more than [`MAX_FILES`].
    is_cut: bool,
    budget: usize,
}

impl<'a> Files<'a> {
    pub(crate) fn new(files: &'a [File<'a>]) -> Self {
        let mut texts = [None; MAX_FILES];
        for (slot, file) in texts.iter_mut().zip(files) {
            *slot = readable(file.text());
        }
        Self {
            files: files.get(..MAX_FILES).unwrap_or(files),
            texts,
            is_cut: files.len() > MAX_FILES,
            budget: BUDGET,
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.files.len()
    }

    fn path(&self, index: usize) -> &'a [u8] {
        self.files.get(index).map(File::path).unwrap_or_default()
    }

    /// The last part of the path.
    pub(crate) fn name(&self, index: usize) -> &'a [u8] {
        split_path(self.path(index)).1
    }

    pub(crate) fn directory(&self, index: usize) -> Directory {
        directory(self.path(index))
    }

    /// Whether this is `pam.conf`, with the name of the service in each line.
    pub(crate) fn is_conf(&self, index: usize) -> bool {
        self.name(index) == b"pam.conf" && self.directory(index) == Directory::Elsewhere
    }

    /// The text as it was given.
    pub(crate) fn whole_text(&self, index: usize) -> &'a [u8] {
        self.files.get(index).map(File::text).unwrap_or_default()
    }

    /// The text up to the first NUL byte, or `None` if it cannot be judged.
    pub(crate) fn text(&self, index: usize) -> Option<&'a [u8]> {
        self.texts.get(index).copied().flatten()
    }

    /// Whether a text could not be judged, so that it is missing in every search.
    pub(crate) fn has_unread(&self) -> bool {
        self.is_cut || (0..self.len()).any(|index| self.text(index).is_none())
    }

    /// The text that Linux-PAM takes for the name of a service.
    pub(crate) fn service(&self, name: &[u8]) -> Option<usize> {
        (0..self.len())
            .filter(|index| {
                self.name(*index) == name
                    && self.directory(*index) != Directory::Elsewhere
                    && self.text(*index).is_some()
            })
            .min_by_key(|index| self.directory(*index))
    }

    /// The text that an include names.
    pub(crate) fn included(&self, word: &Word<'_>) -> Option<usize> {
        let name = word.raw();
        if name.starts_with(b"/") {
            (0..self.len())
                .find(|index| self.path(*index) == name && self.text(*index).is_some())
        } else {
            self.service(name)
        }
    }

    /// Whether another text counts for the same name.
    pub(crate) fn is_overridden(&self, index: usize) -> bool {
        if self.is_conf(index) {
            return (0..index).any(|other| self.is_conf(other) && self.text(other).is_some());
        }
        self.directory(index) != Directory::Elsewhere
            && self
                .service(self.name(index))
                .is_some_and(|first| first != index)
    }

    /// Whether the text that counts instead lies in the same kind of directory. Then
    /// only the order in which the texts were given decides.
    pub(crate) fn is_overridden_in_doubt(&self, index: usize) -> bool {
        self.is_overridden(index)
            && (self.is_conf(index)
                || self
                    .service(self.name(index))
                    .is_some_and(|first| self.directory(first) == self.directory(index)))
    }

    /// Pays for one walk over a text and starts it. `None` if there is no text or the
    /// budget is used up.
    pub(crate) fn open(&mut self, index: usize) -> Option<Rules<'a>> {
        let text = self.text(index)?;
        let cost = text.len().saturating_add(SURCHARGE);
        self.budget = self.budget.checked_sub(cost)?;
        Some(Rules::new(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        for (path, expected) in [
            ("/etc/pam.d/login", Directory::Etc),
            ("/rootfs/etc/pam.d/login", Directory::Etc),
            ("pam.d/login", Directory::Etc),
            ("/usr/lib/pam.d/login", Directory::UsrLib),
            ("/usr/etc/pam.d/login", Directory::Vendor),
            ("/usr/share/pam/pam.d/login", Directory::Vendor),
            ("/etc/pam.conf", Directory::Elsewhere),
            ("/etc/spam.d/login", Directory::Elsewhere),
            ("/etc/security/login", Directory::Elsewhere),
            ("login", Directory::Elsewhere),
        ] {
            assert!(directory(path.as_bytes()) == expected, "{path}");
        }
    }

    #[test]
    fn which_text_counts() {
        let files = [
            File::new("/usr/lib/pam.d/login", b"a"),
            File::new("/etc/pam.d/login", b"b"),
            File::new("/etc/pam.d/login", b"c"),
            File::new("/etc/pam.conf", b"d"),
            File::new("/opt/login", b"e"),
            File::new("/usr/lib/pam.d/cron", b"\xFF\xFEa\0"),
        ];
        let files = Files::new(&files);
        assert_eq!(files.service(b"login"), Some(1));
        assert_eq!(files.service(b"Login"), None);
        // Not judged, so it cannot be followed.
        assert_eq!(files.service(b"cron"), None);
        for (index, is_overridden) in [(0, true), (1, false), (2, true), (3, false), (4, false)] {
            assert_eq!(files.is_overridden(index), is_overridden, "{index}");
            assert_eq!(files.is_overridden_in_doubt(index), index == 2, "{index}");
        }
        assert!(files.is_conf(3) && !files.is_conf(1));
        assert!(files.has_unread());
    }

    #[test]
    fn budget_ends() {
        let text = [b'a'; MAX_BYTES];
        let files = [File::new("/etc/pam.d/a", &text)];
        let mut files = Files::new(&files);
        // 8,388,608 / (65,536 + 64) is a bit more than 127.
        let opened = (0..200).filter(|_| files.open(0).is_some()).count();
        assert_eq!(opened, 127);
    }

    #[test]
    fn long_texts_are_not_judged() {
        let text = [b'a'; MAX_BYTES + 1];
        let files = [File::new("/etc/pam.d/a", &text)];
        assert!(Files::new(&files).text(0).is_none());
    }

    #[test]
    fn sets() {
        let mut set = Set::default();
        set.insert(0);
        set.insert(63);
        set.insert(64);
        assert!(set.contains(0) && set.contains(63));
        assert!(!set.contains(1) && !set.contains(64) && !set.contains(usize::MAX));
    }
}
