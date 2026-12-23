//! What the caller supplies.

use core::fmt;

/// The kind of bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bus {
    /// Users with different rights share this bus. State this also if you do not
    /// know the kind, or for a bus of your own with several users.
    System,
    /// All programs belong to one user and may trust each other.
    Session,
}

/// One configuration file.
#[derive(Clone, Copy)]
pub struct ConfigFile<'a> {
    pub(crate) name: &'a str,
    pub(crate) text: &'a [u8],
}

impl<'a> ConfigFile<'a> {
    /// `name` is the path on the device, for example
    /// `/etc/dbus-1/system.d/com.example.Updater.conf`. It serves only to find out
    /// which included files were supplied, and which files are in one directory, since
    /// those have no order. An empty name is allowed.
    #[must_use]
    pub const fn new(name: &'a str, text: &'a [u8]) -> Self {
        Self { name, text }
    }

    /// The directory of the file. `None` if the name does not have one.
    pub(crate) fn directory(&self) -> Option<&'a str> {
        self.name.rsplit_once('/').map(|(directory, _)| directory)
    }

    /// Whether an include with this path means this file.
    pub(crate) fn is_included_by(&self, path: &str, is_directory: bool) -> bool {
        let name = if is_directory {
            let Some(directory) = self.directory() else {
                return false;
            };
            directory
        } else {
            self.name
        };
        let path = path.strip_prefix("./").unwrap_or(path);
        let path = if is_directory {
            path.trim_end_matches('/')
        } else {
            path
        };
        if path.is_empty() {
            return false;
        }
        // The path can be relative to the directory of the file that has the include.
        name == path
            || (!path.starts_with('/')
                && name
                    .strip_suffix(path)
                    .is_some_and(|start| start.ends_with('/')))
    }
}

impl fmt::Debug for ConfigFile<'_> {
    /// Prints sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigFile")
            .field("name_len", &self.name.len())
            .field("text_len", &self.text.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn includes() {
        let file = ConfigFile::new("/usr/share/dbus-1/system.d/a.conf", b"");
        for (path, is_directory, expected) in [
            ("/usr/share/dbus-1/system.d", true, true),
            ("/usr/share/dbus-1/system.d/", true, true),
            ("system.d", true, true),
            ("./system.d", true, true),
            ("tem.d", true, false),
            ("/etc/dbus-1/system.d", true, false),
            ("/usr/share/dbus-1", true, false),
            ("", true, false),
            ("/", true, false),
            ("/usr/share/dbus-1/system.d/a.conf", false, true),
            ("system.d/a.conf", false, true),
            ("b.conf", false, false),
            ("system.d", false, false),
        ] {
            assert_eq!(file.is_included_by(path, is_directory), expected, "{path}");
        }
        assert!(!ConfigFile::new("", b"").is_included_by("", false));
        assert!(!ConfigFile::new("a.conf", b"").is_included_by("system.d", true));
        assert_eq!(file.directory(), Some("/usr/share/dbus-1/system.d"));
        assert_eq!(ConfigFile::new("a.conf", b"").directory(), None);
    }

    #[test]
    fn debug_prints_sizes_only() {
        let file = ConfigFile::new("private", b"text");
        assert_eq!(
            std::format!("{file:?}"),
            "ConfigFile { name_len: 7, text_len: 4 }"
        );
    }
}
