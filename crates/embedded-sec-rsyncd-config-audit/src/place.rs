//! What the paths of modules and files mean.

use crate::text::{Split, Text};

/// What a path is known for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Place {
    Root,
    /// Settings, keys, homes, devices, logs.
    Private,
    /// Programs and libraries.
    Programs,
    /// Everybody on the device can write there.
    Open,
    Ordinary,
}

/// Folders where everybody can write on most systems.
const OPEN: &[&[&str]] = &[
    &["tmp"],
    &["var", "tmp"],
    &["dev", "shm"],
    &["run", "shm"],
    &["run", "lock"],
    &["var", "lock"],
];

/// Folders that are private with all that is below them.
const PRIVATE: &[&[&str]] = &[
    &["etc"],
    &["root"],
    &["dev"],
    &["proc"],
    &["sys"],
    &["boot"],
    &["overlay"],
    &["nvram"],
    &["usr", "local", "etc"],
    &["var", "log"],
    &["var", "backups"],
];

/// Folders that are private themselves. Folders below them may be ordinary.
const PRIVATE_TOP: &[&[&str]] = &[&["home"], &["var"], &["var", "lib"], &["Users"]];

const PROGRAMS: &[&[&str]] = &[
    &["bin"],
    &["sbin"],
    &["lib"],
    &["lib64"],
    &["usr", "bin"],
    &["usr", "sbin"],
    &["usr", "lib"],
    &["usr", "libexec"],
    &["usr", "local", "bin"],
    &["usr", "local", "sbin"],
];

/// Names of folders with keys, wherever they are.
const KEYS: [&str; 4] = [".ssh", ".gnupg", ".aws", ".kube"];

impl Place {
    pub(crate) fn of(path: Text<'_>) -> Self {
        let depth = parts(path).count();
        let is_below = |folders: &[&[&str]]| folders.iter().any(|folder| starts_with(path, folder));
        let is_one = |folders: &[&[&str]]| {
            folders
                .iter()
                .any(|folder| folder.len() == depth && starts_with(path, folder))
        };
        let is_a_home =
            depth == 2 && (starts_with(path, &["home"]) || starts_with(path, &["Users"]));
        if depth == 0 {
            Self::Root
        } else if parts(path).any(|part| KEYS.iter().any(|name| part.is(name))) {
            Self::Private
        } else if is_below(OPEN) {
            Self::Open
        } else if is_below(PRIVATE) || is_one(PRIVATE_TOP) || is_a_home {
            Self::Private
        } else if is_below(PROGRAMS) || is_one(&[&["usr"], &["usr", "local"]]) {
            Self::Programs
        } else {
            Self::Ordinary
        }
    }
}

/// The names in a path, without `.`.
fn parts(path: Text<'_>) -> impl Iterator<Item = Text<'_>> {
    path.words(Split::Slashes).filter(|part| !part.is("."))
}

fn starts_with(path: Text<'_>, folder: &[&str]) -> bool {
    let mut parts = parts(path);
    folder
        .iter()
        .all(|name| parts.next().is_some_and(|part| part.is(name)))
}

/// Whether a path is a folder or lies below it. A name with a variable in the
/// folder can be any name.
pub(crate) fn is_below(path: Text<'_>, folder: Text<'_>) -> bool {
    let mut names = parts(path);
    parts(folder).all(|name| {
        names
            .next()
            .is_some_and(|part| part.same(name) || name.has_variable())
    })
}

/// Whether the path starts at the root and never goes up.
pub(crate) fn is_clear(path: Text<'_>) -> bool {
    path.first() == Some(b'/') && !path.words(Split::Slashes).any(|part| part.is(".."))
}

/// Whether the path is split by `/./` into a chroot and a folder inside of it.
pub(crate) fn is_split(path: Text<'_>) -> bool {
    let mut words = path.words(Split::Slashes);
    words.any(|part| part.is(".")) && words.any(|part| !part.is("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn places() {
        for (path, expected) in [
            ("/", Place::Root),
            ("//./", Place::Root),
            ("/etc", Place::Private),
            ("/etc/config", Place::Private),
            ("/etcetera", Place::Ordinary),
            ("/home", Place::Private),
            ("/home/ann", Place::Private),
            ("/home/ann/pub", Place::Ordinary),
            ("/home/ann/.ssh", Place::Private),
            ("/tmp/.ssh", Place::Private),
            ("/var", Place::Private),
            ("/var/lib", Place::Private),
            ("/var/lib/mirror", Place::Ordinary),
            ("/var/log/x", Place::Private),
            ("/dev/sda", Place::Private),
            ("/dev/shm/x", Place::Open),
            ("/tmp", Place::Open),
            ("/usr", Place::Programs),
            ("/usr/local/bin", Place::Programs),
            ("/usr/share/x", Place::Ordinary),
            ("/srv/./mirror", Place::Ordinary),
            ("/./etc", Place::Private),
        ] {
            assert_eq!(Place::of(text(path)), expected, "{path}");
        }
    }

    #[test]
    fn folders() {
        assert!(is_below(text("/srv/a/b"), text("/srv//a/")));
        assert!(is_below(text("/srv/a"), text("/srv/./a")));
        assert!(is_below(text("/etc/x"), text("/")));
        assert!(!is_below(text("/srv/ab"), text("/srv/a")));
        assert!(!is_below(text("/srv"), text("/srv/a")));
        assert!(is_below(text("/home/ann/s"), text("/home/%RSYNC_USER_NAME%")));
        assert!(!is_below(text("/srv/ann/s"), text("/home/%RSYNC_USER_NAME%")));
    }

    #[test]
    fn forms() {
        assert!(is_clear(text("/srv/a..b")));
        assert!(!is_clear(text("/srv/../etc")));
        assert!(!is_clear(text("srv")));
        assert!(is_split(text("/srv/./a")));
        assert!(!is_split(text("/srv/./")));
        assert!(!is_split(text("/srv/a")));
    }
}
