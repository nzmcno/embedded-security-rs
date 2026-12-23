//! Paths of shares: escapes, comparison, and what a directory is usually for.

/// The bytes of a path, with `\` and three octal digits replaced.
#[derive(Clone)]
pub(crate) struct Decoded<'a> {
    rest: &'a [u8],
}

impl<'a> Decoded<'a> {
    pub(crate) const fn new(path: &'a [u8]) -> Self {
        Self { rest: path }
    }
}

/// The value of three octal digits, if it fits into a byte.
fn octal(digits: &[u8]) -> Option<u8> {
    let [high @ b'0'..=b'3', middle @ b'0'..=b'7', low @ b'0'..=b'7', ..] = digits else {
        return None;
    };
    Some(((high & 3) << 6) | ((middle & 7) << 3) | (low & 7))
}

impl Iterator for Decoded<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (first, rest) = self.rest.split_first()?;
        if *first == b'\\' {
            if let Some(byte) = octal(rest) {
                self.rest = rest.get(3..).unwrap_or_default();
                return Some(byte);
            }
        }
        self.rest = rest;
        Some(*first)
    }
}

/// Whether a backslash stands without three octal digits.
pub(crate) fn has_bad_escape(path: &[u8]) -> bool {
    path.iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'\\')
        .any(|(index, _)| octal(path.get(index.saturating_add(1)..).unwrap_or_default()).is_none())
}

/// Bytes of a path in one form: every part begins with `/`; double and final slashes
/// and parts that are `.` are left out. The root is empty.
#[derive(Clone)]
struct Normal<I> {
    rest: I,
    in_part: bool,
}

impl<I: Iterator<Item = u8> + Clone> Normal<I> {
    const fn new(path: I) -> Self {
        Self {
            rest: path,
            in_part: false,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.rest.clone().next()
    }
}

impl<I: Iterator<Item = u8> + Clone> Iterator for Normal<I> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        if self.in_part {
            match self.rest.next() {
                Some(b'/') => self.in_part = false,
                other => return other,
            }
        }
        loop {
            match self.peek()? {
                b'/' => {
                    self.rest.next();
                }
                b'.' => {
                    let mut ahead = self.rest.clone();
                    ahead.next();
                    if !matches!(ahead.next(), None | Some(b'/')) {
                        break;
                    }
                    self.rest.next();
                }
                _ => break,
            }
        }
        self.in_part = true;
        Some(b'/')
    }
}

/// How two directories lie to each other, by their names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    Same,
    /// The first one contains the second one.
    Above,
    Below,
    Apart,
}

pub(crate) fn relation(
    first: impl Iterator<Item = u8> + Clone,
    second: impl Iterator<Item = u8> + Clone,
) -> Relation {
    let mut first = Normal::new(first);
    let mut second = Normal::new(second);
    loop {
        match (first.next(), second.next()) {
            (None, None) => return Relation::Same,
            (None, Some(b'/')) => return Relation::Above,
            (Some(b'/'), None) => return Relation::Below,
            (Some(byte), Some(other)) if byte == other => {}
            _ => return Relation::Apart,
        }
    }
}

/// Whether a part of the path is `..`.
pub(crate) fn has_dots(path: impl Iterator<Item = u8>) -> bool {
    let mut length = 0_usize;
    let mut only_dots = true;
    for byte in path {
        if byte == b'/' {
            if only_dots && length == 2 {
                return true;
            }
            length = 0;
            only_dots = true;
        } else {
            length = length.saturating_add(1);
            only_dots = only_dots && byte == b'.';
        }
    }
    only_dots && length == 2
}

/// What a directory is usually for, from the one that gives away most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Purpose {
    /// Settings, passwords, keys, devices, state of services, containers.
    Control,
    Programs,
    /// Data of users or services.
    Data,
    /// Storage that comes and goes.
    Removable,
    Other,
}

/// The first entry that fits counts. `true` includes everything below.
const DIRECTORIES: [(&str, bool, Purpose); 57] = [
    ("/", false, Purpose::Control),
    ("/etc", true, Purpose::Control),
    ("/root", true, Purpose::Control),
    ("/boot", true, Purpose::Control),
    ("/efi", true, Purpose::Control),
    ("/dev", true, Purpose::Control),
    ("/proc", true, Purpose::Control),
    ("/sys", true, Purpose::Control),
    ("/overlay", true, Purpose::Control),
    ("/ostree", true, Purpose::Control),
    ("/sysroot", true, Purpose::Control),
    ("/run/media", true, Purpose::Removable),
    ("/run", true, Purpose::Control),
    ("/var/run", true, Purpose::Control),
    ("/var", false, Purpose::Control),
    ("/var/lib", false, Purpose::Control),
    // Containers and small systems. Who writes there becomes root sooner or later.
    ("/var/lib/containerd", true, Purpose::Control),
    ("/var/lib/containers", true, Purpose::Control),
    ("/var/lib/docker", true, Purpose::Control),
    ("/var/lib/incus", true, Purpose::Control),
    ("/var/lib/kubelet", true, Purpose::Control),
    ("/var/lib/lxc", true, Purpose::Control),
    ("/var/lib/lxd", true, Purpose::Control),
    ("/var/lib/machines", true, Purpose::Control),
    ("/var/lib/rancher", true, Purpose::Control),
    // Installed packages, with scripts that run as root; updates.
    ("/var/lib/dpkg", true, Purpose::Control),
    ("/var/lib/mender", true, Purpose::Control),
    ("/var/lib/opkg", true, Purpose::Control),
    ("/var/lib/rpm", true, Purpose::Control),
    // Keys, passwords and state of services.
    ("/var/lib/NetworkManager", true, Purpose::Control),
    ("/var/lib/bluetooth", true, Purpose::Control),
    ("/var/lib/connman", true, Purpose::Control),
    ("/var/lib/iwd", true, Purpose::Control),
    ("/var/lib/mysql", true, Purpose::Control),
    ("/var/lib/nfs", true, Purpose::Control),
    ("/var/lib/postgresql", true, Purpose::Control),
    ("/var/lib/private", true, Purpose::Control),
    ("/var/lib/samba", true, Purpose::Control),
    ("/var/lib/systemd", true, Purpose::Control),
    ("/var/lib/tailscale", true, Purpose::Control),
    ("/var/backups", true, Purpose::Control),
    ("/var/spool", false, Purpose::Control),
    ("/var/spool/at", true, Purpose::Control),
    ("/var/spool/cron", true, Purpose::Control),
    ("/var", true, Purpose::Data),
    ("/usr", true, Purpose::Programs),
    ("/bin", true, Purpose::Programs),
    ("/sbin", true, Purpose::Programs),
    ("/lib", true, Purpose::Programs),
    ("/lib32", true, Purpose::Programs),
    ("/lib64", true, Purpose::Programs),
    ("/opt", true, Purpose::Programs),
    ("/rom", true, Purpose::Programs),
    (HOME, false, Purpose::Data),
    ("/tmp", false, Purpose::Data),
    ("/mnt", true, Purpose::Removable),
    ("/media", true, Purpose::Removable),
];
const HOME: &str = "/home";

/// Directories with keys that open other doors, wherever they lie.
const KEYS: [&str; 2] = [".ssh", ".gnupg"];

pub(crate) fn purpose(path: impl Iterator<Item = u8> + Clone) -> Purpose {
    if KEYS.iter().any(|name| has_part(path.clone(), name)) {
        return Purpose::Control;
    }
    if is_home_of_a_user(path.clone()) {
        return Purpose::Data;
    }
    DIRECTORIES
        .iter()
        .find(|(name, with_all_below, _)| match relation(name.bytes(), path.clone()) {
            Relation::Same => true,
            Relation::Above => *with_all_below,
            _ => false,
        })
        .map_or(Purpose::Other, |(_, _, purpose)| *purpose)
}

/// `/home/` and one more part. What lies deeper is usually shared on purpose.
fn is_home_of_a_user(path: impl Iterator<Item = u8> + Clone) -> bool {
    relation(HOME.bytes(), path.clone()) == Relation::Above
        && Normal::new(path).filter(|byte| *byte == b'/').count() == 2
}

/// Whether a part of the path has this name.
fn has_part(path: impl Iterator<Item = u8> + Clone, name: &str) -> bool {
    let mut rest = Normal::new(path);
    while let Some(byte) = rest.next() {
        // Every part begins with `/`.
        if byte == b'/' {
            let mut part = rest.clone();
            if name.bytes().all(|expected| part.next() == Some(expected))
                && matches!(part.next(), None | Some(b'/'))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn escapes() {
        let decoded = |path: &str| Decoded::new(path.as_bytes()).collect::<Vec<u8>>();
        assert_eq!(decoded("/a\\040b"), b"/a b");
        assert_eq!(decoded("/\\145tc"), b"/etc");
        assert_eq!(decoded("\\377\\000"), b"\xFF\x00");
        assert_eq!(decoded("/a\\400"), b"/a\\400");
        assert_eq!(decoded("/a\\04"), b"/a\\04");
        assert_eq!(decoded("\\"), b"\\");
        assert!(!has_bad_escape(b"/a\\040b"));
        assert!(!has_bad_escape(b"/a"));
        for path in ["/a\\ b", "/a\\04", "/a\\400", "/a\\", "\\\\040"] {
            assert!(has_bad_escape(path.as_bytes()), "{path}");
        }
    }

    #[test]
    fn one_form() {
        let normal = |path: &'static str| Normal::new(path.bytes()).collect::<Vec<u8>>();
        for (path, expected) in [
            ("/", ""),
            ("//", ""),
            ("", ""),
            ("/.", ""),
            ("/srv", "/srv"),
            ("//srv///data//", "/srv/data"),
            ("/./srv/./data/.", "/srv/data"),
            ("/srv/.data", "/srv/.data"),
            ("/srv/..", "/srv/.."),
            ("srv", "/srv"),
        ] {
            assert_eq!(normal(path), expected.as_bytes(), "{path}");
        }
    }

    #[test]
    fn relations() {
        for (first, second, expected) in [
            ("/srv", "/srv/", Relation::Same),
            ("/", "/", Relation::Same),
            ("/", "/srv", Relation::Above),
            ("/srv/a", "/", Relation::Below),
            ("/srv", "/srv/a", Relation::Above),
            ("/srv/a/b", "/srv", Relation::Below),
            ("/srv", "/srvx", Relation::Apart),
            ("/srvx", "/srv", Relation::Apart),
            ("/srv/a", "/srv/b", Relation::Apart),
        ] {
            assert_eq!(
                relation(first.bytes(), second.bytes()),
                expected,
                "{first} {second}"
            );
        }
    }

    #[test]
    fn parts_with_two_dots() {
        for path in ["/srv/../etc", "..", "/..", "/srv/.."] {
            assert!(has_dots(path.bytes()), "{path}");
        }
        for path in ["/srv/...", "/srv/..a", "/srv/a..", "/", "", "/./."] {
            assert!(!has_dots(path.bytes()), "{path}");
        }
    }

    #[test]
    fn purposes() {
        for (path, expected) in [
            ("/", Purpose::Control),
            ("/etc", Purpose::Control),
            ("//etc/./ssl/", Purpose::Control),
            ("/etcetera", Purpose::Other),
            ("/run/media/usb0", Purpose::Removable),
            ("/run/x", Purpose::Control),
            ("/var", Purpose::Control),
            ("/var/lib", Purpose::Control),
            ("/var/lib/images", Purpose::Data),
            ("/var/spool/cron/crontabs", Purpose::Control),
            ("/usr/share/doc", Purpose::Programs),
            ("/var/lib/docker/volumes/x", Purpose::Control),
            ("/var/lib/dockerx", Purpose::Data),
            ("/var/lib/nfs", Purpose::Control),
            ("/var/lib/nfsroot", Purpose::Data),
            ("/var/backups", Purpose::Control),
            ("/home", Purpose::Data),
            ("/home/user", Purpose::Data),
            ("/home//user/.", Purpose::Data),
            ("/home/user/music", Purpose::Other),
            ("/home/user/.ssh", Purpose::Control),
            ("/srv/a/.gnupg/x", Purpose::Control),
            ("/srv/.sshx", Purpose::Other),
            ("/srv/x.ssh", Purpose::Other),
            ("/srv/.ss", Purpose::Other),
            ("/mnt/usb", Purpose::Removable),
            ("/srv/nfs", Purpose::Other),
        ] {
            assert_eq!(purpose(path.bytes()), expected, "{path}");
        }
    }
}
