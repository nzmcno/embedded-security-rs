//! Which directories other users can usually write to.

use crate::input::Account;

/// What is known about a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Directory {
    /// `/`, below which a relative path can lead anywhere.
    Top,
    /// Usually only root or the account itself can write there.
    Safe,
    Writable,
    Unknown,
}

/// Directories in which ordinary users can usually write, or that are removable. The
/// same list as in `embedded-sec-sudoers-audit`. `/home` is handled on its own.
const WRITABLE: [&str; 15] = [
    "dev/mqueue",
    "dev/shm",
    "media",
    "run/lock",
    "run/media",
    "run/shm",
    "run/user",
    "tmp",
    "usr/tmp",
    "var/lock",
    "var/run/lock",
    "var/run/media",
    "var/run/shm",
    "var/run/user",
    "var/tmp",
];

/// Beginnings of names below `/mnt` that usually stand for a stick or a card.
const REMOVABLE: [&[u8]; 4] = [b"mmcblk", b"removable", b"sd", b"usb"];

/// Parts of a path that are kept.
const DEPTH: usize = 3;

/// The first parts of a path without `.`, `..` and double slashes, and the number of
/// all. A path without a slash at the start counts from `/`.
fn resolve(path: &[u8]) -> ([&[u8]; DEPTH], usize) {
    let mut parts: [&[u8]; DEPTH] = [b""; DEPTH];
    let mut depth = 0usize;
    for part in path.split(|&byte| byte == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            depth = depth.saturating_sub(1);
            continue;
        }
        if let Some(slot) = parts.get_mut(depth) {
            *slot = part;
        }
        depth += 1;
    }
    (parts, depth)
}

/// Whether the path is `/`.
pub(crate) fn is_top(path: &[u8]) -> bool {
    resolve(path).1 == 0
}

/// Whether the path leaves the directory it starts in, or could.
pub(crate) fn leads_up(path: &[u8]) -> bool {
    path.split(|&byte| byte == b'/').any(|part| part == b"..")
}

/// Whether others than this account can usually change what the path names. The path
/// counts from `/`.
pub(crate) fn is_writable(path: &[u8], account: &Account) -> bool {
    let (parts, depth) = resolve(path);
    let part = |index: usize| {
        if index < depth {
            parts.get(index).copied()
        } else {
            None
        }
    };
    if part(0) == Some(b"home".as_slice()) {
        return !part(1).is_some_and(|name| is_own(name, account));
    }
    if part(0) == Some(b"mnt".as_slice()) {
        return part(1).is_some_and(|name| REMOVABLE.iter().any(|start| name.starts_with(start)));
    }
    WRITABLE.iter().any(|directory| {
        directory
            .split('/')
            .enumerate()
            .all(|(index, wanted)| part(index) == Some(wanted.as_bytes()))
    })
}

fn is_own(name: &[u8], account: &Account) -> bool {
    let is_variable = [
        &b"$USER"[..],
        &b"${USER}"[..],
        &b"$LOGNAME"[..],
        &b"${LOGNAME}"[..],
    ]
    .contains(&name);
    account.is_named(name) || (is_variable && !account.is_root())
}

/// The part behind the last slash.
pub(crate) fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|&byte| byte == b'/').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places() {
        for path in [
            "/tmp", "/tmp/a", "//tmp//a", "/opt/../tmp/a", "/home/bob/x", "/run/user/1/a",
            "/var/run/media/x", "/mnt/usb/x", "/mnt/usb0/x", "/mnt/sda1/x", "/media/x",
            "/usr/lib/../../var/tmp/x", "/home",
        ] {
            assert!(is_writable(path.as_bytes(), &Account::ROOT), "{path}");
        }
        for path in [
            "", "/", "/tmpfiles/a", "/usr/bin/vi", "/var/www", "/opt/tmp/a", "/run/x", "/mnt",
            "/mnt/data/x", "/tmp/../opt/x", "/var/run/x", "/root/x",
        ] {
            assert!(!is_writable(path.as_bytes(), &Account::ROOT), "{path}");
        }
        assert!(WRITABLE.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(WRITABLE.iter().all(|path| path.split('/').count() <= DEPTH));
    }

    #[test]
    fn own_directory() {
        let bob = Account::of(b"bob");
        assert!(!is_writable(b"/home/bob/x", &bob));
        assert!(!is_writable(b"/home/$USER/x", &bob));
        assert!(is_writable(b"/home/$USER/x", &Account::ROOT));
        assert!(is_writable(b"/home/eve/x", &bob));
        assert!(is_writable(b"/home/bob/../eve/x", &bob));
        assert!(is_writable(b"/tmp/bob", &bob));
    }

    #[test]
    fn parts() {
        assert!(is_top(b"/") && is_top(b"/a/..") && !is_top(b"/a"));
        assert!(leads_up(b"../a") && leads_up(b"a/..") && !leads_up(b"a..b/c"));
        assert_eq!(basename(b"/usr/bin/vi"), b"vi");
        assert_eq!(basename(b"vi"), b"vi");
        assert_eq!(basename(b"/a/"), b"");
    }
}
