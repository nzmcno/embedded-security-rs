//! Wildcards, and what a path means.

/// Whether `text` fits a pattern with `*`, `?`, `[…]` and `\`. A `[…]` counts as any
/// character, so the answer can be `true` too often, not too rarely.
///
/// A `*` also matches slashes here. Callers split paths where sudo does not.
pub(crate) fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let mut at = 0;
    let mut position = 0;
    // Behind the last `*`, and where its text ends so far.
    let mut star: Option<(usize, usize)> = None;
    while let Some(&byte) = text.get(position) {
        if let Some(next) = step(pattern, at, byte) {
            at = next;
            position += 1;
        } else if pattern.get(at) == Some(&b'*') {
            at += 1;
            star = Some((at, position));
        } else if let Some((behind, end)) = star {
            at = behind;
            position = end + 1;
            star = Some((behind, position));
        } else {
            return false;
        }
    }
    pattern
        .get(at..)
        .is_some_and(|rest| rest.iter().all(|&b| b == b'*'))
}

/// The position behind the part of the pattern that fits this byte. `None` if it does
/// not fit, or for `*`.
fn step(pattern: &[u8], at: usize, byte: u8) -> Option<usize> {
    match *pattern.get(at)? {
        b'*' => None,
        b'?' => Some(at + 1),
        b'[' => {
            // The first character of the set can be `]`, also behind `!` or `^`.
            let start = match pattern.get(at + 1) {
                Some(b'!' | b'^') => at + 3,
                _ => at + 2,
            };
            let length = pattern
                .get(start..)
                .and_then(|rest| rest.iter().position(|&b| b == b']'));
            match length {
                Some(length) => Some(start + length + 1),
                None => (byte == b'[').then_some(at + 1),
            }
        }
        b'\\' => (pattern.get(at + 1) == Some(&byte)).then_some(at + 2),
        own => (own == byte).then_some(at + 1),
    }
}

pub(crate) fn has_wildcard(pattern: &[u8]) -> bool {
    let mut is_escaped = false;
    pattern.iter().any(|&byte| {
        let is_wildcard = !is_escaped && matches!(byte, b'*' | b'?' | b'[');
        is_escaped = !is_escaped && byte == b'\\';
        is_wildcard
    })
}

/// Directories in which ordinary users can usually write, or that are removable.
const WRITABLE: [&str; 16] = [
    "/dev/mqueue",
    "/dev/shm",
    "/home",
    "/media",
    "/run/lock",
    "/run/media",
    "/run/shm",
    "/run/user",
    "/tmp",
    "/usr/tmp",
    "/var/lock",
    "/var/run/lock",
    "/var/run/media",
    "/var/run/shm",
    "/var/run/user",
    "/var/tmp",
];

/// Files and directories that usually hold secrets.
const SECRET: [&str; 23] = [
    "/dev",
    "/etc/NetworkManager",
    // Passwords of a wireless network with OpenWrt.
    "/etc/config",
    "/etc/doas.conf",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/hostapd",
    "/etc/hostapd.conf",
    "/etc/ipsec.secrets",
    "/etc/krb5.keytab",
    "/etc/openvpn",
    "/etc/ppp",
    "/etc/security/opasswd",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/ssh",
    "/etc/ssl/private",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/wireguard",
    "/etc/wpa_supplicant",
    "/etc/wpa_supplicant.conf",
    "/root",
];

/// Files and directories whose content decides who has which rights, or what root
/// runs.
const SENSITIVE: [&str; 67] = [
    "/bin",
    "/boot",
    "/dev",
    "/etc/NetworkManager",
    "/etc/apt",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/conf.d",
    "/etc/config",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.monthly",
    "/etc/cron.weekly",
    "/etc/crontab",
    "/etc/crontabs",
    "/etc/dbus-1",
    "/etc/default",
    "/etc/dhcp",
    "/etc/doas.conf",
    "/etc/environment",
    "/etc/fstab",
    "/etc/group",
    "/etc/gshadow",
    "/etc/inetd.conf",
    "/etc/init",
    "/etc/init.d",
    "/etc/inittab",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.preload",
    "/etc/logrotate.conf",
    "/etc/logrotate.d",
    "/etc/modprobe.d",
    "/etc/modules",
    "/etc/modules-load.d",
    "/etc/network",
    "/etc/nsswitch.conf",
    "/etc/openvpn",
    "/etc/pam.conf",
    "/etc/pam.d",
    "/etc/passwd",
    "/etc/polkit-1",
    "/etc/ppp",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/rc.conf",
    "/etc/rc.d",
    "/etc/rc.local",
    "/etc/security",
    "/etc/shadow",
    "/etc/ssh",
    "/etc/sudo.conf",
    "/etc/sudoers",
    "/etc/sudoers-rs",
    "/etc/sudoers.d",
    "/etc/systemd",
    "/etc/uci-defaults",
    "/etc/udev",
    "/etc/xinetd.d",
    "/lib",
    "/lib64",
    "/proc/sys/kernel",
    "/root",
    "/sbin",
    "/usr",
    "/var/spool/cron",
];

/// Whether a path, which may contain wildcards, can lie in this directory or be it.
fn is_below(pattern: &[u8], directory: &str) -> bool {
    let mut parts = pattern.split(|&b| b == b'/');
    directory.as_bytes().split(|&b| b == b'/').all(|part| {
        parts
            .next()
            .is_some_and(|pattern| matches(pattern, part))
    })
}

/// Whether the path can be this one, lie below it, or be a directory above it.
fn is_related(pattern: &[u8], directory: &str) -> bool {
    let path = pattern.strip_suffix(b"/").unwrap_or(pattern);
    let mut parts = directory.as_bytes().split(|&b| b == b'/');
    let is_above = pattern.starts_with(b"/")
        && path
            .split(|&b| b == b'/')
            .all(|pattern| parts.next().is_some_and(|part| matches(pattern, part)));
    is_above || is_below(pattern, directory)
}

/// Whether users can usually change what this path names.
pub(crate) fn is_writable(pattern: &[u8]) -> bool {
    WRITABLE.iter().any(|directory| is_below(pattern, directory))
}

/// Whether the path can name a file that usually holds secrets, or a directory with
/// such files in it.
pub(crate) fn is_secret(pattern: &[u8]) -> bool {
    is_indirect(pattern) || SECRET.iter().any(|secret| is_related(pattern, secret))
}

/// Whether to change this path gives rights.
pub(crate) fn is_sensitive(pattern: &[u8]) -> bool {
    is_indirect(pattern) || SENSITIVE.iter().any(|path| is_related(pattern, path))
}

/// Whether the path has parts such as `..` that lead elsewhere.
pub(crate) fn is_indirect(path: &[u8]) -> bool {
    let inner = path.strip_suffix(b"/").unwrap_or(path);
    inner
        .split(|&b| b == b'/')
        .skip(1)
        .any(|part| part.is_empty() || part == b"." || part == b"..")
}

/// Directory with the slash at its end, and name.
pub(crate) fn split(path: &[u8]) -> (&[u8], &[u8]) {
    let start = path
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |slash| slash + 1);
    path.split_at_checked(start).unwrap_or((&[], path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        for (pattern, text) in [
            ("vi", "vi"),
            ("v*", "vi"),
            ("*sh", "bash"),
            ("*a*b", "aabb"),
            ("?i", "vi"),
            ("[!a-c]i", "vi"),
            ("[]]", "]"),
            ("[", "["),
            ("\\*", "*"),
            ("*", ""),
            ("", ""),
        ] {
            assert!(matches(pattern.as_bytes(), text.as_bytes()), "{pattern}");
        }
        for (pattern, text) in [
            ("vi", "vim"),
            ("*sh", "shell"),
            ("?", ""),
            ("\\*", "a"),
            ("a\\", "a"),
            ("[a", "a"),
        ] {
            assert!(!matches(pattern.as_bytes(), text.as_bytes()), "{pattern}");
        }
        assert!(has_wildcard(b"a*") && has_wildcard(b"\\\\*") && !has_wildcard(b"\\*"));
    }

    #[test]
    fn places() {
        for path in ["/tmp/a", "/tmp", "/home/bob/x", "/*/a", "/var/t*/x", "/run/user/1000/a"] {
            assert!(is_writable(path.as_bytes()), "{path}");
        }
        for path in ["/", "/tmpfiles/a", "/usr/bin/vi", "/var/www", "tmp/a", "/opt/tmp/a", ""] {
            assert!(!is_writable(path.as_bytes()), "{path}");
        }
        assert!(is_sensitive(b"/etc/passwd") && is_sensitive(b"/etc/*") && is_sensitive(b"/"));
        assert!(!is_sensitive(b"/etc/motd") && !is_sensitive(b"/var/log/syslog"));
        assert!(is_sensitive(b"/etc/cron.weekly/a") && is_sensitive(b"/etc/environment"));
        assert!(is_secret(b"/etc/shadow-") && is_secret(b"/etc/config/wireless"));
        assert!(is_writable(b"/var/run/media/bob/a"));
        for list in [&WRITABLE[..], &SECRET, &SENSITIVE] {
            assert!(list.windows(2).all(|pair| pair[0] < pair[1]));
        }
        assert!(is_secret(b"/etc/shadow") && is_secret(b"/root/x") && !is_secret(b"/etc/motd"));
        assert!(is_secret(b"/etc") && is_secret(b"/etc/") && is_secret(b"/a/../b"));
        assert!(!is_secret(b"-n") && !is_secret(b"") && !is_secret(b"etc"));
        assert!(is_indirect(b"/a/../b") && is_indirect(b"//a") && is_indirect(b"/a/."));
        assert!(!is_indirect(b"/a/b/") && !is_indirect(b"/a..b") && !is_indirect(b"/"));
        assert_eq!(split(b"/usr/bin/vi"), (&b"/usr/bin/"[..], &b"vi"[..]));
        assert_eq!(split(b"/a/"), (&b"/a/"[..], &b""[..]));
        assert_eq!(split(b"vi"), (&b""[..], &b"vi"[..]));
    }
}
