//! Who can usually write to a place. Only the path is known, not the device.

use crate::finding::{FindingKind, Report, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spot {
    Usual,
    /// A home directory or a removable medium.
    User,
    /// Every user can create files there.
    Writable,
}

/// Paths that do not begin with `/` are not judged.
pub(crate) fn spot(path: &[u8]) -> Spot {
    if !path.starts_with(b"/") {
        return Spot::Usual;
    }
    let mut parts = [&b""[..]; 3];
    let mut depth = 0_usize;
    for part in path.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => depth = depth.saturating_sub(1),
            _ => {
                if let Some(slot) = parts.get_mut(depth) {
                    *slot = part;
                }
                depth = depth.saturating_add(1);
            }
        }
    }
    let known = parts.get(..depth.min(parts.len())).unwrap_or_default();
    match known {
        [b"tmp", ..]
        | [b"var" | b"usr", b"tmp", ..]
        | [b"dev", b"shm" | b"mqueue", ..]
        | [b"var", b"lock", ..]
        | [b"run", b"lock" | b"shm", ..]
        | [b"var", b"run", b"lock" | b"shm"] => Spot::Writable,
        [b"home" | b"media" | b"mnt", ..]
        | [b"run", b"user" | b"media", ..]
        | [b"var", b"run", b"user" | b"media"] => Spot::User,
        _ => Spot::Usual,
    }
}

/// Reports a place where others can write, with `worst` if every user can.
pub(crate) fn judge(path: &[u8], line: u32, worst: Severity, report: &mut Report<'_>) {
    match spot(path) {
        Spot::Usual => {}
        Spot::User => report.add(line, worst.less(), FindingKind::UserPlace),
        Spot::Writable => report.add(line, worst, FindingKind::WritablePlace),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places() {
        for (path, expected) in [
            ("/tmp", Spot::Writable),
            ("/tmp/a/b/c/d", Spot::Writable),
            ("//var/./tmp/a", Spot::Writable),
            ("/etc/../tmp/a", Spot::Writable),
            ("/a/b/c/d/../../../../tmp", Spot::Writable),
            ("/tmp/../etc/a", Spot::Usual),
            ("/dev/shm/a", Spot::Writable),
            ("/var/run/lock/a", Spot::Writable),
            ("/run/user/1000/a", Spot::User),
            ("/home/a", Spot::User),
            ("/mnt/usb/a", Spot::User),
            ("/var/run/a", Spot::Usual),
            ("/var/opkg-lists", Spot::Usual),
            ("/tmpfiles", Spot::Usual),
            ("/", Spot::Usual),
            ("tmp/a", Spot::Usual),
            ("", Spot::Usual),
        ] {
            assert_eq!(spot(path.as_bytes()), expected, "{path}");
        }
    }
}
