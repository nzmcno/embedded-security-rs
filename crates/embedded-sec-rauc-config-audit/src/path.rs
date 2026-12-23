//! Where a path leads, judged by its text.

use crate::text::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// Beside `system.conf`, or not a path.
    Relative,
    /// Every user can usually create files there.
    Temporary,
    /// Belongs to the installed system.
    System,
    Other,
    /// Contains `..`.
    Unclear,
}

const SYSTEM: [&str; 8] = ["usr", "etc", "bin", "sbin", "lib", "lib32", "lib64", "opt"];

/// Two directories, one in the other.
const TEMPORARY: [[&str; 2]; 6] = [
    ["var", "tmp"],
    ["usr", "tmp"],
    ["dev", "shm"],
    ["run", "shm"],
    ["run", "lock"],
    ["var", "lock"],
];

fn is(part: Option<Value<'_>>, name: &str) -> bool {
    part.is_some_and(|part| part.is(name))
}

pub(crate) fn place(path: Value<'_>) -> Place {
    // No escape stands for a slash, so the text can be split before they are
    // replaced.
    let mut parts = path
        .0
        .split(|byte| *byte == b'/')
        .map(Value)
        .filter(|part| !part.is_empty() && !part.is("."));
    if parts.clone().any(|part| part.is("..")) {
        return Place::Unclear;
    }
    if !path.0.starts_with(b"/") {
        return Place::Relative;
    }
    let first = parts.next();
    let second = parts.next();
    let is_temporary = is(first, "tmp")
        || TEMPORARY
            .iter()
            .any(|[outer, inner]| is(first, outer) && is(second, inner));
    if is_temporary {
        Place::Temporary
    } else if SYSTEM.iter().any(|name| is(first, name)) {
        Place::System
    } else {
        Place::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places() {
        for (path, expected) in [
            ("ca.cert.pem", Place::Relative),
            ("tmp/ca.pem", Place::Relative),
            ("pkcs11:object=key", Place::Relative),
            ("", Place::Relative),
            ("/tmp/x", Place::Temporary),
            ("//tmp//x", Place::Temporary),
            ("/./tmp/x", Place::Temporary),
            ("/var/tmp/x", Place::Temporary),
            ("/dev/shm/x", Place::Temporary),
            ("/run/lock", Place::Temporary),
            ("/usr/lib/rauc/x", Place::System),
            ("/etc/rauc/x", Place::System),
            ("/tmpfiles/x", Place::Other),
            ("/var/lib/x", Place::Other),
            ("/", Place::Other),
            ("/usr/../tmp/x", Place::Unclear),
            ("../x", Place::Unclear),
            ("/etc/a..b", Place::System),
        ] {
            assert_eq!(place(Value(path.as_bytes())), expected, "{path}");
        }
    }
}
