//! Where a path leads, judged by its text.

use crate::finding::{Finding, FindingKind, Place, Severity};
use crate::key::Key;
use crate::text::Text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Directory {
    /// Not an absolute path.
    Relative,
    /// Contains `..`.
    Unclear,
    /// `/` itself.
    Root,
    /// Every user can usually create files there.
    Temporary,
    /// Home directories, other media, the boot partition and shared data.
    Shared,
    /// Belongs to the installed system or shows its state.
    System,
    Other,
}

const SYSTEM: [&str; 13] = [
    "usr", "etc", "bin", "sbin", "lib", "lib32", "lib64", "opt", "root", "dev", "proc", "sys",
    "run",
];

const SHARED: [&str; 5] = ["home", "media", "mnt", "srv", "boot"];

/// Two directories, one in the other.
const TEMPORARY: [[&str; 2]; 6] = [
    ["var", "tmp"],
    ["usr", "tmp"],
    ["dev", "shm"],
    ["run", "shm"],
    ["run", "lock"],
    ["var", "lock"],
];

const SHARED_BELOW: [[&str; 2]; 3] = [["usr", "share"], ["var", "www"], ["run", "media"]];

/// The start of a directory name, long enough for the names above.
#[derive(Clone, Copy)]
struct Part {
    bytes: [u8; 6],
    length: usize,
}

impl Part {
    const EMPTY: Self = Self {
        bytes: [0; 6],
        length: 0,
    };

    fn push(&mut self, char: char) {
        if let Some(place) = self.bytes.get_mut(self.length) {
            // No name above has such a byte.
            *place = u8::try_from(char).unwrap_or(0xFF);
        }
        self.length = self.length.saturating_add(1);
    }

    fn is(&self, name: &str) -> bool {
        self.bytes.get(..self.length) == Some(name.as_bytes())
    }

    fn is_empty(&self) -> bool {
        self.length == 0
    }
}

pub(crate) fn directory(path: Text<'_>) -> Directory {
    if !path.starts_with("/") {
        return Directory::Relative;
    }
    let mut first = Part::EMPTY;
    let mut second = Part::EMPTY;
    let mut current = Part::EMPTY;
    for char in path.chars().chain(['/']) {
        if char != '/' {
            current.push(char);
            continue;
        }
        if current.is("..") {
            return Directory::Unclear;
        }
        if current.is_empty() || current.is(".") {
            // The same directory.
        } else if first.is_empty() {
            first = current;
        } else if second.is_empty() {
            if first.is("var") && current.is("run") {
                // Usually another name of `/run`.
                first = current;
            } else {
                second = current;
            }
        }
        current = Part::EMPTY;
    }
    let is_below = |pairs: &[[&str; 2]]| {
        pairs
            .iter()
            .any(|[outer, inner]| first.is(outer) && second.is(inner))
    };
    let is_one_of = |names: &[&str]| names.iter().any(|name| first.is(name));
    if first.is_empty() {
        Directory::Root
    } else if first.is("tmp") || is_below(&TEMPORARY) {
        Directory::Temporary
    } else if is_one_of(&SHARED) || is_below(&SHARED_BELOW) {
        Directory::Shared
    } else if is_one_of(&SYSTEM) || (first.is("var") && second.is_empty()) {
        Directory::System
    } else {
        Directory::Other
    }
}

/// What a path is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// Whoever can write the file controls the device or a connection.
    Trust,
    /// A program or a fact that the client relies on.
    Relied,
    /// Records.
    Log,
}

/// Reports a path in a bad place. An empty path is left to the caller.
pub(crate) fn check(
    key: Key,
    path: Text<'_>,
    purpose: Purpose,
    place: Place,
    report: &mut dyn FnMut(Finding),
) {
    // A key in a token or a secure element has no path.
    if path.is_empty() || (purpose == Purpose::Trust && path.starts_with("pkcs11:")) {
        return;
    }
    let (severity, kind) = match (directory(path), purpose) {
        (Directory::Temporary, Purpose::Trust) => (Severity::High, FindingKind::PathTemporary(key)),
        (Directory::Temporary, Purpose::Relied) => {
            (Severity::Medium, FindingKind::PathTemporary(key))
        }
        (Directory::Temporary, Purpose::Log) => (Severity::Low, FindingKind::PathTemporary(key)),
        (Directory::Relative | Directory::Unclear, _) => {
            (Severity::Medium, FindingKind::PathUnclear(key))
        }
        (Directory::Shared, Purpose::Trust) => (Severity::Low, FindingKind::PathShared(key)),
        _ => return,
    };
    report(Finding::new(severity, kind, place));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories() {
        for (path, expected) in [
            ("key.pem", Directory::Relative),
            ("", Directory::Relative),
            ("-----BEGIN PUBLIC KEY-----", Directory::Relative),
            ("/etc/../tmp/key.pem", Directory::Unclear),
            ("/..", Directory::Unclear),
            ("/etc/..key.pem", Directory::System),
            ("/", Directory::Root),
            ("//.//", Directory::Root),
            ("/tmp/key.pem", Directory::Temporary),
            ("/tmp", Directory::Temporary),
            ("//tmp/./x", Directory::Temporary),
            (r"\/\u0074mp/x", Directory::Temporary),
            ("/tmp2/x", Directory::Other),
            ("/var/tmp/x", Directory::Temporary),
            ("/var/run/lock/x", Directory::Temporary),
            ("/run/lockers", Directory::System),
            ("/home/user/key.pem", Directory::Shared),
            ("/usr/share/x", Directory::Shared),
            ("/usr/lib/x", Directory::System),
            ("/var", Directory::System),
            ("/var/lib/mender/x", Directory::Other),
            ("/data/mender/x", Directory::Other),
            ("/\u{E9}tc/x", Directory::Other),
        ] {
            assert_eq!(directory(Text::new(path)), expected, "{path}");
        }
    }

    #[test]
    fn severities() {
        let found = |path, purpose| {
            let mut found = None;
            check(
                Key::ArtifactVerifyKey,
                Text::new(path),
                purpose,
                Place::NOWHERE,
                &mut |finding| found = Some(finding.severity),
            );
            found
        };
        assert_eq!(found("/tmp/x", Purpose::Trust), Some(Severity::High));
        assert_eq!(found("/tmp/x", Purpose::Relied), Some(Severity::Medium));
        assert_eq!(found("/tmp/x", Purpose::Log), Some(Severity::Low));
        assert_eq!(found("x", Purpose::Log), Some(Severity::Medium));
        assert_eq!(found("/mnt/x", Purpose::Trust), Some(Severity::Low));
        assert_eq!(found("/mnt/x", Purpose::Relied), None);
        assert_eq!(found("/etc/mender/x", Purpose::Trust), None);
        assert_eq!(found("pkcs11:object=x", Purpose::Trust), None);
        assert_eq!(found("pkcs11:object=x", Purpose::Relied), Some(Severity::Medium));
        assert_eq!(found("", Purpose::Trust), None);
    }
}
