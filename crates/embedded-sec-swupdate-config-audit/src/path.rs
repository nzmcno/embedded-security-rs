//! Where a path or the paths of a command lead, judged by their text.

use crate::text::Text;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// Not an absolute path, or no path at all.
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

    fn push(&mut self, byte: u8) {
        if let Some(place) = self.bytes.get_mut(self.length) {
            *place = byte;
        }
        self.length = self.length.saturating_add(1);
    }

    fn is(&self, name: &str) -> bool {
        self.bytes.get(..self.length) == Some(name.as_bytes())
    }
}

/// Reads a path byte by byte.
#[derive(Clone, Copy)]
struct Walk {
    is_empty: bool,
    is_absolute: bool,
    is_unclear: bool,
    first: Part,
    second: Part,
    current: Part,
}

impl Walk {
    const START: Self = Self {
        is_empty: true,
        is_absolute: false,
        is_unclear: false,
        first: Part::EMPTY,
        second: Part::EMPTY,
        current: Part::EMPTY,
    };

    fn push(&mut self, byte: u8) {
        if byte == b'/' {
            self.is_absolute |= self.is_empty;
            self.end_part();
        } else {
            self.current.push(byte);
        }
        self.is_empty = false;
    }

    fn end_part(&mut self) {
        let part = self.current;
        self.current = Part::EMPTY;
        if part.is("..") {
            self.is_unclear = true;
        } else if part.length > 0 && !part.is(".") {
            if self.first.length == 0 {
                self.first = part;
            } else if self.second.length == 0 {
                if self.first.is("var") && part.is("run") {
                    // Usually another name of `/run`.
                    self.first = part;
                } else {
                    self.second = part;
                }
            }
        }
    }

    fn place(mut self) -> Place {
        self.end_part();
        if self.is_unclear {
            return Place::Unclear;
        }
        if !self.is_absolute {
            return Place::Relative;
        }
        let is_temporary = self.first.is("tmp")
            || TEMPORARY
                .iter()
                .any(|[outer, inner]| self.first.is(outer) && self.second.is(inner));
        if is_temporary {
            Place::Temporary
        } else if SYSTEM.iter().any(|name| self.first.is(name)) {
            Place::System
        } else {
            Place::Other
        }
    }
}

/// The place of a file.
pub(crate) fn place(path: Text<'_>) -> Place {
    let mut walk = Walk::START;
    for byte in path.bytes() {
        walk.push(byte);
    }
    walk.place()
}

/// The place of a command. A path anywhere in it that leads to a temporary
/// directory or has `..` counts more than the program at its start.
pub(crate) fn place_of_command(command: Text<'_>) -> Place {
    let mut first = None;
    let mut is_unclear = false;
    let mut walk = Walk::START;
    // A blank at the end closes the last word.
    for byte in command.bytes().chain([b' ']) {
        if !is_between_words(byte) {
            walk.push(byte);
            continue;
        }
        if !walk.is_empty {
            let place = walk.place();
            if place == Place::Temporary {
                return place;
            }
            is_unclear |= place == Place::Unclear;
            first = first.or(Some(place));
        }
        walk = Walk::START;
    }
    if is_unclear {
        Place::Unclear
    } else {
        first.unwrap_or(Place::Relative)
    }
}

const fn is_between_words(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'"' | b'\'' | b'=' | b':' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' | b'`'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Style;

    #[test]
    fn places() {
        for (path, expected) in [
            ("ca.cert.pem", Place::Relative),
            ("tmp/ca.pem", Place::Relative),
            ("pkcs11:object=key", Place::Relative),
            ("", Place::Relative),
            ("/tmp/x", Place::Temporary),
            ("/tmp", Place::Temporary),
            ("//tmp//x", Place::Temporary),
            ("/./tmp/x", Place::Temporary),
            ("/var/tmp/x", Place::Temporary),
            ("/dev/shm/x", Place::Temporary),
            ("/run/lock", Place::Temporary),
            ("/var/run/lock/x", Place::Temporary),
            ("/var/run/shm", Place::Temporary),
            ("/var/run/x", Place::Other),
            ("/var/run", Place::Other),
            ("/usr/lib/x", Place::System),
            ("/lib64/x", Place::System),
            ("/tmpfiles/x", Place::Other),
            ("/etcetera/x", Place::Other),
            ("/var/lib/x", Place::Other),
            ("/data/tmp/x", Place::Other),
            ("/", Place::Other),
            ("/usr/../tmp/x", Place::Unclear),
            ("../x", Place::Unclear),
            ("/x/..", Place::Unclear),
            ("/etc/a..b", Place::System),
        ] {
            let text = Text::new(path.as_bytes(), Style::Bare);
            assert_eq!(place(text), expected, "{path}");
        }
    }

    #[test]
    fn commands() {
        for (command, expected) in [
            ("reboot", Place::Relative),
            ("", Place::Relative),
            ("  /usr/bin/x -a", Place::System),
            ("/data/x", Place::Other),
            ("/bin/sh /tmp/x.sh", Place::Temporary),
            ("/bin/sh -c '. /var/tmp/x'", Place::Temporary),
            ("LOG=/tmp/log /usr/bin/x", Place::Temporary),
            ("sh /data/../x", Place::Unclear),
            ("/bin/a ../b /tmp/c", Place::Temporary),
        ] {
            let text = Text::new(command.as_bytes(), Style::Bare);
            assert_eq!(place_of_command(text), expected, "{command}");
        }
    }
}
