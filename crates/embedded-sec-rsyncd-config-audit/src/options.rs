//! `refuse options` and `incoming chmod`.

use crate::text::{matches, Split, Text};
use crate::MAX_LIST_ENTRIES;

/// Ways of deleting that a client can ask for besides `delete`.
const DELETE_MODES: [&str; 4] = [
    "delete-before",
    "delete-during",
    "delete-delay",
    "delete-after",
];

/// Which options clients can use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Options {
    pub(crate) delete: bool,
    pub(crate) copy_devices: bool,
    pub(crate) write_devices: bool,
}

impl Options {
    /// Reads `refuse options`. Without it, only the options for devices are
    /// refused.
    pub(crate) fn read(list: Option<Text<'_>>) -> Self {
        let list = list.unwrap_or(Text::new(b""));
        Self {
            delete: !is_refused(list, "delete", false, true)
                && DELETE_MODES
                    .iter()
                    .any(|mode| !is_refused(list, mode, false, true)),
            copy_devices: !is_refused(list, "copy-devices", true, true),
            // Patterns do not count for this one.
            write_devices: !is_refused(list, "write-devices", true, false),
        }
    }
}

/// The last word that fits an option decides.
fn is_refused(list: Text<'_>, option: &str, default: bool, has_patterns: bool) -> bool {
    let mut is_refused = default;
    for word in list.words(Split::Blanks).take(MAX_LIST_ENTRIES) {
        let (pattern, refuses) = if word.first() == Some(b'!') {
            (word.without_first(), false)
        } else {
            (word, true)
        };
        let fits = pattern.is(option)
            || (has_patterns
                // An unusual pattern may accept, but is no proof of a refusal.
                && matches(pattern, Text::new(option.as_bytes())).unwrap_or(!refuses));
        if fits {
            is_refused = refuses;
        }
    }
    is_refused
}

/// Rights of new files or new folders.
#[derive(Clone, Copy, Default)]
struct Mode {
    others_write: bool,
    set_user: bool,
    set_group: bool,
}

/// Whether `incoming chmod` lets everybody on the device write new files or
/// folders, or gives new files the rights of their owner or group when they run.
/// `None` if the value has no documented form.
pub(crate) fn opens_new_files(value: Text<'_>) -> Option<bool> {
    let mut files = Mode::default();
    let mut folders = Mode::default();
    for part in value.words(Split::Commas) {
        let (part, for_files, for_folders) = match part.first() {
            Some(b'F') => (part.without_first(), true, false),
            Some(b'D') => (part.without_first(), false, true),
            _ => (part, true, true),
        };
        let mut files_then = files;
        change(&mut files_then, part)?;
        let mut folders_then = folders;
        change(&mut folders_then, part)?;
        if for_files {
            files = files_then;
        }
        if for_folders {
            folders = folders_then;
        }
    }
    Some(files.others_write || files.set_user || files.set_group || folders.others_write)
}

/// Applies `644` or `go-w` or `u=rwx,g=rx`.
fn change(mode: &mut Mode, part: Text<'_>) -> Option<()> {
    if part.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        if part.is_blank() || part.raw_len() > 5 {
            return None;
        }
        let bits = part.bytes().fold(0_u32, |bits, digit| {
            (bits << 3) | u32::from(digit.saturating_sub(b'0'))
        });
        *mode = Mode {
            others_write: bits & 0o2 != 0,
            set_user: bits & 0o4000 != 0,
            set_group: bits & 0o2000 != 0,
        };
        return Some(());
    }
    let (mut user, mut group, mut others) = (false, false, false);
    let mut operator = None;
    for byte in part.bytes() {
        match (operator, byte) {
            (None, b'u') => user = true,
            (None, b'g') => group = true,
            (None, b'o') => others = true,
            (None, b'a') => (user, group, others) = (true, true, true),
            (_, b'+' | b'-' | b'=') => {
                operator = Some(byte);
                // Without a letter all are meant, but the umask still protects
                // against writing by others.
                let is_all = !user && !group && !others;
                if byte == b'=' {
                    mode.others_write &= !others;
                    mode.set_user &= !(user || is_all);
                    mode.set_group &= !(group || is_all);
                }
            }
            // `o=u` copies rights, which may be the right to write.
            (Some(operator), b'w' | b'u' | b'g' | b'o') => {
                if others {
                    // Taking away copied rights is no proof.
                    if operator != b'-' {
                        mode.others_write = true;
                    } else if byte == b'w' {
                        mode.others_write = false;
                    }
                }
            }
            (Some(operator), b's') => {
                let is_set = operator != b'-';
                let is_all = !user && !group && !others;
                if user || is_all {
                    mode.set_user = is_set;
                }
                if group || is_all {
                    mode.set_group = is_set;
                }
            }
            (Some(_), b'r' | b'x' | b'X' | b't') => {}
            _ => return None,
        }
    }
    operator.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_options() {
        for (list, delete, copy_devices, write_devices) in [
            ("", true, false, false),
            ("delete", false, false, false),
            ("c delete", false, false, false),
            ("delete-*", false, false, false),
            ("delete-* !delete-during", true, false, false),
            ("del*", false, false, false),
            ("delete*", false, false, false),
            ("*", false, false, false),
            ("* !a !v", false, false, false),
            ("* !delete*", true, false, false),
            ("* !delete", false, false, false),
            ("delete-after", true, false, false),
            ("--delete", true, false, false),
            ("!copy-devices", true, true, false),
            ("!write-devices", true, false, true),
            ("delete !*", true, true, false),
            ("!*-devices", true, true, false),
            ("[d]elete", true, false, false),
        ] {
            let expected = Options {
                delete,
                copy_devices,
                write_devices,
            };
            let list_text = Text::new(list.as_bytes());
            assert_eq!(Options::read(Some(list_text)), expected, "{list}");
        }
        assert!(Options::read(None).delete);
    }

    #[test]
    fn rights_of_new_files() {
        for (value, expected) in [
            ("644", Some(false)),
            ("D755,F644", Some(false)),
            ("D2775,F664", Some(false)),
            ("2775", Some(true)),
            ("4755", Some(true)),
            ("666", Some(true)),
            ("D777", Some(true)),
            ("ugo=rwX", Some(true)),
            ("a+rw", Some(true)),
            ("a+rw,o-w", Some(false)),
            ("a+rwX,o=r", Some(false)),
            ("Dg+s,ug+w,Fo-w,+X", Some(false)),
            ("+w", Some(false)),
            ("u+s", Some(true)),
            ("+s", Some(true)),
            ("Fg+s", Some(true)),
            ("o=u", Some(true)),
            ("go-w", Some(false)),
            ("rwx", None),
            ("u", None),
            ("999", None),
            ("u+q", None),
        ] {
            assert_eq!(opens_new_files(Text::new(value.as_bytes())), expected, "{value}");
        }
    }
}
