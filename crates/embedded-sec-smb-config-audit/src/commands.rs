//! Programs that the server starts.

use crate::finding::{FindingKind, Report, Severity};
use crate::policy::{Policy, Version};
use crate::reader::{Setting, Values};
use crate::settings::{Form, Key};
use crate::text::Text;

/// Substitutions whose text the client chooses: the wanted user name, the names
/// that it gives itself and the server, its domain.
const BY_CLIENT: &[u8] = b"UmMLND";

/// Whether the client chooses a part of the text.
pub(crate) fn is_chosen_by_client(value: Text<'_>) -> bool {
    value.substitutions().any(|letter| BY_CLIENT.contains(&letter))
}

/// Whether the path is below a directory in which every local user can create files.
pub(crate) fn is_in_temporary_directory(path: Text<'_>) -> bool {
    let mut parts = path.components();
    let first = parts.next();
    let second = parts.next();
    let is = |part: Option<Text<'_>>, name| part.is_some_and(|part| part.is_exactly(name));
    is(first, "tmp")
        || (is(first, "var") && is(second, "tmp"))
        || (is(first, "dev") && is(second, "shm"))
}

/// Whether the path goes up a directory.
pub(crate) fn goes_up(path: Text<'_>) -> bool {
    path.components().any(|part| part.is_exactly(".."))
}

/// Judges one command. An empty value switches it off.
pub(crate) fn check(
    setting: &Setting<'_>,
    global: &Values<'_>,
    policy: &Policy<'_>,
    report: &mut dyn Report,
) {
    let name = setting.entry.name;
    let value = setting.value;
    if value.is_empty() {
        return;
    }
    // Only runs together with `unix password sync`.
    let is_unused = name == "passwd program" && !global.flag(Key::UnixPasswordSync, false, true);
    let is_root = setting.entry.form == Form::RootCommand && !is_unused;
    report.add(if is_root {
        setting.finding(Severity::Medium, FindingKind::CommandRoot)
    } else {
        setting.finding(Severity::Info, FindingKind::CommandRuns)
    });

    if let Some(severity) = input_severity(setting, is_root, global, policy) {
        report.add(setting.finding(severity, FindingKind::CommandInput));
    }

    let is_replaceable = value.command_parts().any(|part| {
        let is_in_share = part.starts_with("%p/") || part.starts_with("%h/");
        let is_path = part.contains(b'/');
        is_in_share || (is_path && (is_in_temporary_directory(part) || goes_up(part)))
    });
    if is_replaceable {
        report.add(setting.finding(Severity::High, FindingKind::CommandReplaceable));
    }
}

/// How serious it is that text of the client reaches the command. `None` if it does
/// not, as far as the documentation tells.
fn input_severity(
    setting: &Setting<'_>,
    is_root: bool,
    global: &Values<'_>,
    policy: &Policy<'_>,
) -> Option<Severity> {
    let has = |wanted: u8| setting.value.substitutions().any(|letter| letter == wanted);
    // Advisories CVE-2026-4408 and CVE-2026-4480.
    let by_version = if has_quoted_input(policy.version()) {
        Severity::Medium
    } else {
        Severity::High
    };
    let special = match setting.entry.name {
        "check password script" if has(b'u') => Some(by_version),
        "print command" if has(b'J') => Some(if prints_without_command(global) {
            Severity::Medium
        } else {
            by_version
        }),
        "message command" if has(b'f') || has(b's') || has(b't') => Some(Severity::Medium),
        "add user script" | "add machine script" if has(b'u') => Some(Severity::Medium),
        // These get a name from the client as an argument.
        "username map script" | "wins hook" => Some(Severity::Medium),
        _ => None,
    };
    let general = is_chosen_by_client(setting.value).then_some(if is_root {
        Severity::High
    } else {
        Severity::Medium
    });
    special.max(general)
}

/// Whether the release puts the text of the client safely into the two commands of
/// the advisories.
fn has_quoted_input(version: Option<Version>) -> bool {
    let fixed = [
        (Version::new(4, 22, 10), Version::new(4, 23, 0)),
        (Version::new(4, 23, 8), Version::new(4, 24, 0)),
        (Version::new(4, 24, 3), Version::new(u8::MAX, 0, 0)),
    ];
    version.is_some_and(|version| {
        fixed
            .iter()
            .any(|(from, before)| version >= *from && version < *before)
    })
}

/// Whether `[global]` selects a printing system that does not use the command. A
/// printer can still say something else.
fn prints_without_command(global: &Values<'_>) -> bool {
    global
        .get(Key::Printing)
        .is_some_and(|setting| setting.value.is("cups") || setting.value.is("iprint"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn fixed_versions() {
        let fixed = |major, minor, patch| has_quoted_input(Some(Version::new(major, minor, patch)));
        assert!(!has_quoted_input(None));
        assert!(!fixed(4, 21, 99) && !fixed(4, 22, 9) && fixed(4, 22, 10));
        assert!(!fixed(4, 23, 0) && !fixed(4, 23, 7) && fixed(4, 23, 8));
        assert!(!fixed(4, 24, 2) && fixed(4, 24, 3) && fixed(4, 25, 0) && fixed(5, 0, 0));
    }

    #[test]
    fn places() {
        for path in ["/tmp/a", "/tmp", "/var//tmp/./x", "/dev/shm/x"] {
            assert!(is_in_temporary_directory(text(path)), "{path}");
        }
        for path in ["/", "/srv/tmp", "/var/lib", "/Tmp/a"] {
            assert!(!is_in_temporary_directory(text(path)), "{path}");
        }
        assert!(goes_up(text("/srv/../etc")) && !goes_up(text("/srv/..a")));
    }

    #[test]
    fn letters() {
        assert!(is_chosen_by_client(text("/srv/%m")));
        assert!(is_chosen_by_client(text("%%U")));
        assert!(!is_chosen_by_client(text("/srv/%u/%S U")));
    }
}
