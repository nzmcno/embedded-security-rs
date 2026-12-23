//! Commands that the daemon runs for a module.

use crate::finding::{FindingKind, Report, Severity};
use crate::judge::{Subject, Survey};
use crate::place::{is_below, is_clear, Place};
use crate::settings::Key;
use crate::text::{Split, Text};
use crate::MAX_LIST_ENTRIES;

const COMMANDS: [Key; 4] = [
    Key::EarlyExec,
    Key::PreXferExec,
    Key::PostXferExec,
    Key::NameConverter,
];

/// Judges the commands of a module. `is_hardened` tells whether the version
/// protects the values of variables against the shell.
pub(crate) fn judge(
    subject: &Subject<'_, '_>,
    survey: &Survey<'_>,
    is_hardened: bool,
    report: &mut impl Report,
) {
    for key in COMMANDS {
        let Some(command) = subject.module.settings.text(key) else {
            continue;
        };
        report.add(subject.finding(Severity::Info, FindingKind::CommandRuns, key));
        if let Some(severity) = replaceable(command, survey) {
            report.add(subject.finding(severity, FindingKind::CommandReplaceable, key));
        }
        // Clients can send data to the first command even if they only read.
        let works_on_input = subject.access.can_write || key == Key::EarlyExec;
        if subject.access.is_anonymous() && works_on_input {
            report.add(subject.finding(Severity::Medium, FindingKind::CommandOpen, key));
        }
        if command.has_variable() && has_text_of_clients(command, subject, survey) {
            let severity = if is_hardened {
                Severity::Medium
            } else {
                Severity::High
            };
            report.add(subject.finding(severity, FindingKind::CommandVariable, key));
        }
    }
}

/// Whether the command has a variable of rsync whose value the client influences.
fn has_text_of_clients(command: Text<'_>, subject: &Subject<'_, '_>, survey: &Survey<'_>) -> bool {
    // These come from the daemon or the configuration.
    let mut harmless = ["MODULE_NAME", "PID", "EXIT_STATUS", "RAW_STATUS"]
        .map(|name| command.count_variable(name))
        .into_iter()
        .fold(0, usize::saturating_add);
    let path = subject.module.settings.text(Key::Path);
    if path.is_some_and(|path| !path.has_variable()) {
        harmless = harmless.saturating_add(command.count_variable("MODULE_PATH"));
    }
    // A proxy states this address.
    if !survey.has_proxy {
        harmless = harmless.saturating_add(command.count_variable("HOST_ADDR"));
    }
    command.count_variable("") > harmless
}

/// Whether the command uses a file that others can replace.
fn replaceable(command: Text<'_>, survey: &Survey<'_>) -> Option<Severity> {
    let is_in_reach = |word: Text<'_>| {
        let file = without_quotes(word);
        is_clear(file)
            && (Place::of(file) == Place::Open
                || survey.modules().any(|module| {
                    module.can_write && module.path.is_some_and(|folder| is_below(file, folder))
                }))
    };
    let mut words = command.words(Split::Blanks).take(MAX_LIST_ENTRIES);
    if words.next().is_some_and(is_in_reach) {
        Some(Severity::High)
    } else if words.any(is_in_reach) {
        Some(Severity::Medium)
    } else {
        None
    }
}

/// A word without quotes and brackets at its start.
fn without_quotes(mut word: Text<'_>) -> Text<'_> {
    while matches!(word.first(), Some(b'"' | b'\'' | b'(')) {
        word = word.without_first();
    }
    word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_of_commands() {
        let survey = Survey::new(false);
        for (command, expected) in [
            ("/usr/bin/x /srv/y", None),
            ("/tmp/x", Some(Severity::High)),
            ("\"/var/tmp/x\" y", Some(Severity::High)),
            ("/bin/sh /tmp/x", Some(Severity::Medium)),
            ("sh -c '/tmp/x'", Some(Severity::Medium)),
            ("logger", None),
            ("/srv/tmp/x", None),
        ] {
            let text = Text::new(command.as_bytes());
            assert_eq!(replaceable(text, &survey), expected, "{command}");
        }
    }
}
