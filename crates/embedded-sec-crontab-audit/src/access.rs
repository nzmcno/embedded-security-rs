//! `cron.allow` and `cron.deny`: who may have a crontab.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::input::{File, FileKind};

/// Most names of a list that are compared.
const MAX_NAMES: usize = 256;

/// The names of a list with their lines. Empty lines and lines with `#` in front are
/// left out.
fn names(text: &[u8]) -> impl Iterator<Item = (u32, &[u8])> + '_ {
    (1u32..)
        .zip(text.split(|&byte| byte == b'\n'))
        .map(|(line, name)| (line, name.trim_ascii()))
        .filter(|(_, name)| !name.is_empty() && !name.starts_with(b"#"))
}

/// Whether the line can be the name of an account. `ALL` is not a wildcard.
fn is_name(name: &[u8]) -> bool {
    name != b"ALL"
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.@\\+$".contains(byte))
}

/// Judges the first text of each kind. For others there is a finding.
pub(crate) fn judge(files: &[File<'_>], report: &mut dyn Report) {
    let mut allow: Option<(usize, &[u8])> = None;
    let mut deny: Option<(usize, &[u8])> = None;
    for (index, file) in files.iter().enumerate() {
        let (slot, severity) = match file.kind {
            FileKind::Allow => (&mut allow, Severity::Low),
            // Somebody is not kept out.
            FileKind::Deny => (&mut deny, Severity::Medium),
            _ => continue,
        };
        if slot.is_some() {
            let place = Place {
                file: index,
                line: 1,
            };
            report.add(Finding::new(Severity::Medium, FindingKind::LimitReached).at(place));
            continue;
        }
        *slot = Some((index, file.text));
        let wrong = names(file.text).find(|(_, name)| !is_name(name));
        if let Some((line, _)) = wrong {
            let place = Place { file: index, line };
            report.add(Finding::new(severity, FindingKind::AccessLine).at(place));
        }
        if let Some((line, _)) = names(file.text).nth(MAX_NAMES) {
            let place = Place { file: index, line };
            report.add(Finding::new(Severity::Low, FindingKind::LimitReached).at(place));
        }
    }
    let Some((file, denied)) = deny else { return };
    let start = Place { file, line: 1 };
    let Some((_, allowed)) = allow else {
        report.add(Finding::new(Severity::Info, FindingKind::AccessOpen).at(start));
        return;
    };
    if names(denied).next().is_none() {
        return;
    }
    report.add(Finding::new(Severity::Low, FindingKind::AccessIgnored).at(start));
    let both = names(denied)
        .take(MAX_NAMES)
        .find(|(_, name)| names(allowed).take(MAX_NAMES).any(|(_, other)| other == *name));
    if let Some((line, _)) = both {
        let place = Place { file, line };
        report.add(Finding::new(Severity::Medium, FindingKind::AccessConflict).at(place));
    }
}
