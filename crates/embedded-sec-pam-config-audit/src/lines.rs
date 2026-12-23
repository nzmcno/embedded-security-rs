//! Problems of the texts and their lines, each reported once per text, whatever
//! service uses the line.

use crate::control::Control;
use crate::files::{Files, Set};
use crate::finding::{Finding, FindingKind, Place, Report, Severity, Stack, Tally};
use crate::options::ModuleLine;
use crate::policy::{Policy, Version};
use crate::stack::Line;
use crate::text::{is_utf16, misleading, Rule, Rules};

/// Since this version, rules can be longer, and blank lines end them.
const NEW_READER: Version = Version::new(1, 6, 0);
/// Bytes of a rule, with its comment, that older versions could not read in one piece.
/// They took the rest as a new rule.
const OLD_LIMIT: usize = 1024;

/// Looks at all lines. Returns the texts that others include, for each type.
pub(crate) fn audit(files: &Files<'_>, policy: &Policy, report: &mut dyn Report) -> [Set; 4] {
    let mut included = [Set::default(); 4];
    for file in 0..files.len() {
        let start = Place { file, line: 1 };
        let whole = files.whole_text(file);
        let Some(text) = files.text(file) else {
            let kind = if is_utf16(whole) {
                FindingKind::Utf16
            } else {
                FindingKind::LimitReached
            };
            report.add(Finding::new(Severity::High, kind).at(start));
            continue;
        };
        if text.len() < whole.len() {
            let place = Place {
                file,
                line: line_at_end(text),
            };
            report.add(Finding::new(Severity::High, FindingKind::NulByte).at(place));
        }
        if files.is_overridden(file) {
            let severity = if files.is_overridden_in_doubt(file) {
                Severity::Medium
            } else {
                Severity::Info
            };
            report.add(Finding::new(severity, FindingKind::FileOverridden).at(start));
        }
        characters(file, text, report);
        if policy.may_be_before(NEW_READER) {
            comments(file, text, report);
        }
        rules(files, file, text, policy, &mut included, report);
    }
    included
}

/// Number of the line in which a text ends.
fn line_at_end(text: &[u8]) -> u32 {
    let ends = text.iter().filter(|byte| **byte == b'\n').count();
    u32::try_from(ends).map_or(u32::MAX, |ends| ends.saturating_add(1))
}

fn characters(file: usize, text: &[u8], report: &mut dyn Report) {
    let mut tally = Tally::default();
    let mut line = 1_u32;
    let mut rest = text;
    while let Some((first, after)) = rest.split_first() {
        if *first == b'\n' {
            line = line.saturating_add(1);
        }
        let len = misleading(rest);
        if len.is_some() {
            tally.add(Place { file, line });
        }
        rest = rest.get(len.unwrap_or(1)..).unwrap_or(after);
    }
    tally.report(Severity::Medium, FindingKind::MisleadingCharacter, report);
}

/// Lines with nothing but a comment, of which old versions read the end as a rule.
fn comments(file: usize, text: &[u8], report: &mut dyn Report) {
    let mut tally = Tally::default();
    for (line, bytes) in (1_u32..).zip(text.split(|byte| *byte == b'\n')) {
        let first = bytes.iter().find(|byte| !matches!(**byte, b' ' | b'\t'));
        if first == Some(&b'#') && bytes.len() >= OLD_LIMIT {
            tally.add(Place { file, line });
        }
    }
    tally.report(Severity::High, FindingKind::LineLong, report);
}

fn rules(
    files: &Files<'_>,
    file: usize,
    text: &[u8],
    policy: &Policy,
    included: &mut [Set; 4],
    report: &mut dyn Report,
) {
    let is_conf = files.is_conf(file);
    let mut is_empty = true;
    let mut carriage_returns = Tally::default();
    let mut debian = Tally::default();
    for rule in Rules::new(text) {
        is_empty = false;
        let place = Place {
            file,
            line: rule.line,
        };
        if rule.is_open {
            report.add(Finding::new(Severity::High, FindingKind::LineOpen).at(place));
            continue;
        }
        shape(&rule, place, policy, report);
        if rule.has_carriage_return() {
            carriage_returns.add(place);
        }
        let mut words = rule.words();
        if is_conf {
            words.next();
        }
        let line = Line::read(words);
        if line.is_debian {
            debian.add(place);
        }
        if let Some(target) = names(&line, place, files, report) {
            for stack in Stack::ALL {
                // An unknown type belongs to `auth`.
                if line.is_debian || line.stack.unwrap_or(Stack::Auth) == stack {
                    if let Some(set) = included.get_mut(stack.index()) {
                        set.insert(target);
                    }
                }
            }
        }
        if let (Control::Rule(_) | Control::Unknown, Some(module)) = (line.control, line.target) {
            let mut module_line = ModuleLine {
                place,
                stack: line.stack,
                args: line.args,
                policy,
                report: &mut *report,
            };
            module_line.audit(&module, !rule.has_carriage_return());
        }
    }
    if is_empty {
        let place = Place { file, line: 1 };
        report.add(Finding::new(Severity::Medium, FindingKind::FileEmpty).at(place));
    }
    carriage_returns.report(Severity::High, FindingKind::CarriageReturn, report);
    debian.report(Severity::Low, FindingKind::IncludeDebian, report);
}

/// Problems with the form of a rule, before its words are looked at.
fn shape(rule: &Rule<'_>, place: Place, policy: &Policy, report: &mut dyn Report) {
    let has_old_reader = policy.may_be_before(NEW_READER);
    // High: what an old version reads instead is not judged.
    if rule.is_joined && has_old_reader {
        report.add(Finding::new(Severity::High, FindingKind::LineJoined).at(place));
    }
    if rule.size >= OLD_LIMIT && has_old_reader {
        report.add(Finding::new(Severity::High, FindingKind::LineLong).at(place));
    }
    if rule.words().has(|word| word.is_open) {
        report.add(Finding::new(Severity::High, FindingKind::BracketOpen).at(place));
    }
}

/// Checks the type, the control and whether the line names a module or file. Returns
/// the text that it includes.
fn names(
    line: &Line<'_>,
    place: Place,
    files: &Files<'_>,
    report: &mut dyn Report,
) -> Option<usize> {
    let mut add = |kind| {
        let mut finding = Finding::new(Severity::High, kind).at(place);
        finding.stack = line.stack;
        report.add(finding);
    };
    if line.stack.is_none() && !line.is_debian {
        add(FindingKind::TypeUnknown);
    }
    if matches!(line.control, Control::Unknown) {
        add(FindingKind::ControlUnknown);
    }
    let Some(target) = line.target else {
        add(FindingKind::ModuleMissing);
        return None;
    };
    if !matches!(line.control, Control::Include | Control::Substack) {
        return None;
    }
    let text = files.included(&target);
    if text.is_none() {
        add(FindingKind::IncludeNotSeen);
    }
    text
}
