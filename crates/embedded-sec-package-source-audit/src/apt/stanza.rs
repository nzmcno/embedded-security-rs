//! Sources of apt with fields and stanzas: `*.sources`.

use super::entry::{Entry, Form};
use crate::address::{judge_login, Sources};
use crate::finding::{FindingKind, Report, Severity};
use crate::names::{state, State};
use crate::text::{is_blank, split_once, trim, words, Lines};

pub(super) fn read(
    text: &[u8],
    is_unasked: bool,
    sources: &mut Sources,
    report: &mut Report<'_>,
) {
    let mut lines = Lines::new(text);
    loop {
        let mut ahead = lines.clone();
        let Some(first) = ahead.next() else {
            return;
        };
        if first.is_empty() || first.is_comment() {
            lines = ahead;
        } else {
            judge(&mut lines, first.number, is_unasked, sources, report);
        }
    }
}

/// Judges one stanza, and takes its lines and the empty one after it.
fn judge(
    lines: &mut Lines<'_>,
    first: u32,
    is_unasked: bool,
    sources: &mut Sources,
    report: &mut Report<'_>,
) {
    let is_enabled = is_enabled(lines.clone(), first, report);
    let mut entry = Entry::new();
    let mut has_types = false;
    let mut exposure: Option<Severity> = None;
    let mut has_tls = false;
    // The last field, and whether it is known.
    let mut field: &[u8] = b"";
    let mut is_known = false;

    for line in lines.by_ref() {
        let number = line.number;
        if line.is_comment() {
            continue;
        }
        if line.is_empty() {
            if !line.bytes.is_empty() {
                // Looks empty; whether it ends the stanza is not documented.
                report.add(number, Severity::Medium, FindingKind::LineBroken);
            }
            break;
        }
        let is_continued = line.bytes.first().is_some_and(|byte| is_blank(*byte));
        let value = if is_continued {
            line.bytes
        } else if let Some((name, value)) = split_once(line.bytes, b':') {
            field = trim(name);
            is_known = true;
            value
        } else {
            field = b"";
            line.bytes
        };
        if field.is_empty() {
            report.add(number, Severity::Medium, FindingKind::LineBroken);
            continue;
        }
        let value = trim(value);
        let is = |name: &str| field.eq_ignore_ascii_case(name.as_bytes());

        if !is_enabled {
            // A password in the file can be read all the same.
            for word in words(value).filter(|_| is("URIs")) {
                judge_login(word, number, report);
            }
        } else if is("Types") {
            for word in words(value) {
                has_types = true;
                if word != b"deb" && word != b"deb-src" {
                    report.add(number, Severity::Medium, FindingKind::LineBroken);
                }
            }
        } else if is("URIs") {
            for word in words(value) {
                if let Some(address) = entry.address(word, number, report) {
                    address.judge_way(number, report);
                    exposure = exposure.max(Some(address.exposure()));
                    has_tls |= address.is_tls();
                    sources.note_disc(&address);
                }
            }
        } else if is("Suites") {
            words(value).for_each(|word| entry.suite(word));
        } else if is("Components") {
            words(value).for_each(|_| entry.component());
        } else if !is_extension(field) && is_known {
            is_known = entry.option(Form::Field, field, value, number, report);
        }
    }

    if !is_enabled {
        return;
    }
    if !has_types || !entry.is_complete() {
        report.add(first, Severity::Medium, FindingKind::LineBroken);
    }
    if let Some(exposure) = exposure {
        sources.note(exposure, entry.is_trusted() && has_tls);
        entry.finish(first, exposure, is_unasked, sources, report);
    }
}

/// Whether the stanza is in use. It is, unless every `Enabled` clearly says no.
fn is_enabled(lines: Lines<'_>, first: u32, report: &mut Report<'_>) -> bool {
    let mut is_on = false;
    let mut is_off = false;
    for line in lines.take_while(|line| line.is_comment() || !line.is_empty()) {
        let Some((name, value)) = split_once(line.bytes, b':') else {
            continue;
        };
        if line.is_comment() || !trim(name).eq_ignore_ascii_case(b"enabled") {
            continue;
        }
        let value = trim(value);
        if state(value, true) == State::Safe {
            is_off = true;
        } else {
            is_on = true;
            if state(value, false) != State::Safe {
                report.add(line.number, Severity::Low, FindingKind::ValueUnclear);
            }
        }
    }
    let is_enabled = is_on || !is_off;
    if !is_enabled {
        report.add(first, Severity::Info, FindingKind::SourceDisabled);
    }
    is_enabled
}

/// Fields with `X-` are kept for programs other than apt.
fn is_extension(field: &[u8]) -> bool {
    field
        .get(..2)
        .is_some_and(|start| start.eq_ignore_ascii_case(b"x-"))
}
