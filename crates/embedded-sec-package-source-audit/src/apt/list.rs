//! Sources of apt with one line for each: `*.list`.

use super::entry::{Entry, Form};
use crate::address::Sources;
use crate::finding::{FindingKind, Report, Severity};
use crate::text::{is_blank, split_once, split_word, trim, words, Lines};

pub(super) fn read(
    text: &[u8],
    is_unasked: bool,
    sources: &mut Sources,
    report: &mut Report<'_>,
) {
    for line in Lines::new(text) {
        let content = split_once(line.bytes, b'#').map_or(line.bytes, |(before, _)| before);
        let content = trim(content);
        if !content.is_empty() && !judge(content, line.number, is_unasked, sources, report) {
            report.add(line.number, Severity::Medium, FindingKind::LineBroken);
        }
    }
}

/// Returns false if the line cannot be read as the manual describes it.
fn judge(
    text: &[u8],
    line: u32,
    is_unasked: bool,
    sources: &mut Sources,
    report: &mut Report<'_>,
) -> bool {
    let (kind, mut rest) = split_word(text);
    if kind != b"deb" && kind != b"deb-src" {
        return false;
    }
    let mut entry = Entry::new();
    let mut is_readable = true;
    if let Some(inside) = rest.strip_prefix(b"[") {
        let Some((options, behind)) = split_once(inside, b']') else {
            return false;
        };
        for word in words(options) {
            match split_once(word, b'=') {
                Some((name, value)) => {
                    entry.option(Form::OneLine, name, value, line, report);
                }
                None => is_readable = false,
            }
        }
        rest = trim(behind);
    }

    let (address, rest) = split_address(rest);
    let mut others = words(rest);
    if let Some(suite) = others.next() {
        entry.suite(suite);
    }
    if others.next().is_some() {
        entry.component();
    }
    let Some(address) = entry.address(address, line, report) else {
        // Reported where it was read.
        return is_readable;
    };
    address.judge_way(line, report);
    let exposure = address.exposure();
    sources.note(exposure, entry.is_trusted() && address.is_tls());
    sources.note_disc(&address);
    entry.finish(line, exposure, is_unasked, sources, report);
    is_readable && entry.is_complete()
}

/// The names of discs can have blanks between square brackets.
fn split_address(text: &[u8]) -> (&[u8], &[u8]) {
    let mut is_inside = false;
    let end = text
        .iter()
        .position(|byte| {
            match byte {
                b'[' => is_inside = true,
                b']' => is_inside = false,
                _ => {}
            }
            is_blank(*byte) && !is_inside
        })
        .unwrap_or(text.len());
    text.split_at_checked(end).unwrap_or_default()
}
