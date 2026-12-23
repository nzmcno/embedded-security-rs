//! The audit of sudoers files as a whole.

use crate::defaults::Globals;
use crate::finding::Severity::{High, Low, Medium};
use crate::finding::{Finding, FindingKind, Place, Report, Tally};
use crate::include::{walk, Silent};
use crate::judge::Tallies;
use crate::policy::{File, Policy, Program, Version};
use crate::rules::{Audit, Collector};
use crate::text::{is_utf16, odd_characters};

/// Versions with which every user becomes root, first and last.
const VULNERABLE: [(Version, Version); 4] = [
    // CVE-2021-3156
    (Version::new(1, 7, 7, 0), Version::new(1, 7, 10, 9)),
    (Version::new(1, 8, 2, 0), Version::new(1, 8, 31, 2)),
    (Version::new(1, 9, 0, 0), Version::new(1, 9, 5, 1)),
    // CVE-2025-32463
    (Version::new(1, 9, 14, 0), Version::new(1, 9, 17, 0)),
];

pub(crate) fn audit(files: &[File<'_>], policy: &Policy<'_>, report: &mut dyn Report) {
    if files.is_empty() {
        report.add(Finding::new(High, FindingKind::NothingSupplied));
        return;
    }
    characters(files.iter().map(|file| file.text), report);
    version(policy.program, report);

    let mut tallies = Tallies::new();
    let mut collector = Collector::new(policy.program);
    let statements = walk(files, policy, &mut collector, report, &mut tallies);
    if statements == 0 {
        report.add(Finding::new(Low, FindingKind::NoEntries));
    } else {
        missing(&collector.globals, policy.program, report);
    }

    let mut audit = Audit::new(policy, collector, tallies, report);
    walk(files, policy, &mut audit, &mut Silent, &mut Tallies::new());
    audit.finish();
}

/// Checks the bytes of the texts.
pub(crate) fn characters<'a>(texts: impl Iterator<Item = &'a [u8]>, report: &mut dyn Report) {
    let mut nul = Tally::NONE;
    let mut misleading = Tally::NONE;
    for (file, text) in texts.enumerate() {
        let start = Place { file, line: 1 };
        if is_utf16(text) {
            report.add(Finding::new(High, FindingKind::Utf16).at(start));
            continue;
        }
        let rest = match text.strip_prefix(b"\xEF\xBB\xBF") {
            Some(rest) => {
                report.add(Finding::new(Medium, FindingKind::ByteOrderMark).at(start));
                rest
            }
            None => text,
        };
        odd_characters(rest, |line, is_nul| {
            let tally = if is_nul { &mut nul } else { &mut misleading };
            tally.add(Place { file, line });
        });
    }
    nul.report(Medium, FindingKind::NulByte, report);
    misleading.report(Medium, FindingKind::MisleadingCharacter, report);
}

fn version(program: Program, report: &mut dyn Report) {
    match program {
        Program::Unknown => report.add(Finding::new(Low, FindingKind::VersionUnknown)),
        Program::Sudo(_) => {
            let is_vulnerable = VULNERABLE
                .iter()
                .any(|&(first, last)| program.may_be_within(first, last));
            if is_vulnerable {
                report.add(Finding::new(High, FindingKind::VersionVulnerable));
            }
        }
        Program::SudoRs => {}
    }
}

/// Protections that no text switches on.
fn missing(globals: &Globals, program: Program, report: &mut dyn Report) {
    if globals.secure_path.is_none() {
        report.add(Finding::new(Medium, FindingKind::PathMissing));
    }
    if globals.pty.is_none() && program.may_be_before(Version::new(1, 9, 14, 0)) {
        report.add(Finding::new(Low, FindingKind::PtyOff));
    }
}
