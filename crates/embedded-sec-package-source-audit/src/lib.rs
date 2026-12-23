#![doc = include_str!("../README.md")]
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(any(test, feature = "std"))]
extern crate std;

mod address;
mod apk;
mod apt;
mod command;
mod finding;
mod input;
mod names;
mod opkg;
mod place;
mod text;

pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use input::{ConfigFile, Coverage, Format, OpkgVariant, Setup, MAX_FILES, MAX_FILE_LEN};

use finding::Report;
use input::{Family, Files};

/// Judges files of opkg, apt and apk together.
///
/// The files can be given in any order; they are judged in the order in which the
/// package manager reads them. `N` is the number of findings that are stored. An empty
/// result does not mean that packages are safe, only that nothing listed in the README
/// was found.
#[must_use]
pub fn audit<const N: usize>(files: &[ConfigFile<'_>], setup: Setup) -> Findings<N> {
    let mut findings = Findings::new();
    let mut sink = |finding: Finding| findings.push(finding);
    judge(files, setup, &mut Report::new(&mut sink));
    findings
}

fn judge(files: &[ConfigFile<'_>], setup: Setup, report: &mut Report<'_>) {
    let refusal = if files.is_empty() {
        Some(FindingKind::NoFiles)
    } else if files.len() > MAX_FILES {
        Some(FindingKind::TooManyFiles)
    } else {
        None
    };
    if let Some(kind) = refusal {
        report.add_at(Place::EVERYWHERE, Severity::High, kind, None);
        return;
    }

    let files = Files::new(files, report);
    let has_all = setup.coverage == Coverage::AllFiles;
    if !has_all {
        report.add_at(
            Place::EVERYWHERE,
            Severity::Info,
            FindingKind::NotAllFiles,
            None,
        );
    }
    let is_complete = |family| has_all && files.is_whole(family);
    if files.has(Family::Opkg) {
        opkg::judge(&files, setup.opkg, is_complete(Family::Opkg), report);
    }
    if files.has(Family::Apt) {
        apt::judge(&files, is_complete(Family::Apt), report);
    }
    if files.has(Family::Apk) {
        apk::judge(&files, is_complete(Family::Apk), report);
    }
}
