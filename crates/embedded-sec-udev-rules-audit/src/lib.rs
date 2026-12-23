//! `embedded-sec-udev-rules-audit`: judges udev rules from the owner's embedded Linux
//! device. It says which rules open device files to every user, which programs they
//! start as root and with which text from a connected device, and which rules do not
//! work.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files, does not read `/sys` and talks to no daemon. Findings have
//! a kind, a severity, the position of the file and a line. They never contain text from
//! the input. Which devices exist is not known: rules are judged by their text, with a
//! table of usual names of device files. An empty result does not mean that devices are
//! protected.
//!
//! # Example
//!
//! ```
//! use embedded_sec_udev_rules_audit::{audit, DeviceKind, FindingKind, Findings, TextSource};
//!
//! let text = br#"
//! KERNEL=="mem", MODE="0666"
//! SUBSYSTEM=="block", ACTION=="add", RUN+="/bin/sh -c 'echo $attr{device/model} >> /run/disks'"
//! "#;
//! let findings: Findings<16> = audit(text);
//!
//! let open = FindingKind::WritableByAll(DeviceKind::Memory);
//! assert_eq!(findings.contains(open), Some(true));
//! let inserted = FindingKind::TextInShell(TextSource::Device);
//! assert_eq!(findings.contains(inserted), Some(true));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod command;
mod device;
mod finding;
mod input;
mod judge;
mod jumps;
mod lines;
mod pattern;
mod rule;
mod secret;
mod value;

pub use device::DeviceKind;
pub use finding::{Finding, FindingKind, Findings, Place, Severity, TextSource};
pub use input::{RulesFile, MAX_FILES, MAX_FILE_LEN};

use finding::Report;
use judge::{judge_file, Closed};

/// Audits the text of one rules file.
///
/// At most `N` findings are stored. See [`Findings::dropped`].
#[must_use]
pub fn audit<const N: usize>(text: &[u8]) -> Findings<N> {
    let mut findings = Findings::new();
    let mut sink = |finding: Finding| findings.push(finding);
    judge_file(text, &mut Closed::new(), &mut Report::new(&mut sink, None));
    findings
}

/// Audits several rules files in the order in which udev reads them.
///
/// The position in the slice is the number of the file in findings. Supply the files of
/// all rules directories: a file with the same name in a directory of higher rank
/// replaces another one, which is then not judged. At most [`MAX_FILES`] files of
/// [`MAX_FILE_LEN`] bytes are evaluated; more give a finding.
#[must_use]
pub fn audit_files<const N: usize>(files: &[RulesFile<'_>]) -> Findings<N> {
    let mut findings = Findings::new();
    let mut sink = |finding: Finding| findings.push(finding);
    if files.is_empty() {
        Report::new(&mut sink, None).add(Severity::High, FindingKind::NoFiles);
    } else if files.len() > MAX_FILES {
        Report::new(&mut sink, None).add(Severity::High, FindingKind::TooManyFiles);
    } else {
        judge_files(files, &mut sink);
    }
    findings
}

fn judge_files(files: &[RulesFile<'_>], sink: &mut dyn FnMut(Finding)) {
    let mut closed = Closed::new();
    // The file that counts among those with the same name.
    let mut first: Option<usize> = None;
    let mut previous = None;
    while let Some(index) = input::next_file(files, previous) {
        previous = Some(index);
        let Some(file) = files.get(index) else {
            break;
        };
        let mut report = Report::new(&mut *sink, Some(index));
        if !file.is_read() {
            report.add(Severity::Medium, FindingKind::FileNotRead);
            continue;
        }
        let same = first
            .and_then(|first| files.get(first).map(|other| (first, other)))
            .filter(|(_, other)| other.base() == file.base());
        if let Some((position, other)) = same {
            let place = Some(Place {
                file: Some(position),
                line: None,
            });
            if other.rank() < file.rank() && file.rank() < input::UNKNOWN {
                report.add_related(Severity::Info, FindingKind::FileReplaced, place);
                continue;
            }
            report.add_related(Severity::Medium, FindingKind::FileRepeated, place);
        } else {
            first = Some(index);
        }
        judge_file(file.text, &mut closed, &mut report);
    }
}
