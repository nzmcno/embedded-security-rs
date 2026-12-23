//! apk of Alpine, and of OpenWrt since 25.12.

use crate::address::{judge_login, read, Address, Sources};
use crate::finding::{FindingKind, Place, Report, Severity};
use crate::input::{Files, Format};
use crate::names::resembles;
use crate::place;
use crate::text::{split_once, split_word, trim, Lines};

/// Options that decide about a check.
const DECISIVE: [&str; 4] = [
    "allow-untrusted",
    "check-certificate",
    "no-check-certificate",
    "keys-dir",
];

/// Other options of the manual, without `no-`. They are not judged.
const OTHER: [&str; 31] = [
    "arch",
    "cache",
    "cache-max-age",
    "cache-packages",
    "cache-predownload",
    "clean-protected",
    "commit-hooks",
    "force-binary-stdout",
    "force-refresh",
    "initramfs-diskless-boot",
    "interactive",
    "legacy-info",
    "logfile",
    "network",
    "overlay-from-stdin",
    "preserve-env",
    "pretty-print",
    "preupgrade-depends",
    "print-arch",
    "progress",
    "progress-fd",
    "purge",
    "quiet",
    "root-tmpfs",
    "scripts",
    "simulate",
    "sync",
    "timeout",
    "update-cache",
    "verbose",
    "wait",
];

struct Apk {
    sources: Sources,
    /// Where signatures are switched off.
    untrusted: Option<Place>,
    certificate_off: Option<Place>,
    /// The first source without tag from a branch in development, and from a stable one.
    development: Option<Place>,
    stable: Option<Place>,
}

impl Apk {
    fn read_config(&mut self, text: &[u8], report: &mut Report<'_>) {
        for line in Lines::new(text) {
            let content = trim(line.bytes);
            if content.is_empty() || content.starts_with(b"#") {
                continue;
            }
            let number = line.number;
            let option = content.strip_prefix(b"--").unwrap_or(content);
            if option.len() != content.len() {
                report.add(number, Severity::Medium, FindingKind::LineBroken);
            }
            let (first, rest) = split_word(option);
            let (name, value) = match split_once(first, b'=') {
                Some((name, value)) => (name, Some(value)),
                None => (first, Some(rest).filter(|rest| !rest.is_empty())),
            };
            self.option(name, value, number, report);
        }
    }

    fn option(&mut self, name: &[u8], value: Option<&[u8]>, line: u32, report: &mut Report<'_>) {
        let path = value.unwrap_or_default();
        match (name, value) {
            // The manual gives no value for the first, and with `no-` none is needed. Only
            // `no` can mean that they are off; every other value counts as on.
            (b"allow-untrusted" | b"no-check-certificate", Some(b"no")) => {
                report.add(line, Severity::Medium, FindingKind::ValueUnclear);
            }
            (b"allow-untrusted" | b"no-check-certificate", _) => {
                if value.is_some_and(|value| value != b"yes") {
                    report.add(line, Severity::Medium, FindingKind::ValueUnclear);
                }
                let place = Some(report.place(line));
                if name == b"allow-untrusted" {
                    self.untrusted = place;
                } else {
                    self.certificate_off = place;
                }
            }
            (b"check-certificate", None | Some(b"yes")) => {}
            (b"check-certificate", Some(b"no")) => {
                self.certificate_off = Some(report.place(line));
            }
            (b"check-certificate", Some(_)) => {
                report.add(line, Severity::Medium, FindingKind::ValueUnclear);
            }
            (b"keys-dir", _) => {
                report.add(line, Severity::Low, FindingKind::PlacesChanged);
                place::judge(path, line, Severity::High, report);
            }
            (b"repositories-file" | b"repository-config" | b"root", _) => {
                report.add(line, Severity::Low, FindingKind::PlacesChanged);
                judge_login(path, line, report);
                place::judge(path, line, Severity::High, report);
            }
            (b"repository", _) => {
                self.source(path, false, line, report);
            }
            (b"cache-dir", _) => place::judge(path, line, Severity::Low, report),
            (b"uvol-manager", _) => crate::command::judge(path, line, report),
            _ if is_other(name) => {}
            (b"force", _) | ([b'f', b'o', b'r', b'c', b'e', b'-', ..], _) => {
                report.add(line, Severity::Low, FindingKind::ForceOption);
            }
            _ if resembles(name, DECISIVE) => {
                report.add(line, Severity::Medium, FindingKind::OptionMisspelt);
            }
            _ => report.add(line, Severity::Low, FindingKind::OptionUnknown),
        }
    }

    fn read_repositories(&mut self, text: &[u8], report: &mut Report<'_>) {
        for line in Lines::new(text) {
            let content = trim(line.bytes);
            if content.is_empty() || content.starts_with(b"#") {
                continue;
            }
            let number = line.number;
            let (first, mut rest) = split_word(content);
            if first == b"set" {
                judge_variable(rest, number, report);
                continue;
            }
            let is_index = first == b"ndx";
            if !is_index && first != b"v2" && first != b"v3" {
                rest = content;
            }
            let (word, after) = split_word(rest);
            let is_tagged = word.starts_with(b"@");
            let (address, components) = if is_tagged {
                split_word(after)
            } else {
                (word, after)
            };
            if is_index && !components.is_empty() {
                report.add(number, Severity::Medium, FindingKind::LineBroken);
            }
            if self.source(address, is_tagged, number, report) && is_tagged {
                report.add(number, Severity::Info, FindingKind::TaggedSource);
            }
        }
    }

    /// Returns whether the address could be read.
    fn source(
        &mut self,
        text: &[u8],
        is_tagged: bool,
        line: u32,
        report: &mut Report<'_>,
    ) -> bool {
        // Variables are not replaced; one can stand for a whole address.
        if text.starts_with(b"$") {
            judge_login(text, line, report);
            self.sources.note(Severity::High, false);
        } else {
            let address = if text.starts_with(b"/") {
                Address::local(text)
            } else if let Some(address) = read(text, line, report) {
                address
            } else {
                return false;
            };
            address.judge_way(line, report);
            self.sources.note(address.exposure(), false);
        }
        if !is_tagged {
            let place = report.place(line);
            for part in text.split(|byte| *byte == b'/') {
                match branch(part) {
                    Some(Branch::Development) => {
                        self.development.get_or_insert(place);
                    }
                    Some(Branch::Stable) => {
                        self.stable.get_or_insert(place);
                    }
                    None => {}
                }
            }
        }
        true
    }

    fn finish(&self, is_complete: bool, report: &mut Report<'_>) {
        let high = self.sources.limit(Severity::High, is_complete);
        if let Some(place) = self.untrusted {
            report.add_at(place, high, FindingKind::NoSignatureCheck, None);
        }
        if let Some(place) = self.certificate_off {
            let severity = if self.untrusted.is_some() {
                high
            } else {
                Severity::Low
            };
            report.add_at(place, severity, FindingKind::CertificateNotChecked, None);
        }
        if let (Some(place), Some(_)) = (self.development, self.stable) {
            report.add_at(
                place,
                Severity::Low,
                FindingKind::MixedBranches,
                self.stable,
            );
        }
        self.sources.finish(is_complete, report);
    }
}

fn is_other(name: &[u8]) -> bool {
    let name = name.strip_prefix(b"no-").unwrap_or(name);
    OTHER.iter().any(|other| other.as_bytes() == name)
}

/// `[-default] NAME=VALUE`. A value can be an address.
fn judge_variable(text: &[u8], line: u32, report: &mut Report<'_>) {
    let text = match split_word(text) {
        (b"-default", rest) => rest,
        _ => text,
    };
    let Some((name, value)) = split_once(text, b'=') else {
        report.add(line, Severity::Medium, FindingKind::LineBroken);
        return;
    };
    let is_name = name.first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && !name.starts_with(b"APK_");
    if !is_name {
        report.add(line, Severity::Medium, FindingKind::LineBroken);
    }
    judge_login(value, line, report);
    if let Some(address) = Address::parse(value) {
        address.judge_way(line, report);
    }
}

enum Branch {
    Development,
    Stable,
}

/// The branch that a part of an address names, with the usual names of Alpine and
/// OpenWrt.
fn branch(part: &[u8]) -> Option<Branch> {
    match part {
        b"edge" | b"snapshots" => Some(Branch::Development),
        b"latest-stable" | b"releases" => Some(Branch::Stable),
        [b'v', digit, ..] if digit.is_ascii_digit() => Some(Branch::Stable),
        _ => None,
    }
}

pub(crate) fn judge(files: &Files<'_, '_>, is_complete: bool, report: &mut Report<'_>) {
    let mut apk = Apk {
        sources: Sources::new(),
        untrusted: None,
        certificate_off: None,
        development: None,
        stable: None,
    };
    for (index, text) in files.sorted(Format::ApkConfig) {
        report.open(index);
        apk.read_config(text, report);
    }
    for (index, text) in files.sorted(Format::ApkRepositories) {
        report.open(index);
        apk.read_repositories(text, report);
    }
    apk.finish(is_complete, report);
}
