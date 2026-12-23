//! Arguments of the ntpd of BusyBox, and the `server` lines of its `/etc/ntp.conf`.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::policy::{Policy, Program};
use crate::reader;
use crate::sources::{Minimum, Mix, Protection, Sources};
use crate::text;

/// Options with a value.
const WITH_VALUE: &[u8] = b"IkpS";

/// Options without a value and without a finding.
const NOT_JUDGED: &[u8] = b"dnNq";

pub(crate) fn audit(files: &[&[u8]], policy: &Policy, report: &mut dyn Report) {
    let mut state = State {
        sources: Sources::NONE,
        key_file: None,
        server: Tally::NONE,
        only_asks: Tally::NONE,
        first_line: None,
    };
    let mut waiting: Option<(u8, Place)> = None;
    for (place, line) in reader::contents(files, Program::BusyboxNtpd) {
        if place.file > 0 {
            state.first_line = Some(place);
            break;
        }
        if let Some((option, _)) = waiting.take() {
            state.value(place, option, line, report);
            continue;
        }
        let Some(mut letters) = line.strip_prefix(b"-").filter(|rest| !rest.is_empty()) else {
            report.add(Finding::new(Severity::Medium, FindingKind::WordUnknown).at(Some(place)));
            continue;
        };
        while let [letter, rest @ ..] = letters {
            letters = rest;
            match letter {
                b'l' => state.server.add(place, "-l"),
                b'w' => state.only_asks.add(place, "-w"),
                _ if WITH_VALUE.contains(letter) => {
                    if rest.is_empty() {
                        waiting = Some((*letter, place));
                    } else {
                        state.value(place, *letter, rest, report);
                    }
                    letters = &[];
                }
                _ if NOT_JUDGED.contains(letter) => {}
                _ => {
                    let finding = Finding::new(Severity::Medium, FindingKind::OptionUnknown);
                    report.add(finding.at(Some(place)));
                    // The rest may be a value.
                    letters = &[];
                }
            }
        }
    }
    if let Some((_, place)) = waiting {
        report.add(Finding::new(Severity::Medium, FindingKind::ValueMissing).at(Some(place)));
    }
    if state.sources.is_empty() {
        state.read_file(files, policy, report);
    } else if state.first_line.is_some() {
        // With `-p`, the file is not used.
        let finding = Finding::new(Severity::Low, FindingKind::WithoutEffect);
        report.add(finding.at(state.first_line));
    }
    state.judge(policy, report);
}

struct State {
    sources: Sources,
    key_file: Option<Place>,
    server: Tally,
    only_asks: Tally,
    /// First line of `/etc/ntp.conf`.
    first_line: Option<Place>,
}

impl State {
    fn value(&mut self, place: Place, option: u8, value: &[u8], report: &mut dyn Report) {
        match option {
            // `-I` includes `-l`.
            b'I' => self.server.add(place, "-I"),
            b'k' => {
                self.key_file = Some(place);
                reader::check_path(value, place, "-k", Severity::High, report);
            }
            b'S' => {
                let finding = Finding::new(Severity::Info, FindingKind::ProgramRuns);
                report.add(finding.at(Some(place)).option("-S"));
                reader::check_path(value, place, "-S", Severity::High, report);
            }
            _ => self.peer(place, value, report),
        }
    }

    /// Follows `-p [keyno:NUMBER:]PEER`.
    fn peer(&mut self, place: Place, value: &[u8], report: &mut dyn Report) {
        let mut protection = Protection::None;
        if let Some(rest) = value.strip_prefix(b"keyno:") {
            let number = rest.split(|byte| *byte == b':').next();
            if number.and_then(text::number).is_some_and(|key| key > 0) {
                protection = Protection::Good;
                self.sources.keyed.add(place, "-p");
            } else {
                let finding = Finding::new(Severity::Medium, FindingKind::ValueMalformed);
                report.add(finding.at(Some(place)).option("-p"));
            }
        }
        self.sources.add(place, "-p", protection, 1);
    }

    fn read_file(&mut self, files: &[&[u8]], policy: &Policy, report: &mut dyn Report) {
        if files.len() < 2 {
            let finding = Finding::new(policy.further_file(), FindingKind::ConfigurationNotSeen);
            report.add(finding.option("-p"));
        }
        let mut others = Tally::NONE;
        let mut unknown = Tally::NONE;
        for (place, line) in reader::contents(files, Program::BusyboxNtpd) {
            if place.file == 0 {
                continue;
            }
            let mut words = text::words(line);
            if words.next() != Some(b"server".as_slice()) {
                others.add_line(place);
                continue;
            }
            if words.next().is_none() {
                let finding = Finding::new(Severity::Medium, FindingKind::ValueMissing);
                report.add(finding.at(Some(place)).option("server"));
                continue;
            }
            // The manual page does not mention a key here.
            self.sources.add(place, "server", Protection::None, 1);
            if words.next().is_some() {
                unknown.add(place, "server");
            }
        }
        unknown.report(Severity::Medium, FindingKind::WordUnknown, report);
        others.report(Severity::Medium, FindingKind::WithoutEffect, report);
    }

    fn judge(&self, policy: &Policy, report: &mut dyn Report) {
        self.sources.report(Mix::Ignored, Minimum::DEFAULT, report);
        if self.key_file.is_none() {
            let kind = FindingKind::KeyUnusable;
            self.sources.keyed.report(Severity::Medium, kind, report);
        }
        let severity = policy.exposed(Severity::Medium);
        self.server.report(severity, FindingKind::ServerOpen, report);
        self.only_asks.report(Severity::Low, FindingKind::ClockNotSet, report);
        if self.only_asks.is_empty() {
            report.add(Finding::new(Severity::Info, FindingKind::StepUndocumented));
        }
    }
}
