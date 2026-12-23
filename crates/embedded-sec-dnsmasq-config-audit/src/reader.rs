//! Goes through the texts: once to check the syntax and to note which options are
//! there, later for the values of single options.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::options::{self, Entry, Form};
use crate::policy::{Policy, Version};
use crate::text::{self, Line, Word};

const UTF8_MARK: &[u8] = b"\xEF\xBB\xBF";

/// An option that dnsmasq uses, as far as this crate can tell.
#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) place: Place,
    entry: &'static Entry,
    /// Empty if there is none.
    pub(crate) value: Word<'a>,
}

impl<'a> Setting<'a> {
    pub(crate) const fn name(&self) -> &'static str {
        self.entry.name
    }

    /// The parts between commas, without empty ones.
    pub(crate) fn items(&self) -> impl Iterator<Item = Word<'a>> + 'a {
        self.value.split(b',').filter(|item| !item.is_empty())
    }

    pub(crate) const fn finding(&self, severity: Severity, kind: FindingKind) -> Finding {
        Finding::new(severity, kind)
            .at(Some(self.place))
            .option(self.entry.name)
    }
}

/// The lines of one text with their numbers.
fn lines_of<'a>(file: usize, text: &'a [u8]) -> impl Iterator<Item = (Place, &'a [u8])> + 'a {
    let text = text.strip_prefix(UTF8_MARK).unwrap_or(text);
    let numbers = (1..u32::MAX).chain(core::iter::repeat(u32::MAX));
    numbers
        .zip(text.split(|byte| *byte == b'\n'))
        .map(move |(line, raw)| (Place { file, line }, raw))
}

/// All settings of all texts, in order. Lines that [`check`] reports as not judged
/// are left out.
pub(crate) fn settings<'a>(files: &'a [&'a [u8]]) -> impl Iterator<Item = Setting<'a>> + 'a {
    files
        .iter()
        .enumerate()
        .filter(|(_, text)| !text::is_utf16(text))
        .flat_map(|(file, text)| lines_of(file, text))
        .filter(|(_, raw)| !raw.contains(&0))
        .filter_map(|(place, raw)| {
            let line = Line::parse(raw)?;
            let entry = options::TABLE.get(options::position(line.name)?)?;
            let value = line.value.unwrap_or(Word::EMPTY);
            is_used(entry, value).then_some(Setting {
                place,
                entry,
                value,
            })
        })
}

/// The settings of one option.
pub(crate) fn named<'a>(
    files: &'a [&'a [u8]],
    name: &'static str,
) -> impl Iterator<Item = Setting<'a>> + 'a {
    settings(files).filter(move |setting| setting.name() == name)
}

fn is_used(entry: &Entry, value: Word<'_>) -> bool {
    match entry.form {
        Form::Flag | Form::Optional => true,
        Form::Value | Form::Switch | Form::Number => !value.is_empty(),
        Form::Command => false,
    }
}

/// First place of every option.
pub(crate) struct Seen {
    first: [Option<Place>; options::COUNT],
    /// First option of [`options::LIMITS`] without a value.
    empty_limit: Option<Place>,
}

impl Seen {
    /// `name` has to be in the table of options.
    pub(crate) fn place(&self, name: &str) -> Option<Place> {
        let position = options::position(name.as_bytes());
        debug_assert!(position.is_some(), "unknown option in the crate");
        self.first.get(position?).copied().flatten()
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.place(name).is_some()
    }

    /// First of these options, in the order of `names`.
    pub(crate) fn any(&self, names: &[&str]) -> Option<Place> {
        names.iter().find_map(|name| self.place(name))
    }

    /// What switches `local-service` off. A line without a value does not limit
    /// anything, but it can still count as given.
    pub(crate) fn limit(&self) -> Option<Place> {
        self.any(&options::LIMITS).or(self.empty_limit)
    }

    /// Reports a finding about an option at its first place, if it is there.
    pub(crate) fn report(
        &self,
        option: &'static str,
        severity: Severity,
        kind: FindingKind,
        report: &mut dyn Report,
    ) {
        if let Some(place) = self.place(option) {
            report.add(Finding::new(severity, kind).at(Some(place)).option(option));
        }
    }

    /// Returns the first place, if there was one before.
    fn record(&mut self, position: usize, place: Place) -> Option<Place> {
        let slot = self.first.get_mut(position)?;
        let before = *slot;
        if before.is_none() {
            *slot = Some(place);
        }
        before
    }
}

/// Reports everything about characters, syntax, names and the form of values.
pub(crate) fn check(files: &[&[u8]], policy: &Policy<'_>, report: &mut dyn Report) -> Seen {
    let mut seen = Seen {
        first: [None; options::COUNT],
        empty_limit: None,
    };
    let mut nul = Tally::NONE;
    let mut carriage_return = Tally::NONE;
    let mut misleading = Tally::NONE;
    let mut newer = Tally::NONE;
    for (file, text) in files.iter().enumerate() {
        let start = Some(Place { file, line: 1 });
        if text::is_utf16(text) {
            report.add(Finding::new(Severity::High, FindingKind::Utf16).at(start));
            continue;
        }
        if text.starts_with(UTF8_MARK) {
            report.add(Finding::new(Severity::Medium, FindingKind::ByteOrderMark).at(start));
        }
        let mut is_empty = true;
        for (place, raw) in lines_of(file, text) {
            if raw.contains(&0) {
                nul.add(place);
                is_empty = false;
                continue;
            }
            if raw.ends_with(b"\r") {
                carriage_return.add(place);
            }
            if text::is_misleading(raw) {
                misleading.add(place);
            }
            if let Some(line) = Line::parse(raw) {
                is_empty = false;
                check_line(&line, place, policy, &mut seen, &mut newer, report);
            }
        }
        if is_empty {
            report.add(Finding::new(Severity::Low, FindingKind::NoSettings).at(start));
        }
    }
    nul.report(Severity::High, FindingKind::NulByte, report);
    misleading.report(Severity::Medium, FindingKind::MisleadingCharacter, report);
    carriage_return.report(Severity::Low, FindingKind::CarriageReturn, report);
    newer.report(Severity::Info, FindingKind::OptionVersion, report);
    seen
}

fn check_line(
    line: &Line<'_>,
    place: Place,
    policy: &Policy<'_>,
    seen: &mut Seen,
    newer: &mut Tally,
    report: &mut dyn Report,
) {
    let mut add = |severity, kind| report.add(Finding::new(severity, kind).at(Some(place)));
    if line.open_quote {
        add(Severity::Medium, FindingKind::QuoteOpen);
    }
    if line.unknown_escape {
        add(Severity::Low, FindingKind::EscapeUnknown);
    }
    let position = options::position(line.name);
    let Some((position, entry)) = position.and_then(|at| Some((at, options::TABLE.get(at)?))) else {
        let kind = if line.name.starts_with(b"-") {
            FindingKind::OptionDashes
        } else {
            FindingKind::OptionUnknown
        };
        add(Severity::Medium, kind);
        return;
    };

    let value = line.value.unwrap_or(Word::EMPTY);
    let setting = Setting {
        place,
        entry,
        value,
    };
    match entry.form {
        Form::Command => {
            report.add(setting.finding(Severity::Medium, FindingKind::OptionCommand));
            return;
        }
        Form::Flag if line.value.is_some() => {
            report.add(setting.finding(Severity::Medium, FindingKind::ValueUnexpected));
        }
        Form::Value | Form::Number if value.is_empty() => {
            report.add(setting.finding(Severity::Medium, FindingKind::ValueMissing));
            if options::LIMITS.contains(&entry.name) {
                seen.empty_limit = seen.empty_limit.or(Some(place));
            }
        }
        Form::Number if value.number().is_none() => {
            report.add(setting.finding(Severity::Medium, FindingKind::ValueMalformed));
        }
        _ => {}
    }
    match policy.version() {
        Some(version) if version < Version::new(2, entry.since) => {
            report.add(setting.finding(Severity::Medium, FindingKind::OptionVersion));
        }
        // The manual page of 2.80 is the oldest that was compared.
        None if entry.since > 80 => newer.add(place),
        _ => {}
    }
    if is_used(entry, value) {
        if let Some(first) = seen.record(position, place).filter(|_| entry.once) {
            report.add(
                setting
                    .finding(Severity::Medium, FindingKind::OptionRepeated)
                    .related(Some(first)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::vec::Vec;

    #[test]
    fn settings_keep_their_place() {
        let files: [&[u8]; 3] = [
            b"# a\ninterface=a, b ,\nunknown=1\nport=\n",
            b"\xFF\xFEa\0",
            b"\xEF\xBB\xBFdnssec\nport=\0\nport=5",
        ];
        let found: Vec<_> = settings(&files)
            .map(|setting| (setting.name(), setting.place.file, setting.place.line))
            .collect();
        assert_eq!(found, [("interface", 0, 2), ("dnssec", 2, 1), ("port", 2, 3)]);
        assert_eq!(named(&files, "interface").flat_map(|setting| setting.items()).count(), 2);
    }

    #[test]
    fn first_places() {
        let files: [&[u8]; 1] = [b"user=a\nuser=b\nport=\nno-hosts\nno-hosts\n"];
        let mut findings = Findings::<8>::new();
        let seen = check(&files, &Policy::new(&[], &[]), &mut findings);
        assert_eq!(seen.place("user"), Some(Place { file: 0, line: 1 }));
        assert_eq!(seen.any(&["port", "no-hosts"]), Some(Place { file: 0, line: 4 }));
        assert!(!seen.has("port"));
        let kinds: Vec<_> = findings.iter().map(|finding| finding.kind).collect();
        assert_eq!(kinds, [FindingKind::OptionRepeated, FindingKind::ValueMissing]);
    }
}
