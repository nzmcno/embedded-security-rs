//! Reads one file: keeps the last value of each setting and reports what is
//! wrong with the form of the text.

use crate::context::{Context, Dialect, Known};
use crate::finding::{File, Finding, FindingKind, Place, Severity, Tally};
use crate::json::{Event, List, Problem, Reader, Scalar, MAX_DEPTH};
use crate::key::{self, Form, Key, Plain};
use crate::text::Text;
use crate::Source;

/// Longest text that is evaluated, in bytes.
const MAX_LENGTH: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Value<'a> {
    Plain(Plain<'a>),
    List(List<'a>),
    /// `null` or a wrong type instead of a list. The program then has an empty
    /// list, also if the fallback file has entries.
    NoList,
    /// A section. Its settings are kept one by one.
    Section,
}

#[derive(Debug, Clone, Copy)]
struct Slot<'a> {
    /// `None` if the text does not give the setting a value that counts.
    value: Option<Value<'a>>,
    /// Line of the last name, 0 if there is none.
    line: u32,
    /// A finding says that the version may not read the setting.
    is_version_reported: bool,
}

impl Slot<'_> {
    const EMPTY: Self = Self {
        value: None,
        line: 0,
        is_version_reported: false,
    };
}

/// The settings of one file.
#[derive(Debug)]
pub(crate) struct Document<'a> {
    slots: [Slot<'a>; key::COUNT],
    /// `true` if a setting without a value is really missing in the file.
    pub(crate) is_complete: bool,
}

impl<'a> Document<'a> {
    pub(crate) fn read(
        source: Source<'a>,
        file: File,
        context: Context,
        report: &mut dyn FnMut(Finding),
    ) -> Self {
        let mut document = Self {
            slots: [Slot::EMPTY; key::COUNT],
            is_complete: false,
        };
        let text = match source {
            Source::Text(text) => text,
            Source::Absent => {
                document.is_complete = true;
                return document;
            }
            Source::NotSupplied => {
                report(Finding::new(
                    Severity::Medium,
                    FindingKind::FileNotSupplied,
                    Place::new(file, 0),
                ));
                return document;
            }
        };
        let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
        let problem = if text.len() > MAX_LENGTH {
            Some(FindingKind::TooLong)
        } else if is_utf16 || text.contains(&0) {
            Some(FindingKind::Format)
        } else {
            None
        };
        if let Some(kind) = problem {
            report(Finding::new(Severity::High, kind, Place::new(file, 0)));
            return document;
        }
        let text = match text.strip_prefix(b"\xEF\xBB\xBF") {
            Some(rest) => {
                let severity = match context.dialect() {
                    Dialect::Cpp => Severity::Low,
                    Dialect::Go | Dialect::Unknown => Severity::High,
                };
                report(Finding::new(
                    severity,
                    FindingKind::ByteOrderMark,
                    Place::new(file, 1),
                ));
                rest
            }
            None => text,
        };
        let mut walk = Walk {
            document,
            context,
            file,
            levels: [Level::Section(None); MAX_DEPTH + 1],
            skipped_from: None,
            setting: None,
            is_object: false,
            names: 0,
            known_names: 0,
            unknown: Tally::EMPTY,
            misplaced: Tally::EMPTY,
            lookalike: Tally::EMPTY,
            misleading: Tally::EMPTY,
            private_key: Tally::EMPTY,
            pin: Tally::EMPTY,
            password: Tally::EMPTY,
            has_wrong_type: false,
            report,
        };
        let mut reader = Reader::new(text);
        let problem = loop {
            match reader.read() {
                Ok(Some(event)) => walk.event(event, &reader),
                Ok(None) => break None,
                Err(problem) => break Some(problem),
            }
        };
        walk.finish(problem, &reader)
    }

    /// The value of a setting and its line.
    pub(crate) fn value(&self, key: Key) -> Option<(Value<'a>, u32)> {
        let slot = self.slots.get(key as usize)?;
        slot.value.map(|value| (value, slot.line))
    }
}

/// An open object or list whose content counts.
#[derive(Debug, Clone, Copy)]
enum Level {
    /// The outermost object, or the one of a section.
    Section(Option<Key>),
    List(Key),
}

struct Walk<'a, 'r> {
    document: Document<'a>,
    context: Context,
    file: File,
    /// One for each depth of the reader. The first one stands for the space
    /// around the text.
    levels: [Level; MAX_DEPTH + 1],
    /// The depth of the outermost object or list that does not count.
    skipped_from: Option<usize>,
    /// The setting that the last name stands for.
    setting: Option<Key>,
    /// The text begins with an object.
    is_object: bool,
    names: u32,
    known_names: u32,
    unknown: Tally,
    misplaced: Tally,
    lookalike: Tally,
    misleading: Tally,
    private_key: Tally,
    pin: Tally,
    password: Tally,
    has_wrong_type: bool,
    report: &'r mut dyn FnMut(Finding),
}

impl<'a> Walk<'a, '_> {
    fn event(&mut self, event: Event<'a>, reader: &Reader<'a>) {
        let line = reader.line();
        let depth = reader.depth();
        if let Event::Name(text) | Event::Scalar(Scalar::Text(text)) = event {
            self.scan(text, line);
        }
        if let Some(skipped_from) = self.skipped_from {
            if depth < skipped_from {
                self.skipped_from = None;
            }
            return;
        }
        match event {
            Event::Name(name) => self.setting = self.find(name, depth, line),
            Event::Open { is_object } => match self.open(is_object, reader) {
                Some(level) => {
                    if let Some(place) = self.levels.get_mut(depth) {
                        *place = level;
                    }
                }
                None => self.skipped_from = Some(depth),
            },
            Event::Close => {}
            Event::Scalar(scalar) => self.scalar(scalar, depth, line),
        }
    }

    fn place(&self, line: u32) -> Place {
        Place::new(self.file, line)
    }

    fn level(&self, depth: usize) -> Level {
        self.levels
            .get(depth)
            .copied()
            .unwrap_or(Level::Section(None))
    }

    /// Searches a string for what should not be there.
    fn scan(&mut self, text: Text<'a>, line: u32) {
        let place = self.place(line);
        if text.is_misleading() {
            self.misleading.add(place);
        }
        if text.contains("PRIVATE KEY-----") {
            self.private_key.add(place);
        }
        if text.contains("pin-value=") {
            self.pin.add(place);
        }
        if text.has_password_in_url() {
            self.password.add(place);
        }
    }

    fn find(&mut self, name: Text<'a>, depth: usize, line: u32) -> Option<Key> {
        let Level::Section(section) = self.level(depth) else {
            return None;
        };
        self.names = self.names.saturating_add(1);
        let place = self.place(line);
        let Some((key, is_lookalike)) = key::find(self.context.program, section, name) else {
            if key::is_name_of_any(name) {
                self.misplaced.add(place);
            } else {
                self.unknown.add(place);
            }
            return None;
        };
        self.known_names = self.known_names.saturating_add(1);
        if is_lookalike {
            self.lookalike.add(place);
            if self.context.dialect() == Dialect::Cpp {
                return None;
            }
        }
        Some(key)
    }

    /// The level that begins, or `None` if its content does not count.
    fn open(&mut self, is_object: bool, reader: &Reader<'a>) -> Option<Level> {
        let line = reader.line();
        let depth = reader.depth();
        if depth <= 1 {
            self.is_object = is_object;
            return is_object.then_some(Level::Section(None));
        }
        let key = match self.level(depth - 1) {
            Level::List(key) if key.form() == Form::Objects && is_object => {
                // Each entry has settings of its own. `servers` judges them.
                self.clear_section(key);
                return Some(Level::Section(Some(key)));
            }
            Level::List(key) => {
                self.report_wrong_type(key, line);
                return None;
            }
            Level::Section(_) => self.setting?,
        };
        if is_object && key.form() == Form::Object {
            if self.context.dialect() == Dialect::Cpp {
                // The last section of a name replaces the ones before.
                self.clear_section(key);
            }
            self.store(key, line, Some(Value::Section));
            Some(Level::Section(Some(key)))
        } else if !is_object && key.form().is_list() {
            self.store(key, line, Some(Value::List(reader.list())));
            Some(Level::List(key))
        } else {
            self.store_wrong_type(key, line);
            None
        }
    }

    fn scalar(&mut self, scalar: Scalar<'a>, depth: usize, line: u32) {
        let key = match (self.level(depth), self.setting) {
            (Level::List(key), _) => {
                if key.form() != Form::Texts || !matches!(scalar, Scalar::Text(_)) {
                    self.report_wrong_type(key, line);
                }
                return;
            }
            (Level::Section(_), Some(key)) => key,
            (Level::Section(_), None) => return,
        };
        if let Scalar::Null = scalar {
            if key.form().is_list() {
                self.store(key, line, Some(Value::NoList));
            }
            return;
        }
        let (value, is_accepted) = key.form().read(scalar, self.context.dialect());
        match value {
            Some(value) => {
                self.store(key, line, Some(Value::Plain(value)));
                if !is_accepted {
                    self.report_wrong_type(key, line);
                }
            }
            None => self.store_wrong_type(key, line),
        }
    }

    /// Keeps a value and reports a repeated setting and one that the version may
    /// not read.
    fn store(&mut self, key: Key, line: u32, value: Option<Value<'a>>) {
        let place = self.place(line);
        let is_section_known = key
            .section()
            .map_or(true, |section| self.knows(section) == Known::Yes);
        let known = self.knows(key);
        let Some(slot) = self.document.slots.get_mut(key as usize) else {
            return;
        };
        let earlier_line = slot.line;
        slot.value = value;
        slot.line = line;
        // One finding for a section is enough for all of its settings.
        let is_reported = slot.is_version_reported || !is_section_known;
        slot.is_version_reported |= known != Known::Yes;
        if earlier_line != 0 {
            let kind = FindingKind::KeyRepeated(key);
            (self.report)(Finding::new(Severity::Medium, kind, place).related_to(earlier_line));
        }
        let kind = match known {
            Known::Yes => return,
            Known::No => FindingKind::SettingIgnored(key),
            Known::Depends => FindingKind::SettingVersion(key),
        };
        if !is_reported {
            let severity = if key.is_protection() {
                Severity::Medium
            } else {
                Severity::Low
            };
            (self.report)(Finding::new(severity, kind, place));
        }
    }

    fn knows(&self, key: Key) -> Known {
        self.context.knows(key.span(self.context.program))
    }

    fn store_wrong_type(&mut self, key: Key, line: u32) {
        let value = key.form().is_list().then_some(Value::NoList);
        self.store(key, line, value);
        self.report_wrong_type(key, line);
    }

    fn report_wrong_type(&mut self, key: Key, line: u32) {
        let severity = match self.context.dialect() {
            Dialect::Cpp => Severity::Medium,
            Dialect::Go | Dialect::Unknown => {
                self.has_wrong_type = true;
                Severity::High
            }
        };
        let place = self.place(line);
        (self.report)(Finding::new(severity, FindingKind::ValueType(key), place));
    }

    /// Forgets the settings of a section.
    fn clear_section(&mut self, section: Key) {
        for key in section.settings() {
            if let Some(slot) = self.document.slots.get_mut(key as usize) {
                slot.value = None;
                slot.line = 0;
            }
        }
    }

    fn finish(mut self, problem: Option<Problem>, reader: &Reader<'a>) -> Document<'a> {
        let mut is_complete = true;
        if let Some(problem) = problem {
            is_complete = false;
            let kind = match problem {
                Problem::Syntax => FindingKind::Syntax,
                Problem::TooDeep => FindingKind::TooDeep,
            };
            let place = self.place(reader.line());
            (self.report)(Finding::new(Severity::High, kind, place));
            self.scan_rest(reader);
        } else if !self.is_object {
            is_complete = false;
            let place = self.place(1);
            (self.report)(Finding::new(Severity::High, FindingKind::Format, place));
        }
        if self.names > 0 && self.known_names == 0 {
            is_complete = false;
            let place = self.place(0);
            (self.report)(Finding::new(Severity::High, FindingKind::OtherFile, place));
        } else {
            self.unknown
                .report(Severity::Medium, FindingKind::KeyUnknown, self.report);
            self.misplaced
                .report(Severity::Medium, FindingKind::KeyMisplaced, self.report);
        }
        self.lookalike
            .report(Severity::Medium, FindingKind::KeyLookalike, self.report);
        self.misleading
            .report(Severity::Medium, FindingKind::MisleadingChar, self.report);
        self.private_key
            .report(Severity::High, FindingKind::PrivateKeyInText, self.report);
        self.pin
            .report(Severity::Medium, FindingKind::PinInText, self.report);
        self.password
            .report(Severity::Medium, FindingKind::PasswordInUrl, self.report);
        // A program that refuses the file has no defaults. One finding for the
        // wrong type is enough.
        self.document.is_complete = is_complete && !self.has_wrong_type;
        self.document
    }

    /// Searches the part after an error, byte by byte.
    fn scan_rest(&mut self, reader: &Reader<'a>) {
        let rest = reader.rest();
        if let Some(line) = line_of(rest, b"PRIVATE KEY-----", reader.line()) {
            self.private_key.add(self.place(line));
        }
        if let Some(line) = line_of(rest, b"pin-value=", reader.line()) {
            self.pin.add(self.place(line));
        }
    }
}

/// The line where a part begins. The text begins in line `first`.
fn line_of(text: &[u8], part: &[u8], first: u32) -> Option<u32> {
    let start = text
        .windows(part.len())
        .position(|window| window.eq_ignore_ascii_case(part))?;
    let line_ends = text.iter().take(start).filter(|byte| **byte == b'\n');
    Some(line_ends.fold(first, |line, _| line.saturating_add(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{Program, Version};
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    fn read(text: &str, version: Option<Version>) -> (Document<'_>, String) {
        let context = Context {
            program: Program::Client,
            version,
        };
        let mut codes: Vec<String> = Vec::new();
        let source = Source::Text(text.as_bytes());
        let document = Document::read(source, File::Main, context, &mut |finding| {
            let code = finding.kind.code().trim_start_matches("MENDER-");
            codes.push(format!("{} {code}", finding.severity));
        });
        (document, codes.join(", "))
    }

    fn flag(document: &Document<'_>, key: Key) -> Option<bool> {
        match document.value(key) {
            Some((Value::Plain(Plain::Flag(flag)), _)) => Some(flag),
            _ => None,
        }
    }

    const GO: Option<Version> = Some(Version::new(3, 5, 3));
    const CPP: Option<Version> = Some(Version::NEWEST_CLIENT);

    #[test]
    fn the_last_value_counts() {
        let text = "{\"SkipVerify\": true, \"skipverify\": false}";
        let (document, codes) = read(text, CPP);
        assert_eq!(flag(&document, Key::SkipVerify), Some(false));
        assert_eq!(codes, "medium KEY-REPEATED");
        assert!(document.is_complete);
    }

    #[test]
    fn a_wrong_type_is_no_value() {
        let text = "{\"SkipVerify\": true, \"SkipVerify\": \"false\"}";
        let (document, codes) = read(text, CPP);
        assert_eq!(flag(&document, Key::SkipVerify), None);
        assert_eq!(codes, "medium KEY-REPEATED, medium VALUE-TYPE");
        assert!(document.is_complete);
        let (document, codes) = read(text, GO);
        assert_eq!(codes, "medium KEY-REPEATED, high VALUE-TYPE");
        assert!(!document.is_complete);
    }

    #[test]
    fn repeated_sections() {
        let text = "{\"Security\": {\"AuthPrivateKey\": \"/a\"}, \"Security\": {}}";
        let (document, _) = read(text, GO);
        assert!(document.value(Key::SecurityAuthPrivateKey).is_some());
        let (document, _) = read(text, CPP);
        assert!(document.value(Key::SecurityAuthPrivateKey).is_none());
    }

    #[test]
    fn lists() {
        for text in [
            "{\"ArtifactVerifyKeys\": null}",
            "{\"ArtifactVerifyKeys\": \"/a\"}",
            "{\"ArtifactVerifyKeys\": {\"SkipVerify\": true}}",
        ] {
            let (document, _) = read(text, CPP);
            let value = document.value(Key::ArtifactVerifyKeys);
            assert!(matches!(value, Some((Value::NoList, 1))), "{text}");
            assert_eq!(flag(&document, Key::SkipVerify), None);
        }
    }

    #[test]
    fn unknown_content_is_skipped() {
        let text = "{\"x\": {\"SkipVerify\": true, \"y\": [{}]}, \"SkipVerify\": false}";
        let (document, codes) = read(text, CPP);
        assert_eq!(flag(&document, Key::SkipVerify), Some(false));
        assert_eq!(codes, "medium KEY-UNKNOWN");
    }

    #[test]
    fn lines_after_an_error() {
        assert_eq!(line_of(b"a\nb PIN-value=1", b"pin-value=", 5), Some(6));
        assert_eq!(line_of(b"pin", b"pin-value=", 5), None);
    }
}
