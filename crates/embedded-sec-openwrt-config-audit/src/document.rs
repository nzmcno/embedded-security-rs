//! Sections of a file and their options.
//!
//! Only places in the text are kept. Options are found by reading the section
//! again.

use crate::file::{FileSpec, KindSpec};
use crate::finding::{Finding, FindingKind, Report, Severity, Silent, Tally};
use crate::reader::{Reader, Statement};
use crate::text::Text;

#[derive(Clone, Copy)]
struct Section<'a> {
    spec: &'static KindSpec,
    name: Option<Text<'a>>,
    line: u32,
    /// After the `config` line.
    body: Reader<'a>,
    /// Index of an earlier section with the same kind and name.
    merged_into: Option<usize>,
}

/// The sections of a file that are judged, at most `N`.
pub(crate) struct Document<'a, const N: usize> {
    // Filled from the start without gaps.
    sections: [Option<Section<'a>>; N],
    len: usize,
    /// The text has no readable statement.
    empty: bool,
    /// Some sections did not fit.
    pub(crate) incomplete: bool,
    /// Some statements could not be read, or only with a finding.
    damaged: bool,
}

/// Notes whether a finding passes through.
struct Watched<'r> {
    report: &'r mut dyn Report,
    any: bool,
}

impl Report for Watched<'_> {
    fn add(&mut self, finding: Finding) {
        self.any = true;
        self.report.add(finding);
    }
}

/// `option` or `list` line.
pub(crate) struct Setting<'a> {
    pub(crate) key: Text<'a>,
    pub(crate) value: Text<'a>,
    pub(crate) list: bool,
    pub(crate) line: u32,
}

/// What a section says about an option that takes one value.
#[derive(Clone, Copy)]
pub(crate) enum Value<'a> {
    Missing,
    Empty,
    /// A list, which does not fit.
    List,
    Text(Text<'a>),
}

impl<'a> Value<'a> {
    pub(crate) const fn text(self) -> Option<Text<'a>> {
        match self {
            Self::Text(text) => Some(text),
            Self::Missing | Self::Empty | Self::List => None,
        }
    }

    pub(crate) const fn is_absent(self) -> bool {
        matches!(self, Self::Missing | Self::Empty)
    }
}

/// How a file writes yes and no.
#[derive(Clone, Copy)]
pub(crate) enum Words {
    /// firewall4.
    Firewall,
    /// Init scripts: also `enabled` and `disabled`.
    Script,
    /// Only `1`, `true`, `0` and `false` are certain.
    Strict,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flag {
    On,
    Off,
    Missing,
    Unclear,
}

impl Words {
    pub(crate) fn read(self, value: Value<'_>) -> Flag {
        let text = match value {
            Value::Missing | Value::Empty => return Flag::Missing,
            Value::List => return Flag::Unclear,
            Value::Text(text) => text,
        };
        let (on, off): (&[&str], &[&str]) = match self {
            Self::Firewall => (&["1", "on", "true", "yes"], &["0", "off", "false", "no"]),
            Self::Script => (
                &["1", "on", "true", "yes", "enabled"],
                &["0", "off", "false", "no", "disabled"],
            ),
            Self::Strict => (&["1", "true"], &["0", "false"]),
        };
        if on.iter().any(|word| text.is(word)) {
            Flag::On
        } else if off.iter().any(|word| text.is(word)) {
            Flag::Off
        } else {
            Flag::Unclear
        }
    }
}

/// Names of options and sections: letters, digits and `_`.
fn is_name(text: Text<'_>) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

impl<'a, const N: usize> Document<'a, N> {
    pub(crate) fn read(
        text: &'a [u8],
        file: &'static FileSpec,
        report: &mut dyn Report,
    ) -> Self {
        let mut document = Self {
            sections: [None; N],
            len: 0,
            empty: true,
            incomplete: false,
            damaged: false,
        };
        let mut reader = Reader::new(text);
        let mut in_section = false;
        let mut is_foreign = false;
        let mut foreign = Tally::NONE;
        let mut missed = Tally::NONE;
        loop {
            let mut watched = Watched {
                report: &mut *report,
                any: false,
            };
            let next = reader.statement(&mut watched);
            document.damaged |= watched.any;
            let Some((line, statement)) = next else {
                break;
            };
            document.empty = false;
            match statement {
                Statement::Package(name) => {
                    in_section = false;
                    is_foreign = !name.is(file.package);
                }
                Statement::Section { .. } if is_foreign => {
                    in_section = true;
                    foreign.add(line);
                }
                Statement::Section { kind, name } => {
                    in_section = true;
                    if name.is_some_and(|name| !is_name(name)) {
                        report.add(
                            Finding::new(Severity::Medium, FindingKind::NameInvalid).at(line),
                        );
                    }
                    if let Some(spec) = file.judged.iter().find(|spec| kind.is(spec.kind)) {
                        let section = Section {
                            spec,
                            name,
                            line,
                            body: reader,
                            merged_into: None,
                        };
                        if !document.add(section, report) {
                            missed.add(line);
                        }
                    } else if !file.other.iter().any(|other| kind.is(other)) {
                        report
                            .add(Finding::new(Severity::Low, FindingKind::SectionUnknown).at(line));
                    }
                }
                Statement::Setting { .. } if !in_section => {
                    document.damaged = true;
                    report.add(Finding::new(Severity::High, FindingKind::Syntax).at(line));
                }
                Statement::Setting { key, .. } => {
                    if !is_foreign && !is_name(key) {
                        report.add(
                            Finding::new(Severity::Medium, FindingKind::NameInvalid).at(line),
                        );
                    }
                }
            }
        }
        document.incomplete = !missed.is_none();
        foreign.report(Severity::High, FindingKind::PackageOther, report);
        missed.report(Severity::High, FindingKind::TooManySections, report);
        document
    }

    /// `false` if the section does not fit.
    fn add(&mut self, mut section: Section<'a>, report: &mut dyn Report) -> bool {
        if let Some(name) = section.name.filter(|name| !name.is_empty()) {
            let same_name = |other: &Section<'a>| other.name.is_some_and(|o| o.same(name));
            let mut earlier = self.sections.iter().flatten();
            if let Some(first) = earlier.find(|other| same_name(other)) {
                report.add(
                    Finding::new(Severity::Medium, FindingKind::SectionRepeated)
                        .at(section.line)
                        .related(Some(first.line)),
                );
            }
            // The first of its kind is never merged itself.
            section.merged_into = self
                .sections
                .iter()
                .flatten()
                .position(|other| other.spec.kind == section.spec.kind && same_name(other));
        }
        match self.sections.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(section);
                self.len += 1;
                true
            }
            None => false,
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.empty
    }

    fn all(&self) -> impl Iterator<Item = Entry<'_, 'a, N>> {
        self.sections
            .iter()
            .flatten()
            .enumerate()
            .filter(|(_, section)| section.merged_into.is_none())
            .map(move |(index, section)| Entry {
                document: self,
                index,
                spec: section.spec,
                line: section.line,
            })
    }

    /// The sections of one kind. Sections with the same name are one.
    pub(crate) fn entries(
        &self,
        kind: &'static str,
    ) -> impl Iterator<Item = Entry<'_, 'a, N>> {
        self.all().filter(move |entry| entry.spec.kind == kind)
    }

    /// Reports what is wrong with options whatever they mean.
    pub(crate) fn check_options(&self, report: &mut dyn Report) {
        for entry in self.all() {
            entry.check_options(report);
        }
    }
}

/// A section, together with later ones of the same name.
#[derive(Clone, Copy)]
pub(crate) struct Entry<'d, 'a, const N: usize> {
    document: &'d Document<'a, N>,
    index: usize,
    spec: &'static KindSpec,
    pub(crate) line: u32,
}

impl<'a, const N: usize> Entry<'_, 'a, N> {
    pub(crate) fn name(&self) -> Option<Text<'a>> {
        self.document
            .sections
            .get(self.index)
            .and_then(Option::as_ref)
            .and_then(|section| section.name)
    }

    pub(crate) fn settings(&self, visit: &mut dyn FnMut(Setting<'a>)) {
        for (index, section) in self.document.sections.iter().flatten().enumerate() {
            if index != self.index && section.merged_into != Some(self.index) {
                continue;
            }
            let mut body = section.body;
            while let Some((line, Statement::Setting { key, value, list })) =
                body.statement(&mut Silent)
            {
                visit(Setting {
                    key,
                    value,
                    list,
                    line,
                });
            }
        }
    }

    /// The value of an option that takes one, and its line. Without a value the
    /// line is that of the section.
    pub(crate) fn single(&self, key: &str) -> (Value<'a>, u32) {
        let mut found = (Value::Missing, self.line);
        self.settings(&mut |setting| {
            if setting.key.is(key) {
                let value = if setting.list {
                    Value::List
                } else if setting.value.is_empty() {
                    Value::Empty
                } else {
                    Value::Text(setting.value)
                };
                found = (value, setting.line);
            }
        });
        found
    }

    pub(crate) fn value(&self, key: &str) -> Value<'a> {
        self.single(key).0
    }

    pub(crate) fn line_of(&self, key: &str) -> u32 {
        self.single(key).1
    }

    /// The lines that count for an option that may be a list: the last `option`,
    /// which replaces what was before it, and every `list` after it.
    fn current(&self, key: &str, visit: &mut dyn FnMut(Setting<'a>)) {
        let mut total = 0usize;
        let mut start = 0usize;
        self.settings(&mut |setting| {
            if setting.key.is(key) {
                if !setting.list {
                    start = total;
                }
                total = total.saturating_add(1);
            }
        });
        let mut position = 0usize;
        self.settings(&mut |setting| {
            if setting.key.is(key) {
                if position >= start {
                    visit(setting);
                }
                position = position.saturating_add(1);
            }
        });
    }

    /// All elements of an option that may be a list. firewall4 splits an
    /// `option` at white space, but not the elements of a list.
    pub(crate) fn elements(&self, key: &str, visit: &mut dyn FnMut(Text<'a>)) {
        self.current(key, &mut |setting| {
            if setting.list {
                visit(setting.value);
            } else {
                setting.value.words().for_each(&mut *visit);
            }
        });
    }

    /// All words of an option that may be a list, split everywhere as shell
    /// scripts do.
    pub(crate) fn words(&self, key: &str, visit: &mut dyn FnMut(Text<'a>)) {
        self.current(key, &mut |setting| {
            setting.value.words().for_each(&mut *visit);
        });
    }

    /// Yes or no. Anything else is reported.
    pub(crate) fn flag(&self, key: &'static str, words: Words, report: &mut dyn Report) -> Flag {
        let (value, line) = self.single(key);
        let flag = words.read(value);
        if flag == Flag::Unclear {
            report.add(
                Finding::new(Severity::Medium, FindingKind::BoolUnclear)
                    .at(line)
                    .option(key),
            );
        }
        flag
    }

    /// Whether only the given options occur.
    pub(crate) fn has_only(&self, keys: &[&str]) -> bool {
        let mut only = true;
        self.settings(&mut |setting| only &= keys.iter().any(|key| setting.key.is(key)));
        only
    }

    /// Whether there is only one way to read these options, at most 64: none is
    /// given twice or without a value, no other section has the same name, and
    /// the whole text could be read.
    pub(crate) fn is_certain(&self, keys: &[&str]) -> bool {
        let mut parts = self.document.sections.iter().flatten();
        let is_merged = parts.any(|section| section.merged_into == Some(self.index));
        let mut certain = !is_merged && !self.document.damaged;
        let mut options = 0u64;
        let mut lists = 0u64;
        self.settings(&mut |setting| {
            let Some(index) = keys.iter().position(|key| setting.key.is(key)) else {
                return;
            };
            let bit = bit_of(index);
            let is_first = options & bit == 0 && (setting.list || lists & bit == 0);
            certain &= is_first && setting.value.words().next().is_some();
            if setting.list {
                lists |= bit;
            } else {
                options |= bit;
            }
        });
        certain
    }

    /// Whether the tables have this option as one that takes a single value.
    pub(crate) fn takes_one(&self, key: &str) -> bool {
        let mut names = self.spec.single.iter().chain(self.spec.ignored);
        names.any(|name| *name == key)
    }

    /// The first option that is a list but takes one value.
    pub(crate) fn unexpected_list(&self) -> Option<&'static str> {
        self.spec
            .single
            .iter()
            .chain(self.spec.ignored)
            .copied()
            .find(|key| matches!(self.value(key), Value::List))
    }

    fn check_options(&self, report: &mut dyn Report) {
        let spec = self.spec;
        // One bit for each name in `single`, then in `lists`.
        let mut options = 0u64;
        let mut lists = 0u64;
        self.settings(&mut |setting| {
            let mut names = spec.single.iter().chain(spec.lists).copied();
            let Some(index) = names.position(|name| setting.key.is(name)) else {
                check_unknown(spec, &setting, report);
                return;
            };
            let name = spec.single.iter().chain(spec.lists).nth(index).copied();
            let bit = bit_of(index);
            let mut add = |severity, kind| {
                let mut finding = Finding::new(severity, kind).at(setting.line);
                finding.option = name;
                report.add(finding);
            };
            if setting.value.is_empty() {
                add(Severity::Medium, FindingKind::ValueEmpty);
            }
            if setting.list {
                if options & bit != 0 && lists & bit == 0 {
                    add(Severity::Medium, FindingKind::OptionListMixed);
                }
                if index < spec.single.len() && lists & bit == 0 {
                    add(Severity::Medium, FindingKind::ListUnexpected);
                }
                lists |= bit;
            } else {
                if options & bit != 0 {
                    add(Severity::Medium, FindingKind::OptionRepeated);
                } else if lists & bit != 0 {
                    add(Severity::Medium, FindingKind::OptionListMixed);
                }
                options |= bit;
            }
        });
    }
}

/// One bit for each index below 64.
fn bit_of(index: usize) -> u64 {
    u32::try_from(index)
        .ok()
        .and_then(|index| 1u64.checked_shl(index))
        .unwrap_or(0)
}

/// Reports an option that is not known if it is certain that it has no effect.
fn check_unknown(spec: &KindSpec, setting: &Setting<'_>, report: &mut dyn Report) {
    let ignored = spec
        .ignored
        .iter()
        .copied()
        .find(|name| setting.key.is(name));
    let other_case = spec
        .single
        .iter()
        .chain(spec.lists)
        .copied()
        .find(|name| setting.key.is_ignoring_case(name));
    let name = ignored.or(other_case);
    if name.is_some() || spec.complete {
        let mut finding =
            Finding::new(Severity::Medium, FindingKind::OptionIgnored).at(setting.line);
        finding.option = name;
        report.add(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::ConfigFile;
    use crate::finding::Findings;
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    fn content(text: Text<'_>) -> String {
        String::from_utf8(text.bytes().collect()).unwrap()
    }

    fn kinds(text: &str) -> Vec<(FindingKind, Option<u32>)> {
        let mut findings = Findings::<16>::new();
        let spec = ConfigFile::Firewall.spec();
        let document = Document::<4>::read(text.as_bytes(), spec, &mut findings);
        document.check_options(&mut findings);
        findings.iter().map(|f| (f.kind, f.line)).collect()
    }

    #[test]
    fn sections_with_one_name_are_one() {
        let text = b"config zone 'a'\noption name x\nconfig rule\noption name y\n\
                     config zone 'a'\noption name z\nlist network n";
        let mut findings = Findings::<4>::new();
        let document = Document::<4>::read(text, ConfigFile::Firewall.spec(), &mut findings);
        let zones: Vec<_> = document.entries("zone").collect();
        assert_eq!(zones.len(), 1);
        let zone = &zones[0];
        let (name, line) = zone.single("name");
        assert_eq!(name.text().map(content).as_deref(), Some("z"));
        assert_eq!((zone.line, line), (1, 6));
        assert_eq!(zone.line_of("input"), 1);
        assert!(zone.value("input").is_absent());
        assert!(matches!(zone.value("network"), Value::List));
        assert!(zone.has_only(&["name", "network"]) && !zone.has_only(&["name"]));
        assert_eq!(document.entries("rule").count(), 1);
        let repeated = findings.iter().next().unwrap();
        assert_eq!(repeated.kind, FindingKind::SectionRepeated);
        assert_eq!((repeated.line, repeated.related), (Some(5), Some(1)));
    }

    #[test]
    fn elements_and_words() {
        let text = b"config rule\noption proto 'tcp udp'\nlist dest_port '1 2'\nlist dest_port 3";
        let mut findings = Findings::<4>::new();
        let document = Document::<4>::read(text, ConfigFile::Firewall.spec(), &mut findings);
        let rule = document.entries("rule").next().unwrap();
        let mut seen = Vec::new();
        rule.elements("proto", &mut |text| seen.push(content(text)));
        rule.elements("dest_port", &mut |text| seen.push(content(text)));
        rule.words("dest_port", &mut |text| seen.push(content(text)));
        assert_eq!(seen, ["tcp", "udp", "1 2", "3", "1", "2", "3"]);
    }

    #[test]
    fn an_option_replaces_what_was_before_it() {
        for (body, expected) in [
            ("option network a\noption network 'b c'", vec!["b", "c"]),
            ("list network a\noption network b\nlist network c", vec!["b", "c"]),
            ("option network a\nlist network b", vec!["a", "b"]),
            ("option network a\noption network ''", vec![]),
        ] {
            let text = String::from("config zone\n") + body;
            let mut findings = Findings::<4>::new();
            let spec = ConfigFile::Firewall.spec();
            let document = Document::<4>::read(text.as_bytes(), spec, &mut findings);
            let zone = document.entries("zone").next().unwrap();
            let mut elements = Vec::new();
            zone.elements("network", &mut |text| elements.push(content(text)));
            assert_eq!(elements, expected, "{body}");
            let mut words = Vec::new();
            zone.words("network", &mut |text| words.push(content(text)));
            assert_eq!(words, expected, "{body}");
        }
    }

    #[test]
    fn certain_sections() {
        for (text, expected) in [
            ("config rule\noption src a\nlist proto b\nlist proto c", true),
            // Only the given options are looked at.
            ("config rule\noption src a\noption name ''", true),
            ("config rule\noption src a\noption src b", false),
            ("config rule\noption proto a\nlist proto b", false),
            ("config rule\nlist proto a\noption proto b", false),
            ("config rule\noption src ''", false),
            ("config rule\noption src ' '", false),
            ("config rule x\nconfig rule x\noption src b", false),
            ("config rule\noption src a\nconfig zone\noption name", false),
            ("config rule\noption src a;", false),
        ] {
            let mut findings = Findings::<4>::new();
            let spec = ConfigFile::Firewall.spec();
            let document = Document::<4>::read(text.as_bytes(), spec, &mut findings);
            let rule = document.entries("rule").next().unwrap();
            assert_eq!(rule.is_certain(&["src", "proto"]), expected, "{text}");
        }
    }

    #[test]
    fn capacity() {
        let section = "config zone\n";
        assert!(kinds(&section.repeat(4)).is_empty());
        assert_eq!(
            kinds(&section.repeat(6)),
            [(FindingKind::TooManySections, Some(5))]
        );
    }

    #[test]
    fn options() {
        for (body, expected) in [
            ("option name a\noption name b", FindingKind::OptionRepeated),
            ("option network a\nlist network b", FindingKind::OptionListMixed),
            ("list network a\noption network b", FindingKind::OptionListMixed),
            ("list network a\nlist input b", FindingKind::ListUnexpected),
            ("option name a\noption input ''", FindingKind::ValueEmpty),
            ("option name a\noption Input DROP", FindingKind::OptionIgnored),
            ("option name a\noption extra x", FindingKind::OptionIgnored),
            ("option name a\noption nonsense x", FindingKind::OptionIgnored),
            ("option name a\noption a-b x", FindingKind::NameInvalid),
        ] {
            let text = String::from("config zone\n") + body;
            assert_eq!(kinds(&text)[0], (expected, Some(3)), "{body}");
        }
        assert!(kinds("config zone\nlist network a\nlist network b").is_empty());
    }

    #[test]
    fn structure() {
        assert_eq!(kinds("option a b"), [(FindingKind::Syntax, Some(1))]);
        assert_eq!(kinds("config zome"), [(FindingKind::SectionUnknown, Some(1))]);
        assert!(kinds("config nat\noption x y").is_empty());
        assert!(kinds("package firewall\nconfig zone").is_empty());
        assert_eq!(
            kinds("package dhcp\nconfig zone\nconfig zone\npackage firewall\nconfig zone"),
            [(FindingKind::PackageOther, Some(2))]
        );
        assert_eq!(
            kinds("config zone a-b\nconfig zone ''"),
            [
                (FindingKind::NameInvalid, Some(1)),
                (FindingKind::NameInvalid, Some(2))
            ]
        );
    }

    #[test]
    fn booleans() {
        for (word, firewall, script, strict) in [
            ("1", Flag::On, Flag::On, Flag::On),
            ("yes", Flag::On, Flag::On, Flag::Unclear),
            ("enabled", Flag::Unclear, Flag::On, Flag::Unclear),
            ("false", Flag::Off, Flag::Off, Flag::Off),
            ("off", Flag::Off, Flag::Off, Flag::Unclear),
            ("disabled", Flag::Unclear, Flag::Off, Flag::Unclear),
            ("TRUE", Flag::Unclear, Flag::Unclear, Flag::Unclear),
            ("2", Flag::Unclear, Flag::Unclear, Flag::Unclear),
        ] {
            let value = Value::Text(Text::scan(word.as_bytes()).text);
            assert!(Words::Firewall.read(value) == firewall, "{word}");
            assert!(Words::Script.read(value) == script, "{word}");
            assert!(Words::Strict.read(value) == strict, "{word}");
        }
        assert!(Words::Script.read(Value::Missing) == Flag::Missing);
        assert!(Words::Script.read(Value::Empty) == Flag::Missing);
        assert!(Words::Script.read(Value::List) == Flag::Unclear);
    }
}
