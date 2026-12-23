//! The groups and values of a text, and the findings about its form.

use crate::finding::{Finding, FindingKind, Severity};
use crate::key::{FileKind, Form, Group, Key, Section, FIXED_KEYS, FIXED_SECTIONS, NAMED_KEYS};
use crate::text::{self, Line, Lines, Value};
use crate::version::{is_older, RaucVersion};

/// Groups with a name (`slot.*`, `artifacts.*`, `log.*`, `image.*`) that are kept.
pub(crate) const MAX_GROUPS: usize = 24;

/// Receives the findings.
pub(crate) type Report<'r> = dyn FnMut(Finding) + 'r;

#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) line: u32,
    pub(crate) value: Value<'a>,
}

/// What is known about a key.
#[derive(Clone, Copy)]
pub(crate) enum State<T> {
    /// It is not there, or empty where that means the same.
    Missing,
    /// It is there but cannot be read. There is a finding about that already.
    Invalid,
    /// Line and value.
    Set(u32, T),
}

impl<T: Copy> State<T> {
    pub(crate) fn is_missing(self) -> bool {
        matches!(self, Self::Missing)
    }

    /// 0 if there is no value.
    pub(crate) fn line(self) -> u32 {
        match self {
            Self::Set(line, _) => line,
            Self::Missing | Self::Invalid => 0,
        }
    }

    pub(crate) fn value(self) -> Option<T> {
        match self {
            Self::Set(_, value) => Some(value),
            Self::Missing | Self::Invalid => None,
        }
    }

    /// The same with another value, `Invalid` if there is none.
    fn and_then<U>(self, read: impl FnOnce(T) -> Option<U>) -> State<U> {
        match self {
            Self::Missing => State::Missing,
            Self::Invalid => State::Invalid,
            Self::Set(line, value) => match read(value) {
                Some(value) => State::Set(line, value),
                None => State::Invalid,
            },
        }
    }
}

/// Access to the values of a group, or of all groups that exist once.
pub(crate) trait Settings<'a> {
    /// The last setting of the key.
    fn find(&self, key: Key) -> Option<Setting<'a>>;

    fn raw(&self, key: Key) -> State<Value<'a>> {
        self.find(key)
            .map_or(State::Missing, |setting| State::Set(setting.line, setting.value))
    }

    fn text(&self, key: Key) -> State<Value<'a>> {
        match self.raw(key) {
            State::Set(_, value) if value.is_empty() && key.form() == Form::Text => State::Missing,
            state => state.and_then(|value| {
                let is_valid = value.is_text() && !value.is_empty();
                is_valid.then_some(value)
            }),
        }
    }

    fn list(&self, key: Key) -> State<Value<'a>> {
        self.raw(key)
            .and_then(|value| value.is_list().then_some(value))
    }

    fn flag(&self, key: Key) -> State<bool> {
        self.raw(key).and_then(Value::flag)
    }

    fn number(&self, key: Key) -> State<i32> {
        self.raw(key)
            .and_then(|value| value.integer().filter(|number| *number >= 0))
    }

    /// Reports a missing key that RAUC needs. `line` is the place of the finding.
    fn require(&self, key: Key, line: u32, report: &mut Report<'_>) {
        if self.text(key).is_missing() {
            report(Finding::new(Severity::High, FindingKind::KeyMissing(key), line));
        }
    }

    /// Reports a key that must not be there. `related` is the reason.
    fn refuse(&self, key: Key, related: u32, report: &mut Report<'_>) {
        if let Some(setting) = self.find(key) {
            let kind = FindingKind::KeyNotAllowed(key);
            report(Finding::new(Severity::High, kind, setting.line).related_to(related));
        }
    }
}

/// A group with a name behind the first dot.
#[derive(Clone, Copy)]
pub(crate) struct Named<'a> {
    pub(crate) section: Section,
    /// The whole name, such as `slot.rootfs.0`.
    pub(crate) name: &'a [u8],
    /// The line where it appears first.
    pub(crate) line: u32,
    settings: [Option<Setting<'a>>; NAMED_KEYS],
}

impl<'a> Settings<'a> for Named<'a> {
    fn find(&self, key: Key) -> Option<Setting<'a>> {
        if key.section() != self.section {
            return None;
        }
        self.settings.get(key.index()).copied().flatten()
    }
}

/// Where the keys below a group line belong.
#[derive(Clone, Copy)]
enum Current {
    /// No group yet.
    Nowhere,
    /// A group that is not evaluated.
    Skipped,
    Fixed(Section),
    Named(Section, usize),
}

pub(crate) struct Document<'a> {
    fixed: [Option<Setting<'a>>; FIXED_KEYS],
    named: [Option<Named<'a>>; MAX_GROUPS],
}

impl<'a> Settings<'a> for Document<'a> {
    fn find(&self, key: Key) -> Option<Setting<'a>> {
        if !key.section().is_fixed() {
            return None;
        }
        self.fixed.get(key.index()).copied().flatten()
    }
}

impl<'a> Document<'a> {
    /// Reads the text. `None` if it cannot be evaluated.
    pub(crate) fn read(
        text: &'a [u8],
        kind: FileKind,
        version: Option<RaucVersion>,
        report: &mut Report<'_>,
    ) -> Option<Self> {
        let compared = RaucVersion::OLDEST_COMPARED..=RaucVersion::NEWEST_COMPARED;
        if version.is_some_and(|version| !compared.contains(&version)) {
            report(Finding::new(Severity::Low, FindingKind::VersionUnchecked, 0));
        }
        if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
            report(Finding::new(Severity::High, FindingKind::Utf16, 0));
            return None;
        }
        let text = match text.strip_prefix(b"\xEF\xBB\xBF") {
            Some(text) => {
                report(Finding::new(Severity::High, FindingKind::ByteOrderMark, 1));
                text
            }
            None => text,
        };

        let mut reader = Reader {
            document: Self {
                fixed: [None; FIXED_KEYS],
                named: [None; MAX_GROUPS],
            },
            kind,
            version,
            current: Current::Nowhere,
            fixed_lines: [0; FIXED_SECTIONS],
            is_full: false,
        };
        for (number, line) in Lines::new(text) {
            reader.read_line(number, line, report);
        }
        reader.document.check_forms(report);
        Some(reader.document)
    }

    /// The groups of this kind in the order of the text.
    pub(crate) fn named(&self, section: Section) -> impl Iterator<Item = &Named<'a>> + '_ {
        self.named
            .iter()
            .flatten()
            .filter(move |named| named.section == section)
    }

    /// Reports values that RAUC cannot read. Only the last value of a key counts.
    fn check_forms(&self, report: &mut Report<'_>) {
        for key in Key::ALL.iter().filter(|key| key.section().is_fixed()) {
            check_form(self, *key, report);
        }
        for named in self.named.iter().flatten() {
            for key in Key::ALL.iter().filter(|key| key.section() == named.section) {
                check_form(named, *key, report);
            }
        }
    }
}

fn check_form<'a>(settings: &impl Settings<'a>, key: Key, report: &mut Report<'_>) {
    let Some(Setting { line, value }) = settings.find(key) else {
        return;
    };
    let is_valid = match key.form() {
        Form::Text => value.is_text(),
        Form::Filled => value.is_text() && !value.is_empty(),
        Form::List => value.is_list(),
        Form::Flag => value.flag().is_some(),
        Form::Number => value.integer().is_some_and(|number| number >= 0),
        Form::Size => value.is_non_zero().is_some(),
        Form::Positive => value.is_non_zero() == Some(true),
    };
    if !is_valid {
        report(Finding::new(Severity::High, FindingKind::ValueInvalid(key), line));
    } else if key.form() == Form::Text && value.is_empty() {
        report(Finding::new(Severity::Low, FindingKind::KeyEmpty(key), line));
    }
}

struct Reader<'a> {
    document: Document<'a>,
    kind: FileKind,
    version: Option<RaucVersion>,
    current: Current,
    /// First lines of the groups that exist once.
    fixed_lines: [u32; FIXED_SECTIONS],
    is_full: bool,
}

impl<'a> Reader<'a> {
    fn read_line(&mut self, number: u32, line: &'a [u8], report: &mut Report<'_>) {
        let mut found = |severity, kind| report(Finding::new(severity, kind, number));
        if text::is_misleading(line) {
            found(Severity::Medium, FindingKind::MisleadingCharacter);
        }
        if text::has_pin(line) {
            found(Severity::Medium, FindingKind::PinInText);
        }
        if text::has_url_password(line) {
            found(Severity::Medium, FindingKind::PasswordInUrl);
        }
        match text::parse_line(line) {
            Line::Blank => {}
            Line::Bad => found(Severity::High, FindingKind::SyntaxError),
            Line::Localized if matches!(self.current, Current::Nowhere) => {
                found(Severity::High, FindingKind::SyntaxError);
            }
            Line::Localized => found(Severity::Medium, FindingKind::KeyLocalized),
            Line::Group(name) => self.current = self.enter(name, number, report),
            Line::Pair(name, value) => {
                self.store(name, Setting { line: number, value }, report);
            }
        }
    }

    /// Severity of something that RAUC 1.15.2 does not know.
    fn unknown(&self) -> Severity {
        match self.version {
            Some(version) if version <= RaucVersion::NEWEST_COMPARED => Severity::High,
            // It may belong to a newer version.
            _ => Severity::Medium,
        }
    }

    fn enter(&mut self, name: &'a [u8], number: u32, report: &mut Report<'_>) -> Current {
        let mut found = |severity, kind| report(Finding::new(severity, kind, number));
        let group = Group::classify(self.kind, name);
        if self.version.is_some_and(|version| version < group.since()) {
            found(Severity::High, FindingKind::GroupTooNew);
        }
        let section = match group {
            Group::Known(section) => section,
            Group::Free(_) => return Current::Skipped,
            Group::BadName => {
                found(Severity::High, FindingKind::GroupNameInvalid);
                return Current::Skipped;
            }
            Group::Unknown => {
                found(self.unknown(), FindingKind::GroupUnknown);
                return Current::Skipped;
            }
        };
        let mut repeated = |first: u32| {
            let finding = Finding::new(Severity::Low, FindingKind::GroupRepeated, number);
            report(finding.related_to(first));
        };

        if let Some(first) = self.fixed_lines.get_mut(section as usize) {
            if *first == 0 {
                *first = number;
            } else {
                repeated(*first);
            }
            return Current::Fixed(section);
        }
        for (index, place) in self.document.named.iter_mut().enumerate() {
            match place {
                Some(named) if named.name == name => {
                    repeated(named.line);
                    return Current::Named(section, index);
                }
                Some(_) => {}
                None => {
                    *place = Some(Named {
                        section,
                        name,
                        line: number,
                        settings: [None; NAMED_KEYS],
                    });
                    return Current::Named(section, index);
                }
            }
        }
        if !self.is_full {
            self.is_full = true;
            report(Finding::new(Severity::High, FindingKind::TooManyGroups, number));
        }
        Current::Skipped
    }

    fn store(&mut self, name: &[u8], setting: Setting<'a>, report: &mut Report<'_>) {
        let unknown = self.unknown();
        let mut found = |severity, kind| report(Finding::new(severity, kind, setting.line));
        let (section, settings) = match self.current {
            Current::Nowhere => return found(Severity::High, FindingKind::SyntaxError),
            Current::Skipped => return,
            Current::Fixed(section) => (section, self.document.fixed.as_mut_slice()),
            Current::Named(section, index) => match self.document.named.get_mut(index) {
                Some(Some(named)) => (section, named.settings.as_mut_slice()),
                _ => return,
            },
        };
        // Before 1.5, RAUC did not notice what is left over in a slot without a
        // parent.
        let is_unnoticed = section == Section::Slot && is_older(self.version, 5);
        let Some(key) = Key::find(section, name) else {
            let severity = if is_unnoticed { Severity::Medium } else { unknown };
            return found(severity, FindingKind::KeyUnknown);
        };
        // If the group is too new, there is a finding about it.
        let is_group_known = self
            .version
            .is_some_and(|version| version >= Group::Known(section).since());
        if is_group_known && self.version.is_some_and(|version| version < key.since()) {
            let severity = if is_unnoticed { Severity::Medium } else { Severity::High };
            found(severity, FindingKind::KeyTooNew(key));
        }
        if let Some(place) = settings.get_mut(key.index()) {
            // RAUC takes each key out of the group and refuses the file if one is
            // left. GLib takes out only one of two equal keys.
            if let Some(first) = place.filter(|first| !is_unnoticed || first.value != setting.value)
            {
                let severity = if is_unnoticed { Severity::Medium } else { Severity::High };
                let finding = Finding::new(severity, FindingKind::KeyRepeated(key), setting.line);
                report(finding.related_to(first.line));
            }
            *place = Some(setting);
        }
    }
}
