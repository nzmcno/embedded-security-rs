//! Walks over the text and collects the settings that count.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::policy::Policy;
use crate::settings::{find, Entry, Form, Found, Key};
use crate::text::{Content, Lines, Text};
use crate::values;

/// Shares with different names that are judged.
pub(crate) const MAX_SHARES: usize = 64;

/// Where a setting stands.
#[derive(Clone, Copy)]
pub(crate) enum Section<'a> {
    Global,
    Share(Text<'a>),
}

impl<'a> Section<'a> {
    fn new(name: Text<'a>, is_samba: bool) -> Self {
        // The book "Using Samba" writes `[globals]`, too.
        if name.is_name("global") || (is_samba && name.is_name("globals")) {
            Self::Global
        } else {
            Self::Share(name)
        }
    }

    pub(crate) const fn is_share(self) -> bool {
        matches!(self, Self::Share(_))
    }

    fn is_same(self, other: Section<'_>) -> bool {
        match (self, other) {
            (Self::Global, Section::Global) => true,
            (Self::Share(name), Section::Share(other)) => name.is_same_name(other),
            _ => false,
        }
    }
}

/// A line of the text with the section it belongs to.
#[derive(Clone, Copy)]
pub(crate) struct Line<'a> {
    pub(crate) number: u32,
    pub(crate) raw: &'a [u8],
    pub(crate) content: Content<'a>,
    /// For a header, the section that it begins.
    pub(crate) section: Section<'a>,
    /// Whether there was a header before or in this line.
    pub(crate) has_section: bool,
}

/// All lines of a text.
pub(crate) struct Walk<'a> {
    lines: Lines<'a>,
    section: Section<'a>,
    has_section: bool,
    is_samba: bool,
}

impl<'a> Walk<'a> {
    pub(crate) const fn new(text: &'a [u8], is_samba: bool) -> Self {
        Self {
            lines: Lines::new(text, is_samba),
            section: Section::Global,
            has_section: false,
            is_samba,
        }
    }
}

impl<'a> Iterator for Walk<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Line<'a>> {
        let (number, raw) = self.lines.next()?;
        let content = Content::parse(raw, !self.is_samba);
        if let Content::Section { name, .. } = content {
            self.section = Section::new(name, self.is_samba);
            self.has_section = true;
        }
        Some(Line {
            number,
            raw,
            content,
            section: self.section,
            has_section: self.has_section,
        })
    }
}

/// Whether a known setting works where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Works,
    /// The version does not have it.
    TooNew,
    /// It is not allowed in a share.
    Misplaced,
}

pub(crate) fn status(entry: &Entry, section: Section<'_>, policy: &Policy<'_>) -> Status {
    let is_new = match (entry.since, policy.version()) {
        (Some(since), Some(version)) => version < since,
        _ => false,
    };
    // The manual page of ksmbd-tools 3.5.7 still has it as a global setting.
    let is_global_encryption =
        entry.key == Key::Encrypt && !policy.is_samba() && policy.may_be_before(3, 5, 8);
    if is_new {
        Status::TooNew
    } else if section.is_share() && (entry.is_global || is_global_encryption) {
        Status::Misplaced
    } else {
        Status::Works
    }
}

/// A judged setting in the text.
#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) line: u32,
    pub(crate) entry: &'static Entry,
    pub(crate) value: Text<'a>,
}

impl<'a> Setting<'a> {
    /// Yes or no for the key: `writable = yes` gives `false` for `read only`.
    pub(crate) fn flag(&self) -> Option<bool> {
        values::flag(self.value).map(|is_yes| is_yes != self.entry.is_inverted)
    }

    fn agrees(&self, other: &Setting<'_>) -> bool {
        match (self.entry.form, self.flag(), other.flag()) {
            (Form::Flag, Some(one), Some(two)) => one == two,
            _ => self.value.matches(other.value),
        }
    }

    pub(crate) fn finding(&self, severity: Severity, kind: FindingKind) -> Finding {
        Finding::new(severity, kind)
            .at(Some(self.line))
            .setting(self.entry.name)
    }
}

/// The value that counts for each key in one section.
pub(crate) struct Values<'a> {
    slots: [Option<Setting<'a>>; Key::COUNT],
}

impl<'a> Values<'a> {
    const fn new() -> Self {
        Self {
            slots: [None; Key::COUNT],
        }
    }

    /// The setting for a key, if the text has it.
    pub(crate) fn get(&self, key: Key) -> Option<Setting<'a>> {
        self.slots.get(key as usize).copied().flatten()
    }

    /// The setting for a key, if it has a value.
    pub(crate) fn filled(&self, key: Key) -> Option<Setting<'a>> {
        self.get(key).filter(|setting| !setting.value.is_empty())
    }

    /// Yes or no. `default` if the text does not say it, `worse` if the value is
    /// not documented.
    pub(crate) fn flag(&self, key: Key, default: bool, worse: bool) -> bool {
        self.get(key)
            .map_or(default, |setting| setting.flag().unwrap_or(worse))
    }

    /// Keeps the setting that counts: the last one in Samba, the first one with a
    /// value in ksmbd. Returns the earlier one if it says something else.
    fn store(&mut self, setting: Setting<'a>, is_samba: bool) -> Option<Setting<'a>> {
        if !is_samba && setting.value.is_empty() {
            return None;
        }
        let slot = self.slots.get_mut(setting.entry.key as usize)?;
        let earlier = *slot;
        if is_samba || earlier.is_none() {
            *slot = Some(setting);
        }
        earlier.filter(|earlier| !earlier.agrees(&setting))
    }
}

/// Collects the settings of one section. All headers with the same name count as
/// one section. Settings that are judged line by line are left out.
pub(crate) fn collect<'a>(
    text: &'a [u8],
    policy: &Policy<'_>,
    wanted: Section<'_>,
    header: Option<u32>,
    report: &mut dyn Report,
) -> Values<'a> {
    let is_samba = policy.is_samba();
    let mut values = Values::new();
    for line in Walk::new(text, is_samba) {
        let Content::Setting { name, value } = line.content else {
            continue;
        };
        if !line.section.is_same(wanted) {
            continue;
        }
        let Found::Judged(entry) = find(name, policy.program()) else {
            continue;
        };
        if entry.form.is_command() || status(entry, line.section, policy) != Status::Works {
            continue;
        }
        let setting = Setting {
            line: line.number,
            entry,
            value,
        };
        if let Some(earlier) = values.store(setting, is_samba) {
            let mut finding = if earlier.entry.is_inverted == entry.is_inverted {
                setting.finding(Severity::Low, FindingKind::Repeated)
            } else {
                setting.finding(Severity::Medium, FindingKind::ReadWriteConflict)
            };
            finding = finding.related(Some(earlier.line));
            finding.share = header;
            report.add(finding);
        }
    }
    values
}

/// The shares of a text by their first header.
pub(crate) struct Shares<'a> {
    items: [Option<(Text<'a>, u32)>; MAX_SHARES],
    len: usize,
}

/// What happened to a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Added {
    New,
    Again,
    Full,
}

impl<'a> Shares<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_SHARES],
            len: 0,
        }
    }

    pub(crate) fn add(&mut self, name: Text<'a>, line: u32) -> Added {
        if self.iter().any(|(known, _)| known.is_same_name(name)) {
            return Added::Again;
        }
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some((name, line));
                self.len += 1;
                Added::New
            }
            None => Added::Full,
        }
    }

    /// Name and line of the first header.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Text<'a>, u32)> + '_ {
        self.items.iter().flatten().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use crate::policy::{Program, Version};
    use std::format;

    const SAMBA: Program = Program::Samba(None);
    const KSMBD: Program = Program::Ksmbd(None);

    fn policy(program: Program) -> Policy<'static> {
        Policy::new(program, &[], &[])
    }

    #[test]
    fn last_one_in_samba_first_one_in_ksmbd() {
        let text = b"[global]\npath = /a\n[GLOBAL]\npath =\npath = /b\n[x]\npath = /c\n";
        for (program, expected) in [(SAMBA, "/b"), (KSMBD, "/a")] {
            let mut findings = Findings::<8>::new();
            let values = collect(text, &policy(program), Section::Global, None, &mut findings);
            let path = values.get(Key::Path).map(|setting| setting.value.is(expected));
            assert_eq!(path, Some(true), "{expected}");
            let lines: std::vec::Vec<_> = findings
                .iter()
                .map(|finding| (finding.kind, finding.line, finding.related))
                .collect();
            if program == SAMBA {
                assert_eq!(
                    lines,
                    [
                        (FindingKind::Repeated, Some(4), Some(2)),
                        (FindingKind::Repeated, Some(5), Some(4)),
                    ]
                );
            } else {
                assert_eq!(lines, [(FindingKind::Repeated, Some(5), Some(2))]);
            }
        }
    }

    #[test]
    fn synonyms_share_a_place() {
        let text = b"[x]\nread only = yes\nwriteable = no\nwrite ok = yes\n";
        let name = Section::Share(Text::new(b"X"));
        let mut findings = Findings::<8>::new();
        let values = collect(text, &policy(SAMBA), name, Some(1), &mut findings);
        assert_eq!(values.get(Key::ReadOnly).and_then(|setting| setting.flag()), Some(false));
        assert!(!values.flag(Key::ReadOnly, true, true));
        assert!(values.flag(Key::Available, true, false));
        // `writeable = no` says the same as line 2, line 4 the opposite of line 3.
        let found: std::vec::Vec<_> = findings.iter().map(|finding| finding.kind).collect();
        assert_eq!(found, [FindingKind::Repeated]);
        let first = findings.iter().next().map(|finding| (finding.line, finding.share));
        assert_eq!(first, Some((Some(4), Some(1))));
    }

    #[test]
    fn places() {
        let entry = |name: &str, program| match find(Text::new(name.as_bytes()), program) {
            Found::Judged(entry) => entry,
            _ => panic!("{name} is judged"),
        };
        let share = Section::Share(Text::EMPTY);
        let interfaces = entry("interfaces", SAMBA);
        assert_eq!(status(interfaces, Section::Global, &policy(SAMBA)), Status::Works);
        assert_eq!(status(interfaces, share, &policy(SAMBA)), Status::Misplaced);
        let new = entry("server smb encrypt", SAMBA);
        let old = policy(Program::Samba(Some(Version::new(4, 13, 0))));
        assert_eq!(status(new, share, &old), Status::TooNew);
        assert_eq!(status(new, share, &policy(SAMBA)), Status::Works);
        let encryption = entry("smb3 encryption", KSMBD);
        assert_eq!(status(encryption, share, &policy(KSMBD)), Status::Misplaced);
        let later = policy(Program::Ksmbd(Some(Version::new(3, 5, 8))));
        assert_eq!(status(encryption, share, &later), Status::Works);
    }

    #[test]
    fn sections() {
        let text = b"a = 1\n[globals]\nb = 1\n[x]\nc = 1";
        let in_share = |is_samba| -> std::vec::Vec<(bool, bool)> {
            Walk::new(text, is_samba)
                .map(|line| (line.has_section, line.section.is_share()))
                .collect()
        };
        let share = (true, true);
        let global = (true, false);
        assert_eq!(in_share(true), [(false, false), global, global, share, share]);
        assert_eq!(in_share(false), [(false, false), share, share, share, share]);
    }

    #[test]
    fn list_of_shares_is_limited() {
        let names: std::vec::Vec<_> = (0..=MAX_SHARES).map(|at| format!("share {at}")).collect();
        let mut shares = Shares::new();
        for (name, line) in names.iter().zip(1..) {
            let added = shares.add(Text::new(name.as_bytes()), line);
            let is_full = name.ends_with(" 64");
            assert_eq!(added, if is_full { Added::Full } else { Added::New }, "{name}");
        }
        assert_eq!(shares.add(Text::new(b"Share3"), 1), Added::Again);
        assert_eq!(shares.iter().count(), MAX_SHARES);
    }
}
