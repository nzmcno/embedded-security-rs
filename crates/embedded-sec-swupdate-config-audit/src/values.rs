//! The settings of one group, checked for their form.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::reader::Value;
use crate::setting::{self, Entry, Form, Section, Setting};
use crate::setup::Setup;
use crate::text::Text;

/// A value whose form was checked.
#[derive(Clone, Copy)]
pub(crate) enum Held<'a> {
    Text(Text<'a>),
    Flag(bool),
    Number(i64),
    /// A version, and whether every version satisfies it as a minimum.
    Release {
        is_zero: bool,
    },
    /// Right, but of no interest: a list, or a number with a dot.
    Other,
    /// Stands somewhere else, or is not written yet. There is a finding.
    Open,
    /// The right type with a content that is not. There is a finding.
    Invalid,
    /// Such as a number for a text. There is a finding.
    WrongType,
}

/// Which settings a group has.
#[derive(Clone, Copy)]
pub(crate) struct Names([u64; 3]);

const _: () = assert!(setting::COUNT <= 192);

impl Names {
    pub(crate) const NONE: Self = Self([0; 3]);

    /// Number of settings that both have.
    pub(crate) fn shared(self, other: Self) -> u32 {
        self.0
            .iter()
            .zip(other.0)
            .map(|(own, other)| (own & other).count_ones())
            .sum()
    }
}

/// The settings of a group. Of settings with the same name, the last one counts.
/// There is a finding about them.
pub(crate) struct Settings<'a> {
    places: [Option<(Held<'a>, u32)>; setting::COUNT],
}

impl<'a> Settings<'a> {
    pub(crate) const EMPTY: Self = Self {
        places: [None; setting::COUNT],
    };

    pub(crate) fn get(&self, setting: Setting) -> Option<(Held<'a>, u32)> {
        self.places.get(setting as usize).copied().flatten()
    }

    pub(crate) fn has(&self, setting: Setting) -> bool {
        self.get(setting).is_some()
    }

    /// Line of a setting, or 0.
    pub(crate) fn line(&self, setting: Setting) -> u32 {
        self.get(setting).map_or(0, |(_, line)| line)
    }

    pub(crate) fn text(&self, setting: Setting) -> Option<(Text<'a>, u32)> {
        match self.get(setting) {
            Some((Held::Text(text), line)) => Some((text, line)),
            _ => None,
        }
    }

    pub(crate) fn is_flag(&self, setting: Setting, value: bool) -> bool {
        matches!(self.get(setting), Some((Held::Flag(flag), _)) if flag == value)
    }

    pub(crate) fn put(&mut self, setting: Setting, held: Held<'a>, line: u32) {
        self.replace(setting, Some(held), line);
    }

    /// Sets or removes a value. `None` also removes an earlier one with the same
    /// name.
    pub(crate) fn replace(&mut self, setting: Setting, held: Option<Held<'a>>, line: u32) {
        if let Some(place) = self.places.get_mut(setting as usize) {
            *place = held.map(|held| (held, line));
        }
    }

    pub(crate) fn names(&self) -> Names {
        let mut names = Names::NONE;
        for (index, place) in self.places.iter().enumerate() {
            if place.is_some() {
                if let Some(word) = names.0.get_mut(index / 64) {
                    *word |= 1u64 << (index % 64);
                }
            }
        }
        names
    }
}

/// Checks the form of a value. `None` if the setting has no effect.
pub(crate) fn check<'a>(
    entry: &Entry,
    section: Section,
    value: Value<'a>,
    line: u32,
    setup: Setup,
    report: &mut Report<'_>,
) -> Option<Held<'a>> {
    if is_too_new(entry, section, line, setup, report) {
        return None;
    }
    let form = entry.form_in(section, setup);
    let held = match (form, value) {
        (_, Value::Text(text)) if text.is_placeholder() => Held::Open,
        (Form::Text | Form::Release | Form::Digits | Form::Count, Value::Text(text))
            if text.is_empty() =>
        {
            let kind = FindingKind::SettingEmpty(entry.setting);
            report(Finding::new(Severity::Low, kind, line));
            return None;
        }
        (Form::Text | Form::Any, Value::Text(text)) => Held::Text(text),
        (Form::Digits | Form::Count, Value::Text(text)) => {
            digits(text, 10).map_or(Held::Invalid, Held::Number)
        }
        (Form::Flag | Form::Any, Value::Flag(flag)) => Held::Flag(flag),
        (Form::Number | Form::Count | Form::Any, Value::Number(number)) => Held::Number(number),
        (Form::Release, Value::Text(text)) => match is_zero_release(text) {
            Some(is_zero) => Held::Release { is_zero },
            None => Held::Invalid,
        },
        (Form::Any, Value::Other) => Held::Other,
        _ => Held::WrongType,
    };
    if matches!(held, Held::Invalid | Held::WrongType) {
        report(invalid(entry.setting, line));
    }
    Some(held)
}

/// Reports a setting that the stated version does not have.
pub(crate) fn is_too_new(
    entry: &Entry,
    section: Section,
    line: u32,
    setup: Setup,
    report: &mut Report<'_>,
) -> bool {
    let first = entry.first_in(section);
    let is_too_new = first.is_some_and(|first| setup.is_older(first));
    if is_too_new {
        let kind = FindingKind::SettingTooNew(entry.setting);
        report(Finding::new(Severity::Medium, kind, line));
    }
    is_too_new
}

/// Severity High for what decides who can sign, and for what stops the start of
/// SWUpdate. Low where only a waiting time keeps its default.
pub(crate) fn invalid(setting: Setting, line: u32) -> Finding {
    let severity = match setting {
        Setting::PublicKeyFile
        | Setting::CaPath
        | Setting::GpgHomeDir
        | Setting::GpgmeProtocol
        | Setting::SelinuxContext => Severity::High,
        Setting::Retrywait | Setting::ConnectionTimeout => Severity::Low,
        _ => Severity::Medium,
    };
    Finding::new(severity, FindingKind::ValueInvalid(setting), line)
}

/// A name that is not read where it stands. Severity Low if nothing gets weaker
/// because of that.
pub(crate) fn without_effect(setting: Setting, line: u32) -> Finding {
    let severity = match setting {
        Setting::Loglevel
        | Setting::Api
        | Setting::Url
        | Setting::Namespace
        | Setting::Retry
        | Setting::Retries
        | Setting::Retrywait
        | Setting::RetrySleep
        | Setting::ConnectionTimeout
        | Setting::LuaConnectionTimeout
        | Setting::LowSpeedTimeout
        | Setting::MaxDownloadSpeed
        | Setting::LuaMaxDownloadSpeed
        | Setting::Interface
        | Setting::Iface
        | Setting::InitialReportResendPeriod
        | Setting::Nocheckanswer
        | Setting::Yieldtime
        | Setting::Usessl
        | Setting::Debug => Severity::Low,
        _ => Severity::Medium,
    };
    Finding::new(severity, FindingKind::SettingWithoutEffect(setting), line)
}

/// A text that has only digits. Numbers that do not fit become the largest one.
pub(crate) fn digits(text: Text<'_>, radix: u32) -> Option<i64> {
    if text.is_empty() {
        return None;
    }
    text.bytes().try_fold(0i64, |number, byte| {
        let digit = char::from(byte).to_digit(radix)?;
        let number = number.saturating_mul(i64::from(radix));
        Some(number.saturating_add(i64::from(digit)))
    })
}

/// Reads a version as the documentation describes it: numbers up to 65535 with
/// dots between them, or a semantic version. `Some(true)` if it is the lowest one.
/// `None` if it is no version.
pub(crate) fn is_zero_release(text: Text<'_>) -> Option<bool> {
    let mut bytes = text.bytes();
    let mut fields = 0usize;
    let mut number: Option<u32> = None;
    let mut is_zero = true;
    let mut has_large_number = false;
    let mut tail = None;
    loop {
        let byte = bytes.next();
        if let Some(digit @ b'0'..=b'9') = byte {
            let digit = u32::from(digit - b'0');
            let higher = number.unwrap_or(0).saturating_mul(10);
            number = Some(higher.saturating_add(digit));
            continue;
        }
        // The end of a number.
        let ended = number.take()?;
        // Only the first four are compared.
        if fields < 4 {
            is_zero &= ended == 0;
            has_large_number |= ended > 65_535;
        }
        fields = fields.saturating_add(1);
        match byte {
            Some(b'.') => {}
            Some(b'-' | b'+') => {
                tail = byte;
                break;
            }
            None => break,
            Some(_) => return None,
        }
    }
    let is_semantic = fields == 3;
    if tail.is_none() {
        return (is_semantic || !has_large_number).then_some(is_zero);
    }
    let mut length = 0usize;
    for byte in bytes {
        if !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'+' | b'.') {
            return None;
        }
        length = length.saturating_add(1);
    }
    (is_semantic && length > 0).then_some(is_zero)
}

/// Several places with the same finding, which is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    /// The first one in the text.
    pub(crate) line: u32,
    pub(crate) count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self { line: 0, count: 0 };

    /// The order does not matter: some places are only known at the end.
    pub(crate) fn add(&mut self, line: u32) {
        if self.count == 0 || line < self.line {
            self.line = line;
        }
        self.count = self.count.saturating_add(1);
    }

    /// Adds all places of another one.
    pub(crate) fn merge(&mut self, other: Self) {
        if other.count > 0 {
            self.add(other.line);
            self.count = self.count.saturating_add(other.count - 1);
        }
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut Report<'_>) {
        if self.count > 0 {
            report(Finding::new(severity, kind, self.line).counted(self.count));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Style;

    #[test]
    fn releases() {
        for (text, expected) in [
            ("1", Some(false)),
            ("0", Some(true)),
            ("0.0.0.0", Some(true)),
            ("0.0.0.1", Some(false)),
            ("0.0.0.0.1", Some(true)),
            ("65535.1", Some(false)),
            ("65536.1", None),
            ("65536.0.0", Some(false)),
            ("0.0.0.99999", None),
            ("0.0.0.0.99999", Some(true)),
            ("99999999999999999999.0.0", Some(false)),
            ("1.2.3-rc.1+b", Some(false)),
            ("0.0.0-1", Some(true)),
            ("1.2-rc", None),
            ("1.2.3.4-rc", None),
            ("1.2.3-", None),
            ("1.2.3- ", None),
            ("1..2", None),
            ("1.", None),
            (".1", None),
            ("v1", None),
            ("1 ", None),
            ("", None),
        ] {
            let version = Text::new(text.as_bytes(), Style::Bare);
            assert_eq!(is_zero_release(version), expected, "{text}");
        }
    }

    #[test]
    fn tallies() {
        let mut tally = Tally::NONE;
        let mut found = None;
        tally.report(Severity::Low, FindingKind::Hooks, &mut |finding| found = Some(finding));
        assert_eq!(found, None);
        tally.add(6);
        tally.add(9);
        tally.add(4);
        tally.report(Severity::Low, FindingKind::Hooks, &mut |finding| found = Some(finding));
        let expected = Finding::new(Severity::Low, FindingKind::Hooks, 4).counted(3);
        assert_eq!(found, Some(expected));

        let mut other = Tally::NONE;
        other.merge(Tally::NONE);
        assert_eq!((other.line, other.count), (0, 0));
        other.add(5);
        other.merge(tally);
        assert_eq!((other.line, other.count), (4, 4));
    }

    #[test]
    fn numbers_in_a_text() {
        for (text, radix, expected) in [
            ("0", 10, Some(0)),
            ("0660", 8, Some(0o660)),
            ("300", 10, Some(300)),
            ("99999999999999999999", 10, Some(i64::MAX)),
            ("0668", 8, None),
            ("0o660", 8, None),
            ("-1", 10, None),
            (" 1", 10, None),
            ("", 10, None),
        ] {
            let number = digits(Text::new(text.as_bytes(), Style::Bare), radix);
            assert_eq!(number, expected, "{text}");
        }
    }

    #[test]
    fn names_that_two_groups_share() {
        let mut first = Settings::EMPTY;
        assert_eq!(first.names().shared(first.names()), 0);
        // The first and the last place of the table.
        first.put(Setting::Verbose, Held::Other, 1);
        first.put(Setting::Namespace, Held::Other, 1);
        first.put(Setting::Url, Held::Other, 1);
        let mut second = Settings::EMPTY;
        second.put(Setting::Namespace, Held::Other, 2);
        second.put(Setting::Url, Held::Other, 2);
        second.put(Setting::Proxy, Held::Other, 2);
        assert_eq!(first.names().shared(second.names()), 2);
        second.replace(Setting::Url, None, 3);
        assert_eq!(first.names().shared(second.names()), 1);
    }
}
