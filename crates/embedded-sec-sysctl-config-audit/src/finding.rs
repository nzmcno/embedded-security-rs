//! Findings and the report that collects them.

use core::fmt;

use crate::{Setting, SettingSet};

/// How serious a finding is, from least to most.
///
/// The severities are this crate's judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or something this crate cannot see.
    Info,
    /// A smaller weakness, or a line that may not do what it seems to do.
    Low,
    /// Weakens the device, or a line that is not understood.
    Medium,
    /// A serious weakness, or an important part was not evaluated.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Why a value could not be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ValueProblem {
    /// There is nothing behind the `=`.
    Empty,
    /// The value is not a number.
    NotANumber,
    /// The number is not among the documented values.
    OutOfRange,
    /// The number begins with a zero and differs between octal and decimal.
    LeadingZero,
    /// The value has several parts, but the setting takes one number.
    SeveralParts,
    /// The value has quotation marks. No tool documents them, so they may be written too.
    Quoted,
    /// The value contains `#` or `;`. Comments are only documented for whole lines.
    CommentBehind,
    /// The value is not a plain absolute path.
    NotAPath,
    /// The value is longer than the kernel accepts.
    TooLong,
}

impl fmt::Display for ValueProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "is empty",
            Self::NotANumber => "is not a number",
            Self::OutOfRange => "is not a documented one",
            Self::LeadingZero => "differs between octal and decimal",
            Self::SeveralParts => "has several parts",
            Self::Quoted => "has quotation marks",
            Self::CommentBehind => "contains a comment character",
            Self::NotAPath => "is not a plain absolute path",
            Self::TooLong => "is too long",
        })
    }
}

/// What was found.
///
/// No variant carries text from the files. A [`Setting`] is an entry of this crate's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// No file was supplied, so nothing was checked.
    NoFiles,
    /// The input exceeds [`MAX_FILES`](crate::MAX_FILES),
    /// [`MAX_TOTAL_LEN`](crate::MAX_TOTAL_LEN) or [`MAX_ASSIGNMENTS`](crate::MAX_ASSIGNMENTS).
    /// No setting was judged.
    LimitExceeded,
    /// The tool is not stated. Which line counts is then unknown.
    ToolNotStated,
    /// The tool does not read this file. Its lines were not evaluated.
    FileNotRead,
    /// A file of the same name in a higher directory replaces this one.
    FileReplaced,
    /// The file is UTF-16. It was not evaluated.
    Utf16,
    /// The file begins with a byte order mark, which may become part of the first name.
    ByteOrderMark,
    /// Lines end with a carriage return, which may become part of the value. Reported for the
    /// first such line of a file.
    CarriageReturn,
    /// The line contains a control character or a text direction character and may look different
    /// from what the tool reads. Reported for the first such line of a file.
    MisleadingCharacter,
    /// The line contains a NUL byte and was not evaluated.
    NulByte,
    /// The line is no comment and has no `=`.
    NoEqualsSign,
    /// The name begins with a slash, or has an empty part or a character that names do not have.
    NameUnusual,
    /// There is no such setting in the table, but one with nearly this name. The line probably
    /// does not set it.
    NameLikelyWrong(Setting),
    /// The name of the interface contains the separator, such as `eth0.100` in a name with dots.
    /// The line then names something that does not exist.
    InterfaceNameSplit(Setting),
    /// The name contains a slash. How the tool reads that is not documented.
    SeparatorUnclear(Setting),
    /// A pattern that may match a setting of the table. What it matches was not evaluated.
    PatternNotEvaluated,
    /// The tool knows patterns and exclusions only in newer versions, or does not document them.
    PatternVersion(Setting),
    /// The setting is excluded from patterns.
    Excluded(Setting),
    /// A dash in front of the name hides a failure, or the tool does not know it.
    LeadingDash(Setting),
    /// The value is hexadecimal, which the kernel documents for `kernel.sysrq` only. It was judged
    /// all the same.
    HexNumber(Setting),
    /// The value could not be judged.
    ValueUnclear(Setting, ValueProblem),
    /// Lines set different values, and which one counts is not known. All of them were judged. Also
    /// for a line that excludes a setting from patterns after an earlier line has set it.
    OrderMatters(Setting),
    /// A later line sets another value, which counts.
    Overridden(Setting),
    /// An earlier line sets a value that cannot be taken back, so this line has no effect.
    Latched(Setting),
    /// The value weakens the device.
    Weak(Setting),
    /// The value is worth knowing.
    Note(Setting),
    /// The value for an interface has no effect, because the one for `all` decides.
    NoEffect(Setting),
    /// Only interfaces that are created later are covered, through `default`. Interfaces that exist
    /// when the file is applied keep their value.
    DefaultOnly(Setting),
    /// The lines do not settle the value for every interface.
    NotSettled(Setting),
    /// The line is for a named interface. If the interface does not exist yet when the file is
    /// applied, the line has no effect.
    InterfaceMayNotExist(Setting),
    /// The setting exists only while a kernel module is loaded.
    NeedsModule(Setting),
    /// Only the kernels of some distributions have this setting.
    DistributionOnly(Setting),
    /// `net.ipv4.ip_forward` is changed after settings for interfaces. By the kernel documentation
    /// this sets configuration parameters back to defaults.
    ResetByForwarding,
    /// Number of lines with a setting that is not in the table. They were not judged.
    OtherSettings(u32),
    /// Number of settings of the table for which no line was found. Their values are unknown. See
    /// [`Report::missing`].
    SettingsMissing(u32),
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoFiles => "SCA-NO-FILES",
            Self::LimitExceeded => "SCA-LIMIT",
            Self::ToolNotStated => "SCA-TOOL",
            Self::FileNotRead => "SCA-NOT-READ",
            Self::FileReplaced => "SCA-REPLACED",
            Self::Utf16 => "SCA-UTF16",
            Self::ByteOrderMark => "SCA-BOM",
            Self::CarriageReturn => "SCA-CR",
            Self::MisleadingCharacter => "SCA-CHARACTER",
            Self::NulByte => "SCA-NUL",
            Self::NoEqualsSign => "SCA-NO-EQUALS",
            Self::NameUnusual => "SCA-NAME",
            Self::NameLikelyWrong(_) => "SCA-NAME-WRONG",
            Self::InterfaceNameSplit(_) => "SCA-INTERFACE-NAME",
            Self::SeparatorUnclear(_) => "SCA-SEPARATOR",
            Self::PatternNotEvaluated => "SCA-PATTERN",
            Self::PatternVersion(_) => "SCA-PATTERN-VERSION",
            Self::Excluded(_) => "SCA-EXCLUDED",
            Self::LeadingDash(_) => "SCA-DASH",
            Self::HexNumber(_) => "SCA-HEX",
            Self::ValueUnclear(..) => "SCA-VALUE",
            Self::OrderMatters(_) => "SCA-ORDER",
            Self::Overridden(_) => "SCA-OVERRIDDEN",
            Self::Latched(_) => "SCA-LATCHED",
            Self::Weak(_) => "SCA-WEAK",
            Self::Note(_) => "SCA-NOTE",
            Self::NoEffect(_) => "SCA-NO-EFFECT",
            Self::DefaultOnly(_) => "SCA-DEFAULT-ONLY",
            Self::NotSettled(_) => "SCA-NOT-SETTLED",
            Self::InterfaceMayNotExist(_) => "SCA-INTERFACE",
            Self::NeedsModule(_) => "SCA-MODULE",
            Self::DistributionOnly(_) => "SCA-DISTRIBUTION",
            Self::ResetByForwarding => "SCA-RESET",
            Self::OtherSettings(_) => "SCA-OTHER",
            Self::SettingsMissing(_) => "SCA-MISSING",
        }
    }

    /// Returns the setting concerned, if the finding is about one of the table.
    #[must_use]
    pub const fn setting(&self) -> Option<Setting> {
        match self {
            Self::NameLikelyWrong(setting)
            | Self::InterfaceNameSplit(setting)
            | Self::SeparatorUnclear(setting)
            | Self::PatternVersion(setting)
            | Self::Excluded(setting)
            | Self::LeadingDash(setting)
            | Self::HexNumber(setting)
            | Self::ValueUnclear(setting, _)
            | Self::OrderMatters(setting)
            | Self::Overridden(setting)
            | Self::Latched(setting)
            | Self::Weak(setting)
            | Self::Note(setting)
            | Self::NoEffect(setting)
            | Self::DefaultOnly(setting)
            | Self::NotSettled(setting)
            | Self::InterfaceMayNotExist(setting)
            | Self::NeedsModule(setting)
            | Self::DistributionOnly(setting) => Some(*setting),
            Self::ResetByForwarding => Some(Setting::IpForward),
            _ => None,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NoFiles => "no file was supplied",
            Self::LimitExceeded => "input exceeds a limit; no setting was judged",
            Self::ToolNotStated => "tool not stated; which line counts is unknown",
            Self::FileNotRead => "the tool does not read this file",
            Self::FileReplaced => "replaced by a file of the same name in a higher directory",
            Self::Utf16 => "text is UTF-16, not evaluated",
            Self::ByteOrderMark => "byte order mark at the start",
            Self::CarriageReturn => "line ends with a carriage return",
            Self::MisleadingCharacter => "misleading control or text direction character",
            Self::NulByte => "line has a NUL byte, not evaluated",
            Self::NoEqualsSign => "line has no equals sign",
            Self::NameUnusual => "unusual name",
            Self::NameLikelyWrong(_) => "probably meant by a line with a wrong name",
            Self::InterfaceNameSplit(_) => "interface name contains the separator",
            Self::SeparatorUnclear(_) => "slash in the name, which the tool does not document",
            Self::PatternNotEvaluated => "pattern may match settings of the table; not evaluated",
            Self::PatternVersion(_) => "pattern or exclusion that not every version knows",
            Self::Excluded(_) => "excluded from patterns",
            Self::LeadingDash(_) => "dash hides a failure",
            Self::HexNumber(_) => "hexadecimal value, not documented here",
            Self::ValueUnclear(setting, problem) => {
                return write!(f, "{setting}: value {problem}")
            }
            Self::OrderMatters(_) => "lines disagree, and which one counts is not known",
            Self::Overridden(_) => "a later line sets another value",
            Self::Latched(_) => "an earlier value cannot be taken back",
            Self::Weak(_) => "value weakens the device",
            Self::Note(_) => "value is worth knowing",
            Self::NoEffect(_) => "no effect, the value for all interfaces decides",
            Self::DefaultOnly(_) => "covers only interfaces that are created later",
            Self::NotSettled(_) => "value is not settled for every interface",
            Self::InterfaceMayNotExist(_) => "no effect if the interface does not exist yet",
            Self::NeedsModule(_) => "exists only while a kernel module is loaded",
            Self::DistributionOnly(_) => "exists only in kernels of some distributions",
            Self::ResetByForwarding => "changed after interface settings, which it may reset",
            Self::OtherSettings(count) => {
                return write!(f, "{count} lines with settings that are not judged")
            }
            Self::SettingsMissing(count) => {
                return write!(f, "{count} settings are not in the files, values unknown")
            }
        };
        if let Some(setting) = self.setting() {
            write!(f, "{setting}: ")?;
        }
        f.write_str(text)
    }
}

/// One result of an audit.
///
/// To see the text, look up the line in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Index of the file in the slice that you supplied, counted from 0. `None` if no single file
    /// is concerned.
    pub file: Option<u8>,
    /// Line in the file, counted from 1. `None` if no single line is concerned.
    pub line: Option<u32>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(file) = self.file {
            write!(f, "file {file}")?;
            if let Some(line) = self.line {
                write!(f, " line {line}")?;
            }
            f.write_str(": ")?;
        }
        write!(f, "{}", self.kind)
    }
}

/// Findings of an audit. It stores the first `N` and counts the others.
#[derive(Debug, Clone, Copy)]
pub struct Report<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    /// Indexed by severity.
    counts: [usize; 4],
    pub(crate) missing: SettingSet,
}

impl<const N: usize> Report<N> {
    pub(crate) fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            counts: [0; 4],
            missing: SettingSet::all(),
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        if let Some(count) = self.counts.get_mut(finding.severity as usize) {
            *count = count.saturating_add(1);
        }
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        }
    }

    /// Iterates over the stored findings: first those about files and lines, then those about
    /// settings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// The settings of the table for which no line was evaluated. Their values are unknown: neither
    /// safe nor weak.
    #[must_use]
    pub const fn missing(&self) -> SettingSet {
        self.missing
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the audit found nothing at all, dropped findings included.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.highest_severity().is_none()
    }

    /// Number of findings that did not fit into `N`.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.counts
            .iter()
            .fold(0usize, |sum, &count| sum.saturating_add(count))
            .saturating_sub(self.len)
    }

    /// Number of findings of one severity, dropped ones included.
    #[must_use]
    pub fn count(&self, severity: Severity) -> usize {
        self.counts.get(severity as usize).copied().unwrap_or(0)
    }

    /// Highest severity found, dropped findings included. `None` means that nothing was found.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        [
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ]
        .into_iter()
        .find(|&severity| self.count(severity) > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn finding(severity: Severity) -> Finding {
        Finding {
            severity,
            kind: FindingKind::Weak(Setting::Sysrq),
            file: Some(2),
            line: Some(7),
        }
    }

    #[test]
    fn capacity_limits() {
        let mut none = Report::<0>::new();
        assert!(none.is_empty());
        assert_eq!(none.highest_severity(), None);
        none.push(finding(Severity::Low));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));

        let mut one = Report::<1>::new();
        one.push(finding(Severity::Info));
        assert_eq!((one.len(), one.dropped()), (1, 0));
        one.push(finding(Severity::High));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert_eq!(one.iter().count(), 1);
        assert_eq!(one.highest_severity(), Some(Severity::High));
        assert_eq!(one.count(Severity::High), 1);
        assert_eq!(one.count(Severity::Medium), 0);
    }

    #[test]
    fn display_format() {
        assert_eq!(
            format!("{}", finding(Severity::High)),
            "[high] SCA-WEAK: file 2 line 7: kernel.sysrq: value weakens the device"
        );
        let value = FindingKind::ValueUnclear(Setting::RpFilter, ValueProblem::OutOfRange);
        assert_eq!(
            format!("{value}"),
            "net.ipv4.conf.*.rp_filter: value is not a documented one"
        );
        let whole = Finding {
            severity: Severity::Info,
            kind: FindingKind::SettingsMissing(43),
            file: None,
            line: None,
        };
        assert_eq!(
            format!("{whole}"),
            "[info] SCA-MISSING: 43 settings are not in the files, values unknown"
        );
    }
}
