//! Results of an audit.

use core::fmt;

use crate::device::DeviceKind;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, or not effective as written.
    Medium,
    /// Every user or a connected device can take over a part of the system, or rules
    /// were not evaluated.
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

/// Who chooses a text that a rule inserts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TextSource {
    /// The connected device, a medium in it, or something nearby, as with
    /// `$attr{serial}`.
    Device,
    /// Not known here, as with `%c` or properties and attributes that this crate does
    /// not know.
    Unknown,
    /// The device, but udev is expected to have replaced unusual characters, as in the
    /// properties `ID_*`.
    Cleaned,
}

impl fmt::Display for TextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Device => "text from the device",
            Self::Unknown => "text of unknown origin",
            Self::Cleaned => "text from the device with unusual characters replaced",
        })
    }
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The list of files is empty.
    NoFiles,
    /// More files than are evaluated. None was.
    TooManyFiles,
    /// The text is larger than is evaluated. Nothing in it was judged.
    FileTooLarge,
    /// The name does not end in `.rules`, so udev does not read the file.
    FileNotRead,
    /// A file with the same name in a directory of higher rank replaces this one.
    FileReplaced,
    /// Another file has the same name, and the rank of their directories is not known.
    /// Both were judged, although udev reads only one.
    FileRepeated,
    /// The text has no rule. A file can switch off another one this way.
    NoRules,
    /// The text is UTF-16. Nothing in it was judged.
    Utf16,
    /// The text has a NUL byte. What follows it was judged as a new line.
    NulByte,
    /// The text has carriage returns.
    CarriageReturn,
    /// The line has control characters, unusual blanks, invisible or text direction
    /// characters, or is no valid UTF-8, and may look different from what is read.
    MisleadingCharacter,
    /// A comment stands between the lines of a rule. Not all manuals say that this
    /// works.
    CommentInRule,
    /// The rule ends with a backslash at the end of the text. udev ignores it.
    ContinuedAtEnd,
    /// The rule is longer than is evaluated. It was not judged.
    RuleTooLong,
    /// The rule has more expressions than are evaluated. The rest was not judged.
    TooManyExpressions,
    /// An expression cannot be read. udev ignores the rule. What stands in front of the
    /// expression was judged.
    RuleBroken,
    /// udev does not know the key and ignores the rule.
    KeyUnknown,
    /// The part in braces is missing, unknown, or does not belong to this key. udev
    /// ignores the rule.
    AttributeWrong,
    /// The key does not take this operator, such as `MODE=="0600"`. udev ignores the
    /// rule.
    OperatorWrong,
    /// The value is not possible for this key, such as `MODE="0668"`.
    ValueWrong,
    /// The value cannot be decided from the text.
    ValueUnclear,
    /// The rule uses something that the manual names only since this release of systemd.
    NeedsRelease(u16),
    /// The condition can never be true, so the rule has no effect.
    NeverMatches,
    /// The rule is for removed devices only. Names and permissions have no effect then.
    NoEffectOnRemove,
    /// `GOTO` without a label behind it. udev ignores it, so the rules that it should
    /// skip apply to all devices.
    LabelMissing,
    /// More labels in the text than are evaluated, or more jumps up to here. The other
    /// rules were judged as if no `GOTO` skipped them.
    TooManyLabels,
    /// A `GOTO` without a condition skips this rule and all others up to its label.
    /// They were judged nevertheless. Reported once for each `GOTO`.
    RuleSkipped,
    /// udev does not know the option and ignores it.
    OptionUnknown,
    /// The option restricted older releases and no longer exists.
    OptionRemoved,

    /// Every user may write.
    WritableByAll(DeviceKind),
    /// Every user may read.
    ReadableByAll(DeviceKind),
    /// The group is one that usually has many users.
    BroadGroup(DeviceKind),
    /// Owner or group is `nobody` or `nogroup`, which unrelated services share.
    SharedAccount(DeviceKind),
    /// Owner or group is unusual for a device through which one can become root.
    UnusualAccount(DeviceKind),
    /// Owner or group is a number for people, not for services. Some releases of
    /// systemd ignore the rule or the account.
    NonSystemAccount,
    /// The mode has bits to execute, or setuid, setgid or sticky.
    ModeOdd,
    /// `:=` keeps later files from closing the device again.
    OpenFinal,
    /// The tag gives access to the user who sits at the device.
    UserAccess(DeviceKind),
    /// A program changes permissions or owners, which this crate cannot follow.
    PermissionsByProgram,

    /// Starts a shell.
    StartsShell,
    /// Starts a script. Its text was not judged.
    StartsScript,
    /// Starts a program about which this crate knows nothing.
    ProgramNotJudged,
    /// The text does not say which program runs in the end.
    ProgramUnclear,
    /// A program without an absolute path, which udev looks up in its own directory.
    ProgramRelative,
    /// A program, script or file is in a place where usually every user can write.
    WritablePlace,
    /// A program, script or file is in a home directory or on a removable medium.
    UserPlace,
    /// Starts a server for debugging, or a shell without a password.
    DebugServer,
    /// Starts a service without encryption, such as Telnet.
    ClearTextService,
    /// Starts a tool that connects programs to the network.
    NetworkTool,
    /// `RUN=` or `RUN:=` removes commands of earlier rules.
    RunListReplaced,
    /// Inserted text is part of a command that a shell reads.
    TextInShell(TextSource),
    /// Inserted text is part of the name of the program.
    TextInProgram(TextSource),
    /// Inserted text is part of a path.
    TextInPath(TextSource),
    /// Inserted text is an argument of a program or the name of a unit.
    TextInArgument(TextSource),
    /// Inserted text is part of a link below `/dev`, or of the name of a device.
    TextInLink(TextSource),

    /// Mounts a medium. Medium without `nosuid` and `nodev`.
    Mounts,
    /// A service mounts the medium.
    AutomaticMount,
    /// Authorises USB devices, so the kernel uses them. Thunderbolt has an attribute of
    /// the same name.
    UsbAuthorized,
    /// Loads a kernel module.
    KernelModule,
    /// Starts a unit of systemd. The unit was not judged.
    StartsUnit,
    /// Sets a parameter of the kernel, which was not judged.
    KernelParameter,
    /// Sets a security label, which was not judged.
    SecurityLabel,
    /// Changes of the device by other programs are not noticed.
    WatchOff,
    /// udev reports fewer messages for the device.
    LogLowered,
    /// The text looks like a password, key or token. Every user can usually read rules.
    Secret,
}

impl FindingKind {
    /// A stable code, such as `UDEV-WRITABLE-BY-ALL`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoFiles => "UDEV-NO-FILES",
            Self::TooManyFiles => "UDEV-TOO-MANY-FILES",
            Self::FileTooLarge => "UDEV-FILE-TOO-LARGE",
            Self::FileNotRead => "UDEV-FILE-NOT-READ",
            Self::FileReplaced => "UDEV-FILE-REPLACED",
            Self::FileRepeated => "UDEV-FILE-REPEATED",
            Self::NoRules => "UDEV-NO-RULES",
            Self::Utf16 => "UDEV-UTF16",
            Self::NulByte => "UDEV-NUL",
            Self::CarriageReturn => "UDEV-CR",
            Self::MisleadingCharacter => "UDEV-MISLEADING-CHAR",
            Self::CommentInRule => "UDEV-COMMENT-IN-RULE",
            Self::ContinuedAtEnd => "UDEV-CONTINUED-AT-END",
            Self::RuleTooLong => "UDEV-RULE-TOO-LONG",
            Self::TooManyExpressions => "UDEV-TOO-MANY-EXPRESSIONS",
            Self::RuleBroken => "UDEV-RULE-BROKEN",
            Self::KeyUnknown => "UDEV-KEY-UNKNOWN",
            Self::AttributeWrong => "UDEV-ATTRIBUTE-WRONG",
            Self::OperatorWrong => "UDEV-OPERATOR-WRONG",
            Self::ValueWrong => "UDEV-VALUE-WRONG",
            Self::ValueUnclear => "UDEV-VALUE-UNCLEAR",
            Self::NeedsRelease(_) => "UDEV-NEEDS-RELEASE",
            Self::NeverMatches => "UDEV-NEVER-MATCHES",
            Self::NoEffectOnRemove => "UDEV-NO-EFFECT-ON-REMOVE",
            Self::LabelMissing => "UDEV-LABEL-MISSING",
            Self::TooManyLabels => "UDEV-TOO-MANY-LABELS",
            Self::RuleSkipped => "UDEV-RULE-SKIPPED",
            Self::OptionUnknown => "UDEV-OPTION-UNKNOWN",
            Self::OptionRemoved => "UDEV-OPTION-REMOVED",
            Self::WritableByAll(_) => "UDEV-WRITABLE-BY-ALL",
            Self::ReadableByAll(_) => "UDEV-READABLE-BY-ALL",
            Self::BroadGroup(_) => "UDEV-BROAD-GROUP",
            Self::SharedAccount(_) => "UDEV-SHARED-ACCOUNT",
            Self::UnusualAccount(_) => "UDEV-UNUSUAL-ACCOUNT",
            Self::NonSystemAccount => "UDEV-NON-SYSTEM-ACCOUNT",
            Self::ModeOdd => "UDEV-MODE-ODD",
            Self::OpenFinal => "UDEV-OPEN-FINAL",
            Self::UserAccess(_) => "UDEV-USER-ACCESS",
            Self::PermissionsByProgram => "UDEV-PERMISSIONS-BY-PROGRAM",
            Self::StartsShell => "UDEV-SHELL",
            Self::StartsScript => "UDEV-SCRIPT",
            Self::ProgramNotJudged => "UDEV-PROGRAM",
            Self::ProgramUnclear => "UDEV-PROGRAM-UNCLEAR",
            Self::ProgramRelative => "UDEV-PROGRAM-RELATIVE",
            Self::WritablePlace => "UDEV-WRITABLE-PLACE",
            Self::UserPlace => "UDEV-USER-PLACE",
            Self::DebugServer => "UDEV-DEBUG",
            Self::ClearTextService => "UDEV-CLEAR-TEXT-SERVICE",
            Self::NetworkTool => "UDEV-NET-TOOL",
            Self::RunListReplaced => "UDEV-RUN-LIST-REPLACED",
            Self::TextInShell(_) => "UDEV-TEXT-IN-SHELL",
            Self::TextInProgram(_) => "UDEV-TEXT-IN-PROGRAM",
            Self::TextInPath(_) => "UDEV-TEXT-IN-PATH",
            Self::TextInArgument(_) => "UDEV-TEXT-IN-ARGUMENT",
            Self::TextInLink(_) => "UDEV-TEXT-IN-LINK",
            Self::Mounts => "UDEV-MOUNT",
            Self::AutomaticMount => "UDEV-AUTOMATIC-MOUNT",
            Self::UsbAuthorized => "UDEV-USB-AUTHORIZED",
            Self::KernelModule => "UDEV-KERNEL-MODULE",
            Self::StartsUnit => "UDEV-UNIT",
            Self::KernelParameter => "UDEV-KERNEL-PARAMETER",
            Self::SecurityLabel => "UDEV-SECURITY-LABEL",
            Self::WatchOff => "UDEV-WATCH-OFF",
            Self::LogLowered => "UDEV-LOG-LOWERED",
            Self::Secret => "UDEV-SECRET",
        }
    }

    /// The kind of device, for findings about access.
    #[must_use]
    pub const fn device(self) -> Option<DeviceKind> {
        match self {
            Self::WritableByAll(kind)
            | Self::ReadableByAll(kind)
            | Self::BroadGroup(kind)
            | Self::SharedAccount(kind)
            | Self::UnusualAccount(kind)
            | Self::UserAccess(kind) => Some(kind),
            _ => None,
        }
    }

    /// Who chooses the inserted text, for findings about it.
    #[must_use]
    pub const fn text_source(self) -> Option<TextSource> {
        match self {
            Self::TextInShell(source)
            | Self::TextInProgram(source)
            | Self::TextInPath(source)
            | Self::TextInArgument(source)
            | Self::TextInLink(source) => Some(source),
            _ => None,
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::NoFiles => "no files were given",
            Self::TooManyFiles => "too many files; none was judged",
            Self::FileTooLarge => "text too large; not judged",
            Self::FileNotRead => "name without .rules; udev does not read the file",
            Self::FileReplaced => "a file with the same name replaces this one; not judged",
            Self::FileRepeated => "another file has the same name; udev reads only one",
            Self::NoRules => "no rule in this text",
            Self::Utf16 => "UTF-16; nothing was judged",
            Self::NulByte => "NUL byte; what follows was judged as a new line",
            Self::CarriageReturn => "carriage return",
            Self::MisleadingCharacter => "characters that can hide what is read",
            Self::CommentInRule => "comment between the lines of a rule",
            Self::ContinuedAtEnd => "backslash at the end of the text; udev ignores the rule",
            Self::RuleTooLong => "rule too long; not judged",
            Self::TooManyExpressions => "too many expressions; the rest was not judged",
            Self::RuleBroken => "expression that cannot be read; udev ignores the rule",
            Self::KeyUnknown => "unknown key; udev ignores the rule",
            Self::AttributeWrong => "wrong or missing part in braces; udev ignores the rule",
            Self::OperatorWrong => "the key does not take this operator; udev ignores the rule",
            Self::ValueWrong => "value that is not possible for this key",
            Self::ValueUnclear => "value that cannot be decided from the text",
            Self::NeedsRelease(_) => "in the manual of systemd since",
            Self::NeverMatches => "condition that is never true",
            Self::NoEffectOnRemove => "no effect when a device is removed",
            Self::LabelMissing => {
                "GOTO without a label behind it; the rules to be skipped apply to all devices"
            }
            Self::TooManyLabels => {
                "too many labels or jumps; rules were judged as if nothing is skipped"
            }
            Self::RuleSkipped => {
                "always skipped by a GOTO, like all rules up to its label; judged nevertheless"
            }
            Self::OptionUnknown => "unknown option; no effect",
            Self::OptionRemoved => "option that no longer exists; no effect",
            Self::WritableByAll(_) => "every user may write",
            Self::ReadableByAll(_) => "every user may read",
            Self::BroadGroup(_) => "access for a group that usually has many users",
            Self::SharedAccount(_) => "access for an account that unrelated services share",
            Self::UnusualAccount(_) => "unusual account for a device that is as good as root",
            Self::NonSystemAccount => "account of a person; some releases of systemd ignore it",
            Self::ModeOdd => "mode with bits that a device does not need",
            Self::OpenFinal => ":= keeps later files from closing the device",
            Self::UserAccess(_) => "access for the user who sits at the device",
            Self::PermissionsByProgram => "a program changes permissions; not followed",
            Self::StartsShell => "starts a shell",
            Self::StartsScript => "starts a script; not judged",
            Self::ProgramNotJudged => "starts a program; not judged",
            Self::ProgramUnclear => "the text does not say which program runs in the end",
            Self::ProgramRelative => "program without an absolute path",
            Self::WritablePlace => "in a place where usually every user can write",
            Self::UserPlace => "in a home directory or on a removable medium",
            Self::DebugServer => "starts a debug server or a shell without a password",
            Self::ClearTextService => "starts a service without encryption",
            Self::NetworkTool => "starts a tool that connects programs to the network",
            Self::RunListReplaced => "removes commands of earlier rules",
            Self::TextInShell(_) => "in a command that a shell reads",
            Self::TextInProgram(_) => "in the name of the program",
            Self::TextInPath(_) => "in a path",
            Self::TextInArgument(_) => "in an argument or the name of a unit",
            Self::TextInLink(_) => "in the name of a device or link",
            Self::Mounts => "mounts a medium; use nosuid, nodev and noexec",
            Self::AutomaticMount => "a service mounts the medium",
            Self::UsbAuthorized => "authorises USB or Thunderbolt devices",
            Self::KernelModule => "loads a kernel module",
            Self::StartsUnit => "starts a unit; not judged",
            Self::KernelParameter => "sets a parameter of the kernel; not judged",
            Self::SecurityLabel => "sets a security label; not judged",
            Self::WatchOff => "changes by other programs are not noticed",
            Self::LogLowered => "fewer messages for this device",
            Self::Secret => "looks like a secret; every user can usually read rules",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(kind) = self.device() {
            write!(f, "{kind}: ")?;
        }
        if let Some(source) = self.text_source() {
            write!(f, "{source} ")?;
        }
        f.write_str(self.message())?;
        match self {
            Self::NeedsRelease(release) => write!(f, " {release}"),
            _ => Ok(()),
        }
    }
}

/// A place in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Place {
    /// The position of the file in the slice, counted from 0. `None` for
    /// [`audit`](crate::audit).
    pub file: Option<usize>,
    /// The line, counted from 1. `None` if it is about the whole file.
    pub line: Option<u32>,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.file, self.line) {
            (Some(file), Some(line)) => write!(f, "file {file}, line {line}"),
            (Some(file), None) => write!(f, "file {file}"),
            (None, Some(line)) => write!(f, "line {line}"),
            (None, None) => f.write_str("text"),
        }
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Where. The line is the first one of the rule.
    pub place: Place,
    /// Another place that belongs to it: an earlier rule that closed the same kind of
    /// device, the `GOTO` that skips a rule, or the other file with the same name.
    pub related: Option<Place>,
}

impl fmt::Display for Finding {
    /// For example `[high] UDEV-WRITABLE-BY-ALL: file 0, line 3: memory: every user may
    /// write`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: {}: {}",
            self.severity,
            self.kind.code(),
            self.place,
            self.kind
        )?;
        match self.related {
            Some(related) => write!(f, " (see {related})"),
            None => Ok(()),
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). They are in the order in
/// which udev reads the files; findings about the form of a text precede those about
/// its rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len = self.len.saturating_add(1);
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind. `None` if none is stored but some
    /// were dropped.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> Option<bool> {
        if self.iter().any(|finding| finding.kind == kind) {
            Some(true)
        } else if self.dropped > 0 {
            None
        } else {
            Some(false)
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was found, not even something that was dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

/// How many different findings of one rule are remembered to report each only once.
const REMEMBERED: usize = 24;

/// Hands findings on with their place.
pub(crate) struct Report<'s> {
    sink: &'s mut dyn FnMut(Finding),
    file: Option<usize>,
    line: Option<u32>,
    seen: [Option<(Severity, FindingKind)>; REMEMBERED],
    count: usize,
}

impl<'s> Report<'s> {
    pub(crate) fn new(sink: &'s mut dyn FnMut(Finding), file: Option<usize>) -> Self {
        Self {
            sink,
            file,
            line: None,
            seen: [None; REMEMBERED],
            count: 0,
        }
    }

    /// From here on, findings are about the rule in this line.
    pub(crate) fn go_to(&mut self, line: u32) {
        self.line = Some(line);
        self.seen = [None; REMEMBERED];
        self.count = 0;
    }

    pub(crate) fn place(&self) -> Place {
        Place {
            file: self.file,
            line: self.line,
        }
    }

    pub(crate) fn add(&mut self, severity: Severity, kind: FindingKind) {
        self.add_related(severity, kind, None);
    }

    /// The same finding is reported once for each rule.
    pub(crate) fn add_related(
        &mut self,
        severity: Severity,
        kind: FindingKind,
        related: Option<Place>,
    ) {
        let entry = Some((severity, kind));
        if self.seen.contains(&entry) {
            return;
        }
        if let Some(place) = self.seen.get_mut(self.count) {
            *place = entry;
            self.count = self.count.saturating_add(1);
        }
        let place = self.place();
        (self.sink)(Finding {
            severity,
            kind,
            place,
            related,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    fn finding(severity: Severity, kind: FindingKind, line: u32) -> Finding {
        Finding {
            severity,
            kind,
            place: Place {
                file: None,
                line: Some(line),
            },
            related: None,
        }
    }

    #[test]
    fn messages() {
        let open = FindingKind::WritableByAll(DeviceKind::Memory);
        let mut in_file = finding(Severity::High, open, 3);
        in_file.place.file = Some(0);
        in_file.related = Some(Place {
            file: Some(2),
            line: None,
        });
        let mut whole = finding(Severity::Info, FindingKind::NoRules, 1);
        whole.place.line = None;
        for (finding, expected) in [
            (
                in_file,
                "[high] UDEV-WRITABLE-BY-ALL: file 0, line 3: memory: every user may write \
                 (see file 2)",
            ),
            (
                finding(
                    Severity::High,
                    FindingKind::TextInShell(TextSource::Device),
                    7,
                ),
                "[high] UDEV-TEXT-IN-SHELL: line 7: text from the device in a command that a \
                 shell reads",
            ),
            (
                finding(Severity::Info, FindingKind::NeedsRelease(257), 1),
                "[info] UDEV-NEEDS-RELEASE: line 1: in the manual of systemd since 257",
            ),
            (whole, "[info] UDEV-NO-RULES: text: no rule in this text"),
        ] {
            assert_eq!(finding.to_string(), expected);
        }
    }

    #[test]
    fn a_full_list_counts_on() {
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        assert_eq!(findings.contains(FindingKind::Secret), Some(false));
        findings.push(finding(Severity::Low, FindingKind::Secret, 1));
        findings.push(finding(Severity::High, FindingKind::NulByte, 2));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::Secret), Some(true));
        assert_eq!(findings.contains(FindingKind::NulByte), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.push(finding(Severity::Low, FindingKind::Secret, 1));
        assert!(!none.is_empty());
        assert_eq!(none.len(), 0);
    }

    #[test]
    fn once_for_each_rule() {
        let mut found = Vec::new();
        let mut sink = |finding: Finding| found.push(finding);
        let mut report = Report::new(&mut sink, Some(4));
        report.go_to(2);
        report.add(Severity::Info, FindingKind::StartsShell);
        report.add(Severity::Info, FindingKind::StartsShell);
        report.add(Severity::Low, FindingKind::StartsShell);
        report.go_to(3);
        report.add(Severity::Info, FindingKind::StartsShell);
        let lines: Vec<_> = found.iter().map(|finding| finding.place.line).collect();
        assert_eq!(lines, [Some(2), Some(2), Some(3)]);
    }
}
