//! Results of an audit.

use core::fmt;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A protection is weaker than it could be, or a detail is unclear.
    Low,
    /// Root depends on a server, on names of files or on something this crate cannot
    /// follow, or a line does not do what it seems to say.
    Medium,
    /// Other users can decide what root runs, a whole file is ignored, or the text was
    /// not judged completely.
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

/// A line in one of the texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// Index of the text in the slice given to
    /// [`audit_crontabs`](crate::audit_crontabs), from 0.
    pub file: usize,
    /// Line, counted from 1. For joined lines the first one.
    pub line: u32,
}

impl fmt::Display for Place {
    /// For example `file 0, line 7`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file {}, line {}", self.file, self.line)
    }
}

macro_rules! kinds {
    ($($name:ident $code:literal $message:literal;)*) => {
        /// What was found. No variant carries text from the input.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum FindingKind {
            $(#[doc = $message] $name,)*
        }

        impl FindingKind {
            /// All kinds, in the order of the documentation.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// Returns the stable identifier of this kind.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$name => $code,)*
                }
            }

            /// Returns the fixed description of this kind.
            #[must_use]
            pub const fn message(self) -> &'static str {
                match self {
                    $(Self::$name => $message,)*
                }
            }
        }
    };
}

kinds! {
    NothingSupplied "CTB-NO-FILE" "no text was given, nothing was judged";
    NoEntries "CTB-FILE-EMPTY" "text has no jobs and no settings";
    Utf16 "CTB-UTF16" "text is UTF-16 and was not judged";
    NulByte "CTB-NUL-BYTE" "NUL byte: cron programs lose the rest of the line";
    ByteOrderMark "CTB-BYTE-ORDER-MARK" "text starts with a byte order mark, which becomes a part of the first line";
    CarriageReturn "CTB-CARRIAGE-RETURN" "line ends with a carriage return, which becomes a part of the command";
    MisleadingCharacter "CTB-MISLEADING-CHAR" "control, invisible or text direction character";
    LineLong "CTB-LINE-LONG" "line is too long for this crate and was not judged";
    LimitReached "CTB-LIMIT" "more lines, names or lists than this crate looks at, not everything was judged";
    NoNewline "CTB-NEWLINE" "last line has no line end: some cron programs ignore the line, others the whole file";
    FileSkipped "CTB-FILE-SKIPPED" "cron does not read a file with this name";
    FileNotRead "CTB-FILE-NOT-READ" "this cron program does not read this kind of file, it was not judged";
    FileBackup "CTB-FILE-BACKUP" "name looks like a backup or a file that was switched off, but cron reads it";

    Syntax "CTB-LINE-SYNTAX" "line cannot be read: some cron programs ignore the line, others the whole file";
    UserMissing "CTB-USER-MISSING" "account is missing in front of the command";
    UserExtra "CTB-USER-EXTRA" "account in front of the command, which is not read as one in this kind of file";
    TimeNever "CTB-TIME-NEVER" "job never runs, there is no such time";
    TimeDays "CTB-TIME-DAYS" "day of month and day of week are combined: with most cron programs one of them is enough";
    TimeStep "CTB-TIME-STEP" "step is larger than the range, only its first value fits";
    EveryMinute "CTB-EVERY-MINUTE" "several jobs start every minute";
    Percent "CTB-PERCENT" "% without a backslash ends the command in most cron programs, the rest becomes its input";

    PathOpen "CTB-PATH-OPEN" "PATH has a directory in which others can usually write";
    PathRelative "CTB-PATH-RELATIVE" "PATH has an empty or relative entry";
    PathVariable "CTB-PATH-VARIABLE" "PATH uses a variable or ~, which cron does not replace";
    Shell "CTB-SHELL" "SHELL is not a usual shell in a usual place, commands were judged as for sh";
    VariableWritable "CTB-ENV-WRITABLE" "variable names a place in which others can usually write, and programs read code or settings there";
    VariableNotReplaced "CTB-ENV-VARIABLE" "cron does not replace variables in the value of a setting";
    VariableName "CTB-ENV-NAME" "name looks like a misspelled setting";
    VariableNoEffect "CTB-ENV-NO-EFFECT" "this setting has no effect, at least with some cron programs";
    MailValue "CTB-MAIL-VALUE" "value of MAILTO that cron cannot use, output is lost";
    MailOutside "CTB-MAIL-OUTSIDE" "output of the jobs is sent to another host";
    MailOff "CTB-MAIL-OFF" "no mail is sent, errors of the jobs may stay unseen";

    ProgramWritable "CTB-PROGRAM-WRITABLE" "program is in a place where others can usually write";
    ScriptWritable "CTB-SCRIPT-WRITABLE" "script, or file with commands, is in a place where others can usually write";
    ArgumentWritable "CTB-ARGUMENT-WRITABLE" "program works with a file or directory in a place where others can usually write";
    OutputWritable "CTB-OUTPUT-WRITABLE" "output goes to a file in a place where others can usually write";
    OutputOff "CTB-OUTPUT-OFF" "error messages are thrown away";
    RebootPlace "CTB-REBOOT-PLACE" "job at the start uses a program from a place that may be empty or missing then";
    Wildcard "CTB-WILDCARD" "wildcard at the start of an argument: the names of files can count as options";
    DownloadRun "CTB-DOWNLOAD-RUN" "something is downloaded and run, the server decides what";
    DownloadRunOpen "CTB-DOWNLOAD-RUN-OPEN" "something is downloaded and run, over http, without a check, or from an address that is not known here";
    DownloadClear "CTB-DOWNLOAD-CLEAR" "download without encryption";
    CheckOff "CTB-CHECK-OFF" "check of the certificate or of the host key is switched off";
    NetworkTool "CTB-NETWORK-TOOL" "program connects the network with files or other programs, look at it by hand";
    RightsOpen "CTB-RIGHTS-OPEN" "gives everybody the right to write, or lets a program run with the rights of its owner";
    Secret "CTB-SECRET" "text that looks like a password or key, others may see it in the list of processes or in mails";
    Unclear "CTB-UNCLEAR" "cannot be followed by this crate, look at it by hand";
    NotJudged "CTB-NOT-JUDGED" "starts a program or script that this crate knows nothing about";
    RunsAsRoot "CTB-ROOT" "job runs as root, some may not need it";

    AccessIgnored "CTB-ACCESS-IGNORED" "cron.deny has no effect, since there is a cron.allow";
    AccessConflict "CTB-ACCESS-CONFLICT" "account is in cron.allow and in cron.deny, it is allowed";
    AccessOpen "CTB-ACCESS-OPEN" "without a cron.allow, every account that is not in cron.deny may have a crontab";
    AccessLine "CTB-ACCESS-LINE" "line is not the name of one account and has no effect";
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Where. `None` only if nothing was given.
    pub place: Option<Place>,
    /// Time field, setting or program it is about, from a table of this crate.
    pub option: Option<&'static str>,
    /// Number of places. More than 1 only for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            place: None,
            option: None,
            count: 1,
        }
    }

    pub(crate) const fn at(mut self, place: Place) -> Self {
        self.place = Some(place);
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[high] CTB-PROGRAM-WRITABLE: file 0, line 3: program is in a place
    /// where others can usually write`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(place) = self.place {
            write!(f, "{place}: ")?;
        }
        if let Some(option) = self.option {
            write!(f, "{option}: ")?;
        }
        f.write_str(self.kind.message())?;
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// Receiver of findings.
pub(crate) trait Report {
    fn add(&mut self, finding: Finding);
}

/// First place and number of places of something that is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    first: Option<Place>,
    count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self {
        first: None,
        count: 0,
    };

    pub(crate) fn add(&mut self, place: Place) {
        self.first = self.first.or(Some(place));
        self.count = self.count.saturating_add(1);
    }

    pub(crate) const fn count(self) -> u32 {
        self.count
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if let Some(place) = self.first {
            let mut finding = Finding::new(severity, kind).at(place);
            finding.count = self.count;
            report.add(finding);
        }
    }
}

/// Most kinds of findings that are kept for one line.
const LINE_CAPACITY: usize = 32;

/// The findings of one line. Every kind is kept once, with its highest severity.
pub(crate) struct LineFindings {
    items: [Option<Finding>; LINE_CAPACITY],
}

impl LineFindings {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; LINE_CAPACITY],
        }
    }

    pub(crate) fn add(&mut self, severity: Severity, kind: FindingKind) {
        self.add_for(severity, kind, None);
    }

    pub(crate) fn add_for(
        &mut self,
        severity: Severity,
        kind: FindingKind,
        option: Option<&'static str>,
    ) {
        for slot in &mut self.items {
            match slot {
                Some(known) if known.kind == kind => {
                    if severity > known.severity {
                        known.severity = severity;
                        known.option = option;
                    }
                    return;
                }
                Some(_) => {}
                None => {
                    let mut finding = Finding::new(severity, kind);
                    finding.option = option;
                    *slot = Some(finding);
                    return;
                }
            }
        }
        // No room is left. The last slot then says that something is missing.
        if let Some(slot) = self.items.last_mut() {
            *slot = Some(Finding::new(Severity::High, FindingKind::LimitReached));
        }
    }

    pub(crate) fn has(&self, kind: FindingKind) -> bool {
        self.items.iter().flatten().any(|known| known.kind == kind)
    }

    pub(crate) fn report(&self, place: Place, report: &mut dyn Report) {
        for finding in self.items.iter().flatten() {
            report.add(finding.at(place));
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity).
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

    /// The stored findings: for each crontab those of its lines, then those that are
    /// reported once for it. Those about several files are at the end.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind. `None` if none is stored but some
    /// were dropped, so that it is not known.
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

    /// `true` if nothing was found, stored or dropped. See the README for what is
    /// not checked.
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

impl<const N: usize> Report for Findings<N> {
    fn add(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    const PLACE: Place = Place { file: 1, line: 4 };

    #[test]
    fn messages() {
        let mut line = LineFindings::new();
        line.add_for(Severity::Low, FindingKind::TimeStep, Some("minute"));
        line.add(Severity::Low, FindingKind::Unclear);
        line.add(Severity::Medium, FindingKind::Unclear);
        line.add(Severity::Info, FindingKind::Unclear);
        let mut findings = Findings::<4>::new();
        line.report(PLACE, &mut findings);
        let mut tally = Tally::NONE;
        tally.report(Severity::High, FindingKind::Syntax, &mut findings);
        tally.add(PLACE);
        tally.add(Place { file: 2, line: 1 });
        tally.report(Severity::Info, FindingKind::RunsAsRoot, &mut findings);
        let texts: Vec<_> = findings.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            [
                "[low] CTB-TIME-STEP: file 1, line 4: minute: \
                 step is larger than the range, only its first value fits",
                "[medium] CTB-UNCLEAR: file 1, line 4: \
                 cannot be followed by this crate, look at it by hand",
                "[info] CTB-ROOT: file 1, line 4: \
                 job runs as root, some may not need it (2 places)",
            ]
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("CTB-"), "{code}");
            assert!(
                code.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'),
                "{code}"
            );
            for other in FindingKind::ALL.iter().skip(index + 1) {
                assert_ne!(code, other.code());
            }
        }
    }

    #[test]
    fn a_full_line_says_so() {
        let mut line = LineFindings::new();
        for kind in FindingKind::ALL.iter().take(LINE_CAPACITY + 1) {
            line.add(Severity::Info, *kind);
        }
        assert!(line.has(FindingKind::LimitReached));
        let mut findings = Findings::<64>::new();
        line.report(PLACE, &mut findings);
        assert_eq!(findings.len(), LINE_CAPACITY);
        assert_eq!(findings.highest_severity(), Some(Severity::High));
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut findings = Findings::<1>::new();
        assert_eq!(findings.contains(FindingKind::Utf16), Some(false));
        findings.add(Finding::new(Severity::Low, FindingKind::NoEntries));
        findings.add(Finding::new(Severity::High, FindingKind::Utf16));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.highest_severity(), Some(Severity::High));
        assert_eq!(findings.contains(FindingKind::NoEntries), Some(true));
        assert_eq!(findings.contains(FindingKind::Utf16), None);
    }
}
