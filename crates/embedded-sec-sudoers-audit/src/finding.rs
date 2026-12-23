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
    /// Full rights with a password, a protection is missing, or the text does not
    /// mean what it seems to say.
    Medium,
    /// Full rights without a password or for everybody, or the text was not judged
    /// completely.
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
    /// [`audit_sudoers`](crate::audit_sudoers), from 0. Always 0 for `doas.conf`.
    pub file: usize,
    /// Line, counted from 1.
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
    NothingSupplied "SDO-NO-FILE" "no text was given, nothing was judged";
    NoEntries "SDO-FILE-EMPTY" "text has no rules and no settings";
    Utf16 "SDO-UTF16" "text is UTF-16 and was not judged";
    NulByte "SDO-NUL-BYTE" "NUL byte: sudo ignores the rest of the line, doas refuses the file";
    ByteOrderMark "SDO-BYTE-ORDER-MARK" "text starts with a byte order mark, which becomes a part of the first word";
    MisleadingCharacter "SDO-MISLEADING-CHAR" "control, invisible or text direction character";
    Syntax "SDO-SYNTAX" "line cannot be read completely: newer sudo ignores it, older sudo and doas refuse everything";
    CommandRelative "SDO-COMMAND-PATH" "command has no full path, sudo does not accept the line";
    LimitReached "SDO-LIMIT" "more texts, aliases, includes or refusals than this crate follows, a text included twice, or too long a value: not everything was judged";
    IncludeNotSeen "SDO-INCLUDE" "more rules are read here, their text was not given";
    IncludePartial "SDO-INCLUDE-DIR" "this directory can hold more files than were given";
    IncludeComment "SDO-INCLUDE-COMMENT" "looks like an include, but is only a comment";
    FileSkipped "SDO-FILE-SKIPPED" "sudo does not read this file because of its name, it was not judged";
    FileNotIncluded "SDO-FILE-NOT-INCLUDED" "no include names this text, it was judged after the others";
    NotSupported "SDO-NOT-SUPPORTED" "not every program or version in question understands this";
    VersionUnknown "SDO-VERSION-UNKNOWN" "version was not given: in some versions every user can become root, whatever the rules say";
    VersionVulnerable "SDO-VERSION-VULNERABLE" "in this version every user can become root, unless your distribution has repaired it";

    AliasUndefined "SDO-ALIAS-UNDEFINED" "alias is not defined, or not for this kind of list";
    AliasTwice "SDO-ALIAS-TWICE" "alias is defined again, only the first definition counts";
    AliasLoop "SDO-ALIAS-LOOP" "alias contains itself";
    AliasUnused "SDO-ALIAS-UNUSED" "alias is defined and never used";

    AllEveryone "SDO-ALL-EVERYONE" "every user may run every command";
    AllNoPassword "SDO-ALL-NOPASSWD" "every command without a password";
    AllPassword "SDO-ALL-PASSWORD" "every command with a password";
    Everyone "SDO-EVERYONE" "rule holds for every user, also for those of services";
    CommandFull "SDO-COMMAND-FULL" "program leads to full rights, whatever its purpose";
    CommandFullNoPassword "SDO-COMMAND-FULL-NOPASSWD" "program leads to full rights, and no password is needed";
    CommandDirectory "SDO-COMMAND-DIRECTORY" "every program in a directory, also those added later";
    CommandWritable "SDO-COMMAND-WRITABLE" "program or script is in a place where users can write";
    CommandReads "SDO-COMMAND-READS" "program shows files that are otherwise secret";
    CommandReview "SDO-COMMAND-REVIEW" "program can lead to full rights, here its arguments decide; look at it by hand";
    CommandUnknown "SDO-COMMAND-UNKNOWN" "program is not known to this crate, look at it by hand";
    CommandNotJudged "SDO-COMMAND-NOT-JUDGED" "regular expression, unusual path or too long, was not judged";
    EditFull "SDO-EDIT-FULL" "sudoedit for any file, or for one that leads to full rights";
    EditVersion "SDO-EDIT-VERSION" "sudoedit opens other files too in some versions before 1.9.12p2";
    ArgumentWildcard "SDO-ARGUMENT-WILDCARD" "wildcard in arguments also matches blanks and slashes";
    NoPasswordCarried "SDO-NOPASSWD-CARRIED" "NOPASSWD stays in force from an earlier command of the list";
    Refusal "SDO-REFUSAL" "refused command can usually be reached in another way";
    RefusalCancelled "SDO-REFUSAL-CANCELLED" "a later rule can allow again what is refused here";
    HostLimit "SDO-HOST-LIMIT" "rule names hosts: on a single device this protects nothing, or the rule never holds";
    RunasNotRoot "SDO-RUNAS-NOT-ROOT" "everybody but root: before sudo 1.8.28 this does not keep root out";
    RuleEnvironment "SDO-RULE-ENVIRONMENT" "user may set variables that change what the command does";
    RuleChroot "SDO-RULE-CHROOT" "root directory can be chosen by the user or changed, is set in an outdated way, or meets a known flaw of the version";
    RuleDirectory "SDO-RULE-CWD" "user may choose the working directory";
    Secret "SDO-SECRET" "text that looks like a password or key";

    AuthenticationOff "SDO-AUTH-OFF" "nobody is asked for a password here";
    ExemptGroup "SDO-EXEMPT-GROUP" "members of a group are never asked for a password";
    PasswordOther "SDO-PASSWORD-ROOT" "asks for the password of root or of the target user, which several people then share";
    PasswordTries "SDO-PASSWORD-TRIES" "more than 10 attempts for the password";
    PasswordFeedback "SDO-PASSWORD-FEEDBACK" "pwfeedback shows the length, and sudo 1.7.1 to 1.8.30 can be taken over with it";
    TimestampLong "SDO-TIMESTAMP-LONG" "password is remembered for more than an hour or for ever";
    TimestampShared "SDO-TIMESTAMP-SHARED" "a password entered once counts for all sessions of the user";
    ListNoPassword "SDO-LIST-NOPASSWD" "sudo -l or sudo -v never asks for a password";
    EnvironmentKept "SDO-ENV-OFF" "variables of the user are kept unless they are on a list";
    EnvironmentVariable "SDO-ENV-KEEP" "variable is kept that changes what programs do";
    EnvironmentUnknown "SDO-ENV-UNKNOWN" "variable is kept that this crate does not know";
    EnvironmentSet "SDO-ENV-SETENV" "every user of a rule may set any variable";
    PathMissing "SDO-PATH-MISSING" "secure_path is not set in the given text, the PATH of the user counts unless it is compiled in";
    PathOpen "SDO-PATH-OPEN" "secure_path contains an entry that is empty, relative or writable for users";
    FileWritable "SDO-FILE-WRITABLE" "file or directory is in a place where users can write";
    PtyOff "SDO-PTY-OFF" "commands run in the terminal of the user, use_pty is off or not the default yet";
    LogOff "SDO-LOG-OFF" "neither syslog nor a log file is used";
    DefaultWeak "SDO-DEFAULT-WEAK" "option lowers the protection";
    DefaultReview "SDO-DEFAULT-REVIEW" "option can change the result and was not judged";
    DefaultUnknown "SDO-DEFAULT-UNKNOWN" "option is not known, sudo ignores it with a warning";
    DefaultValue "SDO-DEFAULT-VALUE" "value does not fit the option, sudo ignores it with a warning";

    DoasWildcard "SDO-DOAS-WILDCARD" "doas knows no wildcards, the character stands for itself";
    DoasRelative "SDO-DOAS-PATH" "command without a full path only fits when it is typed the same way";
    DoasEnvironment "SDO-DOAS-ENV" "variables of the user reach the command";
    DoasNoLog "SDO-DOAS-NOLOG" "use of this rule is not logged";
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Where. `None` if something is missing or if it is about all texts.
    pub place: Option<Place>,
    /// Program, option or variable it is about, from a table of this crate.
    pub option: Option<&'static str>,
    /// Another line that belongs to it, such as the definition of an alias.
    pub related: Option<Place>,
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
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn at(mut self, place: Place) -> Self {
        self.place = Some(place);
        self
    }

    pub(crate) const fn option(mut self, option: &'static str) -> Self {
        self.option = Some(option);
        self
    }

    pub(crate) const fn related(mut self, place: Option<Place>) -> Self {
        self.related = place;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] SDO-COMMAND-FULL: file 0, line 3: vi: program leads to
    /// full rights, whatever its purpose`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(place) = self.place {
            write!(f, "{place}: ")?;
        }
        if let Some(option) = self.option {
            write!(f, "{option}: ")?;
        }
        f.write_str(self.kind.message())?;
        if let Some(related) = self.related {
            write!(f, " (see {related})")?;
        }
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

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if let Some(place) = self.first {
            let mut finding = Finding::new(severity, kind).at(place);
            finding.count = self.count;
            report.add(finding);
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

    /// The stored findings: first those about whole texts and includes, then options
    /// and rules in the order of the text, then those that are reported once.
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

    const PLACE: Place = Place { file: 1, line: 4 };

    #[test]
    fn messages() {
        let finding = Finding::new(Severity::Medium, FindingKind::CommandFull)
            .at(PLACE)
            .option("vi");
        assert_eq!(
            finding.to_string(),
            "[medium] SDO-COMMAND-FULL: file 1, line 4: vi: \
             program leads to full rights, whatever its purpose"
        );
        let mut tally = Tally::NONE;
        let mut findings = Findings::<2>::new();
        tally.report(Severity::High, FindingKind::Syntax, &mut findings);
        assert!(findings.is_empty());
        tally.add(PLACE);
        tally.add(Place { file: 2, line: 1 });
        tally.report(Severity::Medium, FindingKind::AliasLoop, &mut findings);
        let texts: std::vec::Vec<_> = findings
            .iter()
            .map(|finding| finding.related(Some(PLACE)).to_string())
            .collect();
        assert_eq!(
            texts,
            ["[medium] SDO-ALIAS-LOOP: file 1, line 4: alias contains itself \
              (see file 1, line 4) (2 places)"]
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("SDO-"), "{code}");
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
