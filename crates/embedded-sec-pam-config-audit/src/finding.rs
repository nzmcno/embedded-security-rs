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
    /// A protection is missing, or the text does not mean what it seems to say.
    Medium,
    /// Somebody can get in without a check, nobody can get in, or the text was not
    /// judged completely.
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
    /// Index of the text in the slice given to [`audit`](crate::audit), from 0.
    pub file: usize,
    /// Line, counted from 1. For a rule over several lines, its first one.
    pub line: u32,
}

impl fmt::Display for Place {
    /// For example `file 0, line 7`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file {}, line {}", self.file, self.line)
    }
}

/// One of the four lists of modules that a service has, called type in PAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stack {
    /// Checks who somebody is.
    Auth,
    /// Checks whether the account may be used, for example whether it has expired.
    Account,
    /// Changes a password.
    Password,
    /// Prepares and ends a session.
    Session,
}

impl Stack {
    pub(crate) const ALL: [Self; 4] = [Self::Auth, Self::Account, Self::Password, Self::Session];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Account => "account",
            Self::Password => "password",
            Self::Session => "session",
        }
    }

    /// Position in lists of four.
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Auth => 0,
            Self::Account => 1,
            Self::Password => 2,
            Self::Session => 3,
        }
    }
}

impl fmt::Display for Stack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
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
    StackOpen "PAM-STACK-OPEN" "the stack says yes although every check has failed";
    StackCondition "PAM-STACK-CONDITION" "this condition alone lets somebody in, no password or key is checked";
    StackError "PAM-STACK-ERROR" "an error in this module, or a user that it does not handle, leads to a yes without a check";
    StackUnknown "PAM-STACK-UNKNOWN" "only a module that this crate cannot judge stands before a yes";
    StackUndecided "PAM-STACK-UNDECIDED" "after a failed check the stack ends without a decision, Linux-PAM refuses then";
    StackClosed "PAM-STACK-CLOSED" "the stack never says yes, nobody gets in";
    IncludedOpen "PAM-INCLUDED-OPEN" "included text lets somebody in without a check if a program uses its name as a service";
    StackMissing "PAM-STACK-MISSING" "the service has no line of this type, the service other decides";
    CheckNotReached "PAM-CHECK-UNREACHED" "no way through the stack leads to this check";
    JumpBeyond "PAM-JUMP" "jump leads beyond the end of the stack or substack, which counts as a failure";
    FirstPass "PAM-FIRST-PASS" "module takes a password that was asked before, but nothing before it asks";

    NothingSupplied "PAM-NO-FILE" "no text was given, nothing was judged";
    FileEmpty "PAM-FILE-EMPTY" "text has no rules, the service other decides";
    Utf16 "PAM-UTF16" "text is UTF-16 and was not judged";
    NulByte "PAM-NUL-BYTE" "NUL byte, the text from here on was not judged";
    CarriageReturn "PAM-LINE-END" "carriage return, for Linux-PAM it is part of the word before it";
    MisleadingCharacter "PAM-MISLEADING-CHAR" "control, invisible or text direction character";
    LimitReached "PAM-LIMIT" "more or longer texts, entries, includes or services than this crate follows, the rest was not judged";
    FileOverridden "PAM-FILE-OVERRIDDEN" "another text of the same name counts, this one is not used as a service";
    FileName "PAM-FILE-NAME" "file name has capital letters, Linux-PAM never uses it as a service";
    FilePlace "PAM-FILE-PLACE" "path is not one where Linux-PAM looks for services, it was judged like one";
    FileVendor "PAM-FILE-VENDOR" "directory is read only by some versions and builds, in the others the service other decides";
    ConfIgnored "PAM-CONF-IGNORED" "pam.conf is not read next to a directory pam.d, its services were not judged";
    OtherMissing "PAM-OTHER-MISSING" "no text for the service other, which decides for every service and type without lines";

    LineOpen "PAM-LINE-OPEN" "text ends after a backslash, Linux-PAM refuses the whole service";
    LineJoined "PAM-LINE-JOINED" "blank line or comment after a backslash, before 1.6.0 the next line belongs to this rule";
    LineLong "PAM-LINE-LONG" "rule or comment has 1024 bytes or more, before 1.6.0 Linux-PAM reads its end as a rule of its own";
    BracketOpen "PAM-BRACKET" "bracket is never closed, the rest of the rule belongs to it";
    TypeUnknown "PAM-TYPE" "type is missing or unknown, the line only ever fails";
    ControlUnknown "PAM-CONTROL" "control is missing or cannot be read, every result counts as a failure";
    ModuleMissing "PAM-MODULE-MISSING" "line names no module or no file";
    IncludeDebian "PAM-INCLUDE-DEBIAN" "@include works only in Debian and systems made from it, elsewhere nobody gets in";
    IncludeNotSeen "PAM-INCLUDE" "text of this file was not given, it can change every result";
    IncludeCycle "PAM-INCLUDE-CYCLE" "file includes itself, Linux-PAM gives up at 16 levels, old versions crash";

    ModuleUnknown "PAM-MODULE-UNKNOWN" "module is not known and was not judged";
    ModuleRemoved "PAM-MODULE-REMOVED" "module no longer exists in current versions, the line always fails there";
    ModuleVersion "PAM-MODULE-VERSION" "module does not exist in every version in question";
    ModuleStack "PAM-MODULE-STACK" "module does not offer this type, the line always fails";
    ModuleName "PAM-MODULE-NAME" "name does not end in .so, the module cannot be loaded";
    ModulePath "PAM-MODULE-PATH" "module comes from an unusual directory";
    ModuleWritable "PAM-MODULE-WRITABLE" "module comes from a place where every user can write, or its path goes upwards";

    EmptyPassword "PAM-EMPTY-PASSWORD" "accounts with an empty password get in";
    FactorOptional "PAM-FACTOR-OPTIONAL" "users who have not set up this check are not refused";
    FactorOff "PAM-FACTOR-OFF" "module accepts everybody";
    ExpiryIgnored "PAM-EXPIRY-IGNORED" "errors or dates of the shadow file are ignored";
    ListError "PAM-LIST-ERROR" "module says yes if its file is missing or cannot be read";
    EnvUser "PAM-ENV-USER" "users set environment variables of the service in a file of their own";

    AttemptsUnlimited "PAM-ATTEMPTS-UNLIMITED" "no module limits the number of failed attempts";
    AttemptsSkipped "PAM-ATTEMPTS-SKIPPED" "a locked account still gets in with the right password";
    AttemptsUncounted "PAM-ATTEMPTS-UNCOUNTED" "a wrong password is not counted, so the account is never locked";
    AttemptsOff "PAM-ATTEMPTS-OFF" "values switch the limit of attempts off";
    AttemptsMany "PAM-ATTEMPTS-MANY" "more than 100 failed attempts are allowed";
    AttemptsValue "PAM-ATTEMPTS-VALUE" "value is no number or too large and does not count, pam_tally refuses everybody then";
    AttemptsFile "PAM-ATTEMPTS-FILE" "limit may come from faillock.conf, which this crate does not see";
    AttemptsDirectory "PAM-ATTEMPTS-DIR" "counters lie in a place where every user can write";
    LockOut "PAM-ATTEMPTS-LOCKOUT" "failed attempts by strangers lock the account until somebody unlocks it, or lock root";

    HashWeak "PAM-HASH-WEAK" "new passwords are stored with a weak hash scheme";
    HashRounds "PAM-HASH-ROUNDS" "new passwords are stored with few hash rounds";
    HashUnset "PAM-HASH-UNSET" "hash scheme is not named, login.defs or the version decides";
    HashRemember "PAM-HASH-REMEMBER" "old passwords are kept as MD5 hashes";
    OptionVersion "PAM-OPTION-VERSION" "option does not exist in every version in question, older ones ignore it";

    ProgramRuns "PAM-PROGRAM" "module starts a program that this crate does not see";
    ProgramPath "PAM-PROGRAM-PATH" "program is missing or has no full path";
    ProgramWritable "PAM-PROGRAM-WRITABLE" "program comes from a place where every user can write, or its path goes upwards";
    ProgramPassword "PAM-PROGRAM-PASSWORD" "program receives the password";
    LogSecrets "PAM-LOG-SECRETS" "option writes passwords or hashes to a log";
    LogDebug "PAM-LOG-DEBUG" "debug option writes details of logins to a log";
    SecretInLine "PAM-SECRET" "secret stands in the file, which every user can usually read";
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// One result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The type of the line or stack.
    pub stack: Option<Stack>,
    /// The module, by its name in the table of this crate, for example `pam_unix`.
    /// `None` if it is unknown.
    pub module: Option<&'static str>,
    /// The line, `None` if the finding is about all texts.
    pub place: Option<Place>,
    /// Where the service starts whose stack was judged. If several services share the
    /// finding, the first one.
    pub service: Option<Place>,
    /// How often this was found: lines of the text, or services that share the line.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            stack: None,
            module: None,
            place: None,
            service: None,
            count: 1,
        }
    }

    pub(crate) const fn at(mut self, place: Place) -> Self {
        self.place = Some(place);
        self
    }

    pub(crate) const fn stack(mut self, stack: Stack) -> Self {
        self.stack = Some(stack);
        self
    }

    pub(crate) const fn module(mut self, module: Option<&'static str>) -> Self {
        self.module = module;
        self
    }

    pub(crate) const fn service(mut self, service: Place) -> Self {
        self.service = Some(service);
        self
    }

    /// Whether both say the same about the same line.
    fn is_like(&self, other: &Self) -> bool {
        self.severity == other.severity
            && self.kind == other.kind
            && self.place == other.place
            && self.stack == other.stack
            && self.module == other.module
    }
}

impl fmt::Display for Finding {
    /// For example `[high] PAM-STACK-OPEN: file 0, line 3: auth: pam_permit: …`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(place) = self.place {
            write!(f, "{place}: ")?;
        }
        if let Some(stack) = self.stack {
            write!(f, "{stack}: ")?;
        }
        if let Some(module) = self.module {
            write!(f, "{module}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(service) = self.service {
            write!(f, " (service at {service})")?;
        }
        if self.count > 1 {
            write!(f, " ({} times)", self.count)?;
        }
        Ok(())
    }
}

/// Takes findings, so that the checks do not depend on the capacity.
pub(crate) trait Report {
    fn add(&mut self, finding: Finding);
}

/// Counts lines with the same problem, to report them once.
#[derive(Clone, Copy, Default)]
pub(crate) struct Tally {
    first: Option<Place>,
    count: u32,
}

impl Tally {
    pub(crate) fn add(&mut self, place: Place) {
        self.first.get_or_insert(place);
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

/// Up to `N` findings, in the order in which they were found.
#[derive(Debug, Clone)]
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

    /// Returns the stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Returns whether there is a finding of this kind. `None` if findings were
    /// dropped and none of those stored is of this kind.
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

    /// Whether nothing is stored. With a capacity of 0 this says nothing about the
    /// texts; see [`highest_severity`](Self::highest_severity).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of findings that had no room. A finding that several services share can
    /// be counted here once for each of them.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// Returns the highest severity, also of findings that had no room.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

impl<const N: usize> Report for Findings<N> {
    fn add(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(stored) = self
            .items
            .iter_mut()
            .flatten()
            .find(|stored| stored.is_like(&finding))
        {
            stored.count = stored.count.saturating_add(finding.count);
            return;
        }
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::string::ToString;

    #[test]
    fn messages() {
        let place = Place { file: 0, line: 3 };
        let finding = Finding::new(Severity::High, FindingKind::StackOpen);
        assert_eq!(
            finding.to_string(),
            "[high] PAM-STACK-OPEN: the stack says yes although every check has failed"
        );
        let finding = finding
            .at(place)
            .stack(Stack::Auth)
            .module(Some("pam_permit"))
            .service(Place { file: 2, line: 1 });
        assert_eq!(
            finding.to_string(),
            "[high] PAM-STACK-OPEN: file 0, line 3: auth: pam_permit: the stack says yes although \
             every check has failed (service at file 2, line 1)"
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        let codes: BTreeSet<&str> = FindingKind::ALL.iter().map(|kind| kind.code()).collect();
        assert_eq!(codes.len(), FindingKind::ALL.len());
        for code in codes {
            assert!(code.starts_with("PAM-"), "{code}");
            assert!(
                code.bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-'),
                "{code}"
            );
        }
    }

    #[test]
    fn a_shared_line_is_stored_once() {
        let place = Place { file: 0, line: 3 };
        let finding = Finding::new(Severity::Low, FindingKind::StackUndecided).at(place);
        let mut findings = Findings::<2>::new();
        findings.add(finding.service(Place { file: 1, line: 1 }));
        findings.add(finding.service(Place { file: 2, line: 1 }));
        assert_eq!(findings.len(), 1);
        let stored = findings.iter().next().copied();
        let stored = stored.expect("one finding");
        assert_eq!(stored.count, 2);
        assert_eq!(stored.service, Some(Place { file: 1, line: 1 }));
        assert!(stored.to_string().ends_with("(service at file 1, line 1) (2 times)"));
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        assert_eq!(findings.highest_severity(), None);
        findings.add(Finding::new(Severity::Low, FindingKind::ModuleUnknown));
        findings.add(Finding::new(Severity::High, FindingKind::LimitReached));
        findings.add(Finding::new(Severity::Medium, FindingKind::EnvUser));
        assert_eq!((findings.len(), findings.dropped()), (1, 2));
        assert_eq!(findings.highest_severity(), Some(Severity::High));
        assert_eq!(findings.contains(FindingKind::ModuleUnknown), Some(true));
        assert_eq!(findings.contains(FindingKind::EnvUser), None);
        assert_eq!(Findings::<1>::new().contains(FindingKind::EnvUser), Some(false));
    }
}
