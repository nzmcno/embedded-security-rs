//! Results of an audit.

use core::fmt;

use crate::settings::Key;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A protection is weaker than it could be, or a detail is unclear.
    Low,
    /// A protection is missing, or the text may not mean what it seems to say.
    Medium,
    /// Something is open to everybody in reach, or the text was not judged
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
    TooLarge "RSY-TOO-LARGE" "text is longer than this crate reads, the rest was not judged";
    Encoding "RSY-ENCODING" "text has NUL bytes or is UTF-16 and was not judged";
    NoModule "RSY-NO-MODULE" "text has no module";
    TooManyModules "RSY-TOO-MANY-MODULES" "more modules than this crate keeps, the rest was not judged";
    ListTooLong "RSY-LIST-TOO-LONG" "value has more entries than this crate reads, the rest was not judged";
    IncludeNotSeen "RSY-INCLUDE-NOT-SEEN" "more configuration comes from here, it can change every result";
    LineUnclear "RSY-LINE-UNCLEAR" "line has no documented form, rsync may read it in another way";
    SettingUnknown "RSY-SETTING-UNKNOWN" "setting is not documented, a typing error switches off what it should do";
    SettingTooNew "RSY-SETTING-TOO-NEW" "this version does not have the setting, it was not counted";
    SettingMisplaced "RSY-SETTING-MISPLACED" "setting of the whole daemon inside of a module, it was not counted";
    DefaultLate "RSY-DEFAULT-LATE" "default stands behind a module, which does not get it";
    ValueUnclear "RSY-VALUE-UNCLEAR" "value is not one of the documented ones, the weaker meaning was assumed";
    ValueVariable "RSY-VALUE-VARIABLE" "value depends on a variable and is known only when the daemon runs";
    SettingRepeated "RSY-SETTING-REPEATED" "setting stands twice, the last one was judged";
    ModuleRepeated "RSY-MODULE-REPEATED" "a module with this name stands above, which one counts is not documented";

    VersionVulnerable "RSY-VERSION-VULNERABLE" "this version lacks published security fixes";
    VersionUnknown "RSY-VERSION-UNKNOWN" "version is not stated, an old one was assumed";
    ProxyProtocol "RSY-PROXY-PROTOCOL" "clients may state any address as their own";
    ProxyWithoutHosts "RSY-PROXY-WITHOUT-HOSTS" "no proxy is trusted, all connections fail";
    NotEncrypted "RSY-NOT-ENCRYPTED" "content crosses the network in the clear";
    LoginDigest "RSY-LOGIN-DIGEST" "logins can use a weak digest, which makes guessing passwords easier";
    PublicNameUnused "RSY-PUBLIC-NAME-UNUSED" "policy names a public module that is not in the text";

    ModuleOff "RSY-MODULE-OFF" "nobody can use the module, the rest of it was not judged";
    NoPath "RSY-NO-PATH" "module has no path";
    OpenWrite "RSY-OPEN-WRITE" "writing needs no login";
    OpenRead "RSY-OPEN-READ" "reading needs no login";
    PathSensitive "RSY-PATH-SENSITIVE" "path holds settings, keys, homes, devices or programs";
    NoHostLimit "RSY-NO-HOST-LIMIT" "every host can connect";
    HostsDenyOnly "RSY-HOSTS-DENY-ONLY" "some hosts are refused, all others can connect";
    HostsGap "RSY-HOSTS-GAP" "hosts that are in neither list can connect";
    HostsWide "RSY-HOSTS-WIDE" "list of allowed hosts covers everybody or a very large range";
    HostsByName "RSY-HOSTS-BY-NAME" "list of hosts has names, which depend on DNS";
    RunsAsRoot "RSY-RUNS-AS-ROOT" "files are read and written as root";
    GroupRoot "RSY-GROUP-ROOT" "files are read and written with the group root";
    ChrootOff "RSY-CHROOT-OFF" "module is not locked into its path by a chroot";
    ChrootMayFail "RSY-CHROOT-MAY-FAIL" "without this setting the daemon goes on if the chroot fails";
    LinksNotMunged "RSY-LINKS-NOT-MUNGED" "links can lead out of the module";
    InsecureLinks "RSY-INSECURE-LINKS" "protection against links that lead out of the module is off";

    LoginWithoutSecrets "RSY-LOGIN-WITHOUT-SECRETS" "login without a secrets file, nobody gets in";
    UsersWildcard "RSY-USERS-WILDCARD" "every name in the secrets file gets in";
    UsersCanWrite "RSY-USERS-CAN-WRITE" "some users can write although the module is read only";
    UserRuleUnreached "RSY-USER-RULE-UNREACHED" "restriction stands behind a rule for everybody and does nothing";
    UserRuleSplit "RSY-USER-RULE-SPLIT" "versions without the fix split names at blanks, so these rules may let in others";
    SecretsNotChecked "RSY-SECRETS-NOT-CHECKED" "daemon accepts a secrets file that others can read or change";
    SecretsInModule "RSY-SECRETS-IN-MODULE" "secrets file lies below the path of a module";
    SecretsInOpenPlace "RSY-SECRETS-IN-OPEN-PLACE" "secrets file lies in a folder where everybody on the device can write";
    SecretsNotSeen "RSY-SECRETS-NOT-SEEN" "text of the secrets file was not given, its passwords were not judged";
    SecretsUnnamed "RSY-SECRETS-UNNAMED" "no module with a login names this secrets file";
    SecretsLineUnclear "RSY-SECRETS-LINE-UNCLEAR" "line of the secrets file has no documented form";
    SecretExample "RSY-SECRET-EXAMPLE" "password is empty or well known";
    SecretWeak "RSY-SECRET-WEAK" "password is short or simple";
    UserWithoutSecret "RSY-USER-WITHOUT-SECRET" "user has no line in the secrets file";
    SecretUnused "RSY-SECRET-UNUSED" "no module lets this name in, it may be left over";

    CommandReplaceable "RSY-COMMAND-REPLACEABLE" "command uses a file in a place where others can write";
    CommandOpen "RSY-COMMAND-OPEN" "clients without a login start this command, which can work on their data";
    CommandVariable "RSY-COMMAND-VARIABLE" "text from the client is put into a command line";
    CommandRuns "RSY-COMMAND-RUNS" "command runs with the rights of the daemon, not with those of the module";

    DeleteAllowed "RSY-DELETE-ALLOWED" "clients that can write can also delete";
    DevicesAllowed "RSY-DEVICES-ALLOWED" "clients can ask for the content of devices to be read or written";
    FilterNotProtection "RSY-FILTER-NOT-PROTECTION" "filters hide files but are no protection for secrets";
    IncomingMode "RSY-INCOMING-MODE" "new files can be changed by everybody on the device or run with other rights";
    Listed "RSY-LISTED" "everybody who can connect sees the name of the module";
    NotLogged "RSY-NOT-LOGGED" "changed files are not logged one by one";
    NoConnectionLimit "RSY-NO-CONNECTION-LIMIT" "number of connections is not limited";
}

/// One finding. It has numbers and fixed texts only, never text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What it is.
    pub kind: FindingKind,
    /// Documented name of the setting to look at.
    pub setting: Option<&'static str>,
    /// Number of the module in the order of the text, from 1.
    pub module: Option<u32>,
    /// Line, from 1. If the setting is missing, the line of the module.
    pub line: Option<u32>,
    /// Number of the secrets text, from 1. If it is there, `line` counts in that
    /// text.
    pub secrets: Option<u32>,
    /// How often it was found. More than 1 only for things that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            setting: None,
            module: None,
            line: None,
            secrets: None,
            count: 1,
        }
    }

    pub(crate) const fn key(mut self, key: Key) -> Self {
        self.setting = Some(key.name());
        self
    }

    pub(crate) const fn named(mut self, setting: &'static str) -> Self {
        self.setting = Some(setting);
        self
    }

    pub(crate) const fn at(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    pub(crate) const fn module(mut self, number: u32) -> Self {
        self.module = Some(number);
        self
    }

    pub(crate) const fn secrets(mut self, number: u32) -> Self {
        self.secrets = Some(number);
        self
    }

    pub(crate) const fn times(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[high] RSY-OPEN-WRITE: module 2: line 9: read only: writing
    /// needs no login`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(number) = self.module {
            write!(f, "module {number}: ")?;
        }
        if let Some(number) = self.secrets {
            write!(f, "secrets {number}: ")?;
        }
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        if let Some(setting) = self.setting {
            write!(f, "{setting}: ")?;
        }
        f.write_str(self.kind.message())?;
        if self.count > 1 {
            write!(f, " ({} times)", self.count)?;
        }
        Ok(())
    }
}

/// Receiver of findings.
pub(crate) trait Report {
    fn add(&mut self, finding: Finding);
}

/// Something that is reported once, for the first module it applies to.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    first: Option<Finding>,
    count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self {
        first: None,
        count: 0,
    };

    /// Counts a finding. The most serious one decides the severity.
    pub(crate) fn add(&mut self, finding: Finding) {
        self.count = self.count.saturating_add(1);
        match &mut self.first {
            Some(first) => first.severity = first.severity.max(finding.severity),
            None => self.first = Some(finding),
        }
    }

    pub(crate) fn report(self, report: &mut impl Report) {
        if let Some(first) = self.first {
            report.add(first.times(self.count));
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

    /// The stored findings: those about lines and modules in the order of the text,
    /// then those about the whole daemon, then those about the secrets texts.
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
            self.len = self.len.saturating_add(1);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        let finding = Finding::new(Severity::High, FindingKind::OpenWrite)
            .module(2)
            .at(9)
            .key(Key::ReadOnly);
        assert_eq!(
            finding.to_string(),
            "[high] RSY-OPEN-WRITE: module 2: line 9: read only: writing needs no login"
        );
        let finding = Finding::new(Severity::Low, FindingKind::SecretUnused)
            .secrets(1)
            .at(3)
            .times(2);
        assert_eq!(
            finding.to_string(),
            "[low] RSY-SECRET-UNUSED: secrets 1: line 3: no module lets this name in, it may be \
             left over (2 times)"
        );
    }

    #[test]
    fn tallies() {
        let mut findings = Findings::<2>::new();
        let mut tally = Tally::NONE;
        tally.report(&mut findings);
        assert!(findings.is_empty());
        tally.add(Finding::new(Severity::Info, FindingKind::LoginDigest).at(3));
        tally.add(Finding::new(Severity::Low, FindingKind::LoginDigest).at(5));
        tally.report(&mut findings);
        let found = findings
            .iter()
            .next()
            .map(|finding| (finding.severity, finding.line, finding.count));
        assert_eq!(found, Some((Severity::Low, Some(3), 2)));
    }

    #[test]
    fn codes_are_unique() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            assert!(kind.code().starts_with("RSY-"));
            assert!(!kind.message().is_empty());
            let same = |other: &FindingKind| {
                other.code() == kind.code() || other.message() == kind.message()
            };
            assert!(!FindingKind::ALL.iter().skip(index + 1).any(same));
        }
    }

    #[test]
    fn full_list_counts() {
        let mut findings = Findings::<1>::new();
        findings.add(Finding::new(Severity::Low, FindingKind::NoPath));
        findings.add(Finding::new(Severity::High, FindingKind::OpenWrite));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.highest_severity(), Some(Severity::High));
        assert_eq!(findings.contains(FindingKind::NoPath), Some(true));
        assert_eq!(findings.contains(FindingKind::OpenWrite), None);
        assert!(!findings.is_empty());

        let mut none = Findings::<0>::new();
        none.add(Finding::new(Severity::Info, FindingKind::Listed));
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert!(!none.is_empty());
    }
}
