//! Results of an audit.

use core::fmt;

use crate::keyword::Keyword;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or a limit of this audit.
    Info,
    /// Unusual or a little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or unknown.
    Medium,
    /// Login is possible with too little proof, the server does not start or lets
    /// nobody in, or the input was not evaluated.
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

/// Which connections a finding concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// All, or the server itself.
    Everywhere,
    /// Those that a `Match` block covers. The crate does not say which these are;
    /// `Match User *` covers all.
    SomeConnections,
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text is UTF-16. Nothing was evaluated.
    Utf16,
    /// The text starts with a UTF-8 byte order mark. sshd takes it as part of the
    /// first line.
    ByteOrderMark,
    /// The text has a NUL byte. sshd drops the rest of that line with its line feed,
    /// so the next line becomes part of it. Nothing was evaluated.
    NulByte,
    /// The line has a control character, a Unicode line separator or a text
    /// direction character, and may look different from what sshd reads.
    MisleadingCharacter,
    /// sshd skips the line without a message: a quotation mark in the keyword is
    /// not closed, or the line starts with more than one `=`.
    LineIgnored,
    /// A quotation mark after the keyword is not closed. sshd refuses to start.
    QuoteOpen,
    /// OpenSSH 10.6 does not know the keyword, and sshd refuses to start.
    /// Distributions add keywords of their own. Not evaluated.
    KeywordUnknown,
    /// The stated version does not have this keyword yet and refuses to start.
    KeywordTooNew,
    /// Keywords that sshd accepts and ignores. Reported once.
    KeywordIgnored,
    /// Nothing follows the keyword. sshd refuses to start.
    ArgumentMissing,
    /// Something follows the value. sshd refuses to start.
    ArgumentExtra(Keyword),
    /// sshd does not accept the value and refuses to start.
    ValueInvalid(Keyword),
    /// The crate cannot judge the value, for example a host name as address.
    ValueUnclear(Keyword),
    /// The keyword is not allowed in a `Match` block. sshd refuses to start.
    NotInMatch,
    /// The conditions of a `Match` line are missing or not known. sshd refuses to
    /// start.
    MatchInvalid,
    /// An earlier line sets another value, and the first one counts. Medium if the
    /// ignored value is stricter or cannot be compared.
    ValueIgnored(Keyword),
    /// A value under `Match all` replaces the global one for every connection.
    MatchAllOverrides(Keyword),
    /// Other files are read here. The crate does not see them.
    Include,
    /// The text has `Match` or `Include` lines, so it is not output of `sshd -T`.
    WrongInput,
    /// `sshd -T` shows the values for one connection. `Match` blocks are not
    /// visible in it.
    OneConnection,
    /// The stated version is not among those whose defaults were compared (6.0 to
    /// 10.6). Its defaults count as unknown.
    VersionUnchecked,
    /// The keyword is missing, and what applies is unknown.
    ValueUnknown(Keyword),
    /// Judged keywords that are missing. The defaults of upstream OpenSSH are
    /// assumed; a distribution can have others.
    DefaultsAssumed,
    /// Judged keywords that the output of `sshd -T` does not have. Their values are
    /// unknown.
    NotPrinted,

    /// A password alone is enough to log in.
    PasswordLogin,
    /// The same through keyboard-interactive and PAM, although
    /// `PasswordAuthentication` is off.
    KbdInteractivePassword,
    /// Keyboard-interactive is on. Whether it accepts passwords depends on
    /// `UsePAM`, which is unknown.
    KbdInteractiveUnclear,
    /// OpenSSH 8.6 and older need `ChallengeResponseAuthentication no` to switch
    /// keyboard-interactive off.
    KbdInteractiveOldName,
    /// Passwords are accepted, but only together with another method.
    PasswordSecondFactor,
    /// Root can log in with a password alone.
    RootPassword,
    /// Root can log in without the restriction to keys.
    RootLogin,
    /// Before 7.1 `without-password` still let root in with a password, up to 6.9
    /// through keyboard-interactive, in 7.0 in every way.
    RootOldVersion,
    /// Accounts with an empty password can log in.
    EmptyPasswords,
    /// The client's host vouches for the user.
    HostbasedLogin,
    /// Files in home directories decide which hosts may vouch for a user.
    RhostsUsed,
    /// Keys are off, so only weaker methods remain.
    PubkeyOff,
    /// No method remains that lets anybody in.
    NoLoginPossible,
    /// Another way to log in or another source of keys. Not evaluated.
    OtherSource(Keyword),
    /// The value in a `Match` block is weaker than the global one, or replaces a
    /// global list. Alone it gives no other finding; together with another
    /// matching block it may.
    MatchLoosens(Keyword),
    /// Neither `AllowUsers` nor `AllowGroups` limits who may log in.
    NoLoginList,
    /// A pattern in the list matches every name.
    LoginListOpen(Keyword),
    /// A name starts with `!`, which has no special meaning in this list.
    PatternNegated(Keyword),
    /// A name contains a comma. The list is separated by spaces.
    PatternComma(Keyword),
    /// Files that others can write are accepted.
    StrictModesOff,
    /// Users can set environment variables for their session.
    UserEnvironment,
    /// One file of keys is valid for every account.
    KeysFileShared,
    /// Files with keys are off.
    KeysFileNone,

    /// X11 connections are forwarded.
    X11Forwarding,
    /// Tunnel devices are allowed.
    Tunnel,
    /// Forwarded ports can be reachable from the network.
    GatewayPorts,
    /// Connections can be forwarded through the server. Reported once.
    ForwardingOn,
    /// More attempts per connection than the default of 6.
    ManyAuthTries,
    /// Connections without login are kept forever.
    LoginGraceUnlimited,
    /// More time for the login than the default of 120 seconds.
    LoginGraceLong,
    /// The log does not have failed logins.
    LogQuiet,
    /// The log has private data of users.
    LogDebug,
    /// The server listens on all addresses.
    ListensEverywhere,
    /// Every `ListenAddress` has a port, so `Port` has no effect.
    PortIgnored,
    /// SSH protocol 1 is allowed. OpenSSH 7.4 and later ignore this.
    ProtocolOne,

    /// Weak algorithms in the list. Newer versions of sshd no longer have some of
    /// them and refuse to start. Reported once per line.
    WeakAlgorithm(Keyword),
    /// Algorithms that are no longer enabled by default. Reported once per line.
    LegacyAlgorithm(Keyword),
    /// Names that this crate does not know, so they are newer, from a distribution
    /// or misspelt. sshd refuses to start with a name that it does not know.
    /// Reported once per line.
    UnknownAlgorithm(Keyword),
    /// The list has a form that sshd does not accept.
    AlgorithmListInvalid(Keyword),
    /// The list has an empty entry. sshd does not check the names after it.
    AlgorithmListGap(Keyword),
    /// The default of the stated version has weak or legacy algorithms.
    WeakDefault(Keyword),
    /// Lists of algorithms that are missing or build on the default, which depends
    /// on the version. Reported once.
    AlgorithmDefaults,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.parts().0
    }

    /// The keyword that the finding is about, for kinds that name one.
    #[must_use]
    pub const fn keyword(&self) -> Option<Keyword> {
        self.parts().1
    }

    /// Code, keyword and message.
    const fn parts(&self) -> (&'static str, Option<Keyword>, &'static str) {
        match *self {
            Self::Utf16 => ("SSHD-UTF16", None, "text is UTF-16, not evaluated"),
            Self::ByteOrderMark => (
                "SSHD-BYTE-ORDER-MARK",
                None,
                "text starts with a byte order mark, which sshd does not accept",
            ),
            Self::NulByte => ("SSHD-NUL-BYTE", None, "text has a NUL byte, not evaluated"),
            Self::MisleadingCharacter => (
                "SSHD-MISLEADING-CHAR",
                None,
                "misleading control or text direction character",
            ),
            Self::LineIgnored => ("SSHD-LINE-IGNORED", None, "sshd skips this line silently"),
            Self::QuoteOpen => ("SSHD-QUOTE-OPEN", None, "quotation mark is not closed"),
            Self::KeywordUnknown => (
                "SSHD-KEYWORD-UNKNOWN",
                None,
                "keyword is not known to OpenSSH, not evaluated",
            ),
            Self::KeywordTooNew => (
                "SSHD-KEYWORD-TOO-NEW",
                None,
                "the stated version does not know this keyword",
            ),
            Self::KeywordIgnored => ("SSHD-KEYWORD-IGNORED", None, "sshd ignores this keyword"),
            Self::ArgumentMissing => ("SSHD-ARGUMENT-MISSING", None, "keyword has no argument"),
            Self::ArgumentExtra(keyword) => {
                ("SSHD-ARGUMENT-EXTRA", Some(keyword), "too many arguments")
            }
            Self::ValueInvalid(keyword) => {
                ("SSHD-VALUE-INVALID", Some(keyword), "sshd does not accept this value")
            }
            Self::ValueUnclear(keyword) => {
                ("SSHD-VALUE-UNCLEAR", Some(keyword), "this value was not judged")
            }
            Self::NotInMatch => {
                ("SSHD-NOT-IN-MATCH", None, "keyword is not allowed in a Match block")
            }
            Self::MatchInvalid => {
                ("SSHD-MATCH-INVALID", None, "sshd does not accept these Match conditions")
            }
            Self::ValueIgnored(keyword) => (
                "SSHD-VALUE-IGNORED",
                Some(keyword),
                "ignored, an earlier line has another value",
            ),
            Self::MatchAllOverrides(keyword) => (
                "SSHD-MATCH-ALL-OVERRIDES",
                Some(keyword),
                "replaces the global value for every connection",
            ),
            Self::Include => ("SSHD-INCLUDE", None, "other files are read here, not evaluated"),
            Self::WrongInput => {
                ("SSHD-WRONG-INPUT", None, "this is not the output of sshd -T")
            }
            Self::OneConnection => (
                "SSHD-ONE-CONNECTION",
                None,
                "values for one connection, Match blocks are not visible",
            ),
            Self::VersionUnchecked => {
                ("SSHD-VERSION-UNCHECKED", None, "defaults of this version are not known")
            }
            Self::ValueUnknown(keyword) => {
                ("SSHD-VALUE-UNKNOWN", Some(keyword), "not given, value unknown")
            }
            Self::DefaultsAssumed => (
                "SSHD-DEFAULTS-ASSUMED",
                None,
                "keywords not given, upstream defaults assumed",
            ),
            Self::NotPrinted => {
                ("SSHD-NOT-PRINTED", None, "keywords not in the output, values unknown")
            }
            Self::PasswordLogin => ("SSHD-PASSWORD", None, "a password alone is enough"),
            Self::KbdInteractivePassword => (
                "SSHD-KBDINT-PASSWORD",
                None,
                "a password alone is enough, through keyboard-interactive and PAM",
            ),
            Self::KbdInteractiveUnclear => (
                "SSHD-KBDINT-UNCLEAR",
                None,
                "keyboard-interactive is on and accepts passwords if UsePAM is on",
            ),
            Self::KbdInteractiveOldName => (
                "SSHD-KBDINT-OLD-NAME",
                None,
                "OpenSSH 8.6 and older also need ChallengeResponseAuthentication no",
            ),
            Self::PasswordSecondFactor => (
                "SSHD-PASSWORD-SECOND",
                None,
                "passwords are accepted only together with another method",
            ),
            Self::RootPassword => {
                ("SSHD-ROOT-PASSWORD", None, "root can log in with a password alone")
            }
            Self::RootLogin => ("SSHD-ROOT-LOGIN", None, "root can log in with every method"),
            Self::RootOldVersion => (
                "SSHD-ROOT-OLD-VERSION",
                None,
                "before OpenSSH 7.1 root may still log in with a password",
            ),
            Self::EmptyPasswords => {
                ("SSHD-EMPTY-PASSWORDS", None, "empty passwords are accepted")
            }
            Self::HostbasedLogin => {
                ("SSHD-HOSTBASED", None, "the client's host vouches for the user")
            }
            Self::RhostsUsed => {
                ("SSHD-RHOSTS", None, "files in home directories name trusted hosts")
            }
            Self::PubkeyOff => ("SSHD-PUBKEY-OFF", None, "login with keys is off"),
            Self::NoLoginPossible => ("SSHD-NO-LOGIN", None, "nobody can log in"),
            Self::OtherSource(keyword) => {
                ("SSHD-OTHER-SOURCE", Some(keyword), "another way to log in, not evaluated")
            }
            Self::MatchLoosens(keyword) => {
                ("SSHD-MATCH-LOOSENS", Some(keyword), "weaker than or instead of the global value")
            }
            Self::NoLoginList => {
                ("SSHD-NO-LOGIN-LIST", None, "no AllowUsers or AllowGroups")
            }
            Self::LoginListOpen(keyword) => {
                ("SSHD-LOGIN-LIST-OPEN", Some(keyword), "a pattern matches every name")
            }
            Self::PatternNegated(keyword) => {
                ("SSHD-PATTERN-NEGATED", Some(keyword), "! has no special meaning here")
            }
            Self::PatternComma(keyword) => {
                ("SSHD-PATTERN-COMMA", Some(keyword), "names are separated by spaces, not commas")
            }
            Self::StrictModesOff => {
                ("SSHD-STRICT-MODES-OFF", None, "key files that others can write are accepted")
            }
            Self::UserEnvironment => {
                ("SSHD-USER-ENVIRONMENT", None, "users can set environment variables")
            }
            Self::KeysFileShared => {
                ("SSHD-KEYS-FILE-SHARED", None, "one key file is valid for every account")
            }
            Self::KeysFileNone => ("SSHD-KEYS-FILE-NONE", None, "no file with keys is read"),
            Self::X11Forwarding => ("SSHD-X11", None, "X11 forwarding is on"),
            Self::Tunnel => ("SSHD-TUNNEL", None, "tunnel devices are allowed"),
            Self::GatewayPorts => {
                ("SSHD-GATEWAY-PORTS", None, "forwarded ports can be open to the network")
            }
            Self::ForwardingOn => ("SSHD-FORWARDING", None, "connections can be forwarded"),
            Self::ManyAuthTries => {
                ("SSHD-MANY-TRIES", None, "more attempts per connection than the default")
            }
            Self::LoginGraceUnlimited => {
                ("SSHD-GRACE-UNLIMITED", None, "no time limit for the login")
            }
            Self::LoginGraceLong => {
                ("SSHD-GRACE-LONG", None, "more time for the login than the default")
            }
            Self::LogQuiet => ("SSHD-LOG-QUIET", None, "failed logins are not logged"),
            Self::LogDebug => ("SSHD-LOG-DEBUG", None, "the log has private data of users"),
            Self::ListensEverywhere => {
                ("SSHD-LISTENS-EVERYWHERE", None, "the server listens on all addresses")
            }
            Self::PortIgnored => {
                ("SSHD-PORT-IGNORED", None, "no effect, every ListenAddress has its own port")
            }
            Self::ProtocolOne => ("SSHD-PROTOCOL-1", None, "SSH protocol 1 is allowed"),
            Self::WeakAlgorithm(keyword) => {
                ("SSHD-ALGORITHM-WEAK", Some(keyword), "weak algorithm in the list")
            }
            Self::LegacyAlgorithm(keyword) => {
                ("SSHD-ALGORITHM-LEGACY", Some(keyword), "outdated algorithm in the list")
            }
            Self::UnknownAlgorithm(keyword) => {
                ("SSHD-ALGORITHM-UNKNOWN", Some(keyword), "algorithm is not known here")
            }
            Self::AlgorithmListInvalid(keyword) => {
                ("SSHD-ALGORITHM-LIST", Some(keyword), "sshd does not accept this list")
            }
            Self::AlgorithmListGap(keyword) => {
                ("SSHD-ALGORITHM-GAP", Some(keyword), "the list has an empty entry")
            }
            Self::WeakDefault(keyword) => (
                "SSHD-DEFAULT-WEAK",
                Some(keyword),
                "the default of this version has weak or outdated algorithms",
            ),
            Self::AlgorithmDefaults => (
                "SSHD-ALGORITHM-DEFAULTS",
                None,
                "algorithm lists rest on defaults of an unknown version",
            ),
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (_, keyword, message) = self.parts();
        if let Some(keyword) = keyword {
            write!(f, "{keyword}: ")?;
        }
        f.write_str(message)
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Which connections it concerns.
    pub scope: Scope,
    /// Line of the text, counted from 1. The first one if there are several.
    /// `None` if the finding rests on something that is missing.
    pub line: Option<u32>,
    /// Another line involved, for example the one whose value counts.
    pub related: Option<u32>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    /// Line 0 stands for "none".
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: u32) -> Self {
        Self {
            severity,
            kind,
            scope: Scope::Everywhere,
            line: non_zero(line),
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn related_to(mut self, line: u32) -> Self {
        self.related = non_zero(line);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }

    pub(crate) const fn in_scope(mut self, scope: Scope) -> Self {
        self.scope = scope;
        self
    }
}

const fn non_zero(line: u32) -> Option<u32> {
    if line == 0 {
        None
    } else {
        Some(line)
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] SSHD-PASSWORD: line 7: some connections: a password
    /// alone is enough (see line 3)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        if self.scope == Scope::SomeConnections {
            f.write_str("some connections: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about single
/// lines come first, in reading order, then those that need the whole text.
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
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored. Look at
    /// [`dropped`](Self::dropped) as well.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was found, stored or dropped.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        let password = Finding::new(Severity::Medium, FindingKind::PasswordLogin, 7);
        assert_eq!(
            password
                .in_scope(Scope::SomeConnections)
                .related_to(3)
                .to_string(),
            "[medium] SSHD-PASSWORD: line 7: some connections: \
             a password alone is enough (see line 3)"
        );
        let weak = FindingKind::WeakAlgorithm(Keyword::Macs);
        assert_eq!(weak.keyword(), Some(Keyword::Macs));
        assert_eq!(
            Finding::new(Severity::Medium, weak, 4).counted(2).to_string(),
            "[medium] SSHD-ALGORITHM-WEAK: line 4: MACs: weak algorithm in the list (2 places)"
        );
        assert_eq!(
            Finding::new(Severity::Info, FindingKind::NoLoginList, 0).to_string(),
            "[info] SSHD-NO-LOGIN-LIST: no AllowUsers or AllowGroups"
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(Finding::new(Severity::High, FindingKind::Utf16, 0));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(Finding::new(Severity::Info, FindingKind::NoLoginList, 0));
        one.push(Finding::new(Severity::Low, FindingKind::X11Forwarding, 2));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::NoLoginList));
        assert!(!one.contains(FindingKind::X11Forwarding));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
