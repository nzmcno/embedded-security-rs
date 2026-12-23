//! Results of an audit.

use core::fmt;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Unusual or a little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or not judged.
    Medium,
    /// Access with too little proof, or a part of the input was not evaluated.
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

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text is UTF-16. Nothing was evaluated.
    Utf16,
    /// The text starts with a UTF-8 byte order mark. snmpd takes it as part of the
    /// first keyword and skips the line.
    ByteOrderMark,
    /// The line has a NUL byte. snmpd drops the rest of the line and appends the
    /// next one. The crate judges both lines on their own.
    NulByte,
    /// The line has a control character, a Unicode line separator or a text
    /// direction character, and may look different from what snmpd reads.
    MisleadingCharacter,
    /// A quotation mark is not closed. The word goes on to the end of the line.
    QuoteOpen,
    /// snmpd reports an error, or nothing at all, and goes on without the line.
    LineRefused,
    /// net-snmp 5.9.5.2 does not have the keyword. snmpd skips the line, unless it
    /// was built with more modules. Not evaluated.
    KeywordUnknown,
    /// The keyword belongs to the other section, `[snmp]` or `[snmpd]`. snmpd skips
    /// the line.
    WrongSection,
    /// The line has to do with access, and the crate cannot judge all of it.
    NotJudged,
    /// Other files are read here. The crate does not see them.
    Include,
    /// Access lines that the agent stored itself after changes over SNMP. Not
    /// evaluated.
    StoredAccess,
    /// The text has too many connected lines. Some were not evaluated.
    WorkLimit,
    /// No line of the text gives access. The agent answers nobody, unless another
    /// file changes that.
    NoAccess,

    /// Whoever knows the community can write.
    CommunityWrite,
    /// Whoever knows the community can read. It travels in clear text.
    CommunityRead,
    /// The community is one of the published names `public` and `private`.
    CommunityPublished,
    /// The community is accepted from all addresses, or from a very large part.
    SourceEveryone,
    /// The source is a host name, which snmpd resolves when it starts.
    SourceHostName,
    /// The source `0.0.0.0` or `::` without a mask matches nobody.
    SourceNobody,
    /// A line that takes access away from a source.
    SourceDenied,
    /// An earlier line has the same community. The first one whose source matches
    /// counts.
    CommunityRepeated,
    /// SNMP version 1 or 2c is switched off. Findings about communities stay.
    VersionDisabled,
    /// SNMP version 3 is switched off, the only one with real protection.
    Version3Disabled,

    /// A user can write without any proof.
    UserWriteNoAuth,
    /// A user can read without any proof.
    UserReadNoAuth,
    /// A user can write after authentication.
    UserWrite,
    /// A user can read after authentication.
    UserRead,
    /// Requests without encryption are accepted.
    UserNoPrivacy,
    /// The security model is TLS, SSH or Kerberos. Its protection is not judged.
    OtherModel,
    /// A user is created without authentication and encryption.
    CreatedNoAuth,
    /// A user is created without encryption.
    CreatedNoPrivacy,
    /// A user authenticates with MD5.
    WeakAuthentication,
    /// A user encrypts with DES.
    WeakPrivacy,
    /// One passphrase serves authentication and encryption.
    PassphraseShared,
    /// A passphrase, key or community stands in the line, apart from access lines.
    SecretInFile,

    /// The whole tree is open.
    WholeTree,
    /// Views leave out some parts. Everything that is not listed stays open.
    ViewExcludes,
    /// The mask makes a view cover more than its OID.
    ViewMask,
    /// A view has no line in this text, so it gives no access.
    ViewUndefined,
    /// The line gives no access by itself, and nothing in this text completes it.
    Unconnected,

    /// There is no `agentaddress`. The agent listens on UDP port 161 of all IPv4
    /// addresses, unless its command line says something else.
    ListensByDefault,
    /// The agent listens on all addresses.
    ListensEverywhere,
    /// The agent listens on TCP.
    ListensTcp,
    /// The agent listens on port 161.
    DefaultPort,
    /// An address is a host name, another transport, or a mistake. After a mistake
    /// snmpd does not start.
    ListenUnclear,
    /// Other programs on the device can answer requests through AgentX.
    AgentxMaster,
    /// The AgentX socket is on IP. AgentX has no login.
    AgentxNetwork,
    /// Every local user can connect to the AgentX socket.
    AgentxOpenSocket,
    /// SMUX is configured, an old way to connect programs, with a clear text
    /// password.
    Smux,
    /// The agent runs a program when somebody reads.
    Command,
    /// The agent runs a program when somebody writes.
    CommandOnWrite,
    /// A program receives requests, also written values.
    PassCommand,
    /// Code is loaded into the agent.
    CodeInAgent,
    /// Notifications are sent in clear text with a community.
    TrapClearText,
    /// A notification sends a community that also gives access.
    TrapSharesCommunity,
    /// Notifications are sent without encryption.
    TrapNoPrivacy,
    /// Requests are passed on to another agent.
    Proxy,
    /// The agent writes a value itself, at a time or after an event. The access lines
    /// decide whether its internal user may do that.
    InternalWrite,
    /// A fixed value takes the place of what the agent would answer. Whoever reads it
    /// does not see the real state.
    Override,
    /// The agent ends right after its start, so it answers nobody.
    Quit,
}

impl FindingKind {
    /// Stable code, for example `SNMPD-COMMUNITY-WRITE`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.texts().0
    }

    const fn texts(self) -> (&'static str, &'static str) {
        match self {
            Self::Utf16 => ("SNMPD-UTF16", "UTF-16 text; nothing was evaluated"),
            Self::ByteOrderMark => (
                "SNMPD-BYTE-ORDER-MARK",
                "byte order mark; snmpd skips the first line",
            ),
            Self::NulByte => (
                "SNMPD-NUL",
                "NUL byte; snmpd joins this line with the next one, here they stay apart",
            ),
            Self::MisleadingCharacter => (
                "SNMPD-MISLEADING-CHAR",
                "control or text direction character",
            ),
            Self::QuoteOpen => (
                "SNMPD-QUOTE-OPEN",
                "quotation mark not closed; the word goes on to the end of the line",
            ),
            Self::LineRefused => ("SNMPD-LINE-REFUSED", "snmpd goes on without this line"),
            Self::KeywordUnknown => (
                "SNMPD-KEYWORD-UNKNOWN",
                "unknown keyword; snmpd skips the line",
            ),
            Self::WrongSection => (
                "SNMPD-WRONG-SECTION",
                "keyword of the other section, [snmp] or [snmpd]; snmpd skips the line",
            ),
            Self::NotJudged => (
                "SNMPD-NOT-JUDGED",
                "this line can affect access and is not judged completely",
            ),
            Self::Include => ("SNMPD-INCLUDE", "other files are read; not evaluated"),
            Self::StoredAccess => (
                "SNMPD-STORED-ACCESS",
                "access rule stored by the agent; not evaluated",
            ),
            Self::WorkLimit => (
                "SNMPD-WORK-LIMIT",
                "too many connected lines; some were not evaluated",
            ),
            Self::NoAccess => (
                "SNMPD-NO-ACCESS",
                "no line gives access; the agent answers nobody",
            ),
            Self::CommunityWrite => ("SNMPD-COMMUNITY-WRITE", "a community can write"),
            Self::CommunityRead => (
                "SNMPD-COMMUNITY-READ",
                "a community can read; it travels in clear text",
            ),
            Self::CommunityPublished => (
                "SNMPD-COMMUNITY-PUBLISHED",
                "the community is a published name",
            ),
            Self::SourceEveryone => (
                "SNMPD-SOURCE-EVERYONE",
                "the community is accepted from everywhere",
            ),
            Self::SourceHostName => (
                "SNMPD-SOURCE-HOST-NAME",
                "the source is a host name; its addresses are unknown here",
            ),
            Self::SourceNobody => (
                "SNMPD-SOURCE-NOBODY",
                "the source matches nobody; all addresses would be default",
            ),
            Self::SourceDenied => ("SNMPD-SOURCE-DENIED", "a source without access"),
            Self::CommunityRepeated => (
                "SNMPD-COMMUNITY-REPEATED",
                "an earlier line has this community; the first matching source counts",
            ),
            Self::VersionDisabled => (
                "SNMPD-VERSION-DISABLED",
                "version 1 or 2c is off; findings about communities stay",
            ),
            Self::Version3Disabled => (
                "SNMPD-VERSION3-DISABLED",
                "version 3 is off, the only one with protection",
            ),
            Self::UserWriteNoAuth => (
                "SNMPD-USER-WRITE-NOAUTH",
                "a user can write without authentication",
            ),
            Self::UserReadNoAuth => (
                "SNMPD-USER-READ-NOAUTH",
                "a user can read without authentication",
            ),
            Self::UserWrite => ("SNMPD-USER-WRITE", "a user can write"),
            Self::UserRead => ("SNMPD-USER-READ", "a user can read"),
            Self::UserNoPrivacy => (
                "SNMPD-USER-NO-PRIVACY",
                "requests without encryption are accepted",
            ),
            Self::OtherModel => (
                "SNMPD-OTHER-MODEL",
                "TLS, SSH or Kerberos users; their protection is not judged",
            ),
            Self::CreatedNoAuth => (
                "SNMPD-CREATED-NO-AUTH",
                "user created without authentication",
            ),
            Self::CreatedNoPrivacy => (
                "SNMPD-CREATED-NO-PRIVACY",
                "user created without encryption",
            ),
            Self::WeakAuthentication => ("SNMPD-MD5", "user authenticates with MD5"),
            Self::WeakPrivacy => ("SNMPD-DES", "user encrypts with DES"),
            Self::PassphraseShared => (
                "SNMPD-PASSPHRASE-SHARED",
                "one passphrase for authentication and encryption",
            ),
            Self::SecretInFile => ("SNMPD-SECRET-IN-FILE", "passphrase or key in the file"),
            Self::WholeTree => ("SNMPD-WHOLE-TREE", "the whole tree is open"),
            Self::ViewExcludes => (
                "SNMPD-VIEW-EXCLUDES",
                "view with exclusions; what is not listed stays open",
            ),
            Self::ViewMask => (
                "SNMPD-VIEW-MASK",
                "the mask makes the view cover more than its OID",
            ),
            Self::ViewUndefined => (
                "SNMPD-VIEW-UNDEFINED",
                "view without a line in this text; no access through it",
            ),
            Self::Unconnected => (
                "SNMPD-UNCONNECTED",
                "nothing in this text completes this line to an access",
            ),
            Self::ListensByDefault => (
                "SNMPD-LISTENS-DEFAULT",
                "no agentaddress; UDP port 161 on all IPv4 addresses",
            ),
            Self::ListensEverywhere => ("SNMPD-LISTENS-EVERYWHERE", "listens on all addresses"),
            Self::ListensTcp => ("SNMPD-LISTENS-TCP", "listens on TCP"),
            Self::DefaultPort => ("SNMPD-DEFAULT-PORT", "listens on port 161"),
            Self::ListenUnclear => (
                "SNMPD-LISTEN-UNCLEAR",
                "address not judged; after a mistake here snmpd does not start",
            ),
            Self::AgentxMaster => (
                "SNMPD-AGENTX",
                "other programs can connect to the agent",
            ),
            Self::AgentxNetwork => (
                "SNMPD-AGENTX-NETWORK",
                "AgentX, which has no login, is on IP",
            ),
            Self::AgentxOpenSocket => (
                "SNMPD-AGENTX-OPEN-SOCKET",
                "every local user can connect to the AgentX socket",
            ),
            Self::Smux => ("SNMPD-SMUX", "SMUX, with a clear text password"),
            Self::Command => ("SNMPD-COMMAND", "runs a program when somebody reads"),
            Self::CommandOnWrite => (
                "SNMPD-COMMAND-ON-WRITE",
                "runs a program when somebody writes",
            ),
            Self::PassCommand => (
                "SNMPD-PASS",
                "a program receives requests, also written values",
            ),
            Self::CodeInAgent => ("SNMPD-CODE", "loads code into the agent"),
            Self::TrapClearText => (
                "SNMPD-TRAP-CLEAR-TEXT",
                "notifications in clear text with a community",
            ),
            Self::TrapSharesCommunity => (
                "SNMPD-TRAP-SHARES-COMMUNITY",
                "notifications send a community that also gives access",
            ),
            Self::TrapNoPrivacy => (
                "SNMPD-TRAP-NO-PRIVACY",
                "notifications without encryption",
            ),
            Self::Proxy => ("SNMPD-PROXY", "passes requests on to another agent"),
            Self::InternalWrite => (
                "SNMPD-INTERNAL-WRITE",
                "the agent writes a value itself, at a time or after an event",
            ),
            Self::Override => (
                "SNMPD-OVERRIDE",
                "a fixed value takes the place of the real answer",
            ),
            Self::Quit => ("SNMPD-QUIT", "the agent ends right after its start"),
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.texts().1)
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
    /// The line, counted from 1. `None` if it concerns the whole text.
    pub line: Option<u32>,
    /// Another line that belongs to it, for example the one that opens the access.
    pub related: Option<u32>,
    /// Number of places, at least 1. `line` is the first.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: Option<u32>) -> Self {
        Self {
            severity,
            kind,
            line,
            related: None,
            count: 1,
        }
    }
}

impl fmt::Display for Finding {
    /// For example `[high] SNMPD-COMMUNITY-WRITE: line 7: a community can write
    /// (see line 9)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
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
/// lines come first, in reading order, then summaries of the whole text.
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

    /// Whether there is a finding of this kind. `None` if it is not stored but may be
    /// among the [`dropped`](Self::dropped) ones.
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
        let mut finding = Finding::new(Severity::High, FindingKind::CommunityWrite, Some(7));
        assert_eq!(
            finding.to_string(),
            "[high] SNMPD-COMMUNITY-WRITE: line 7: a community can write"
        );
        finding.related = Some(9);
        finding.count = 2;
        assert_eq!(
            finding.to_string(),
            "[high] SNMPD-COMMUNITY-WRITE: line 7: a community can write (see line 9) (2 places)"
        );
        assert_eq!(
            Finding::new(Severity::Info, FindingKind::NoAccess, None).to_string(),
            "[info] SNMPD-NO-ACCESS: no line gives access; the agent answers nobody"
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(Finding::new(Severity::High, FindingKind::Utf16, None));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(Finding::new(Severity::Info, FindingKind::NoAccess, None));
        one.push(Finding::new(Severity::Low, FindingKind::ListensTcp, Some(2)));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert_eq!(one.contains(FindingKind::NoAccess), Some(true));
        assert_eq!(one.contains(FindingKind::ListensTcp), None);
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
