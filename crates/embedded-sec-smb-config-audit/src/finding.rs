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
    /// Something is open to everybody in reach, or the text was not judged
    /// completely.
    High,
}

impl Severity {
    /// One step less serious.
    pub(crate) const fn lower(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }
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
    NoSettings "SMB-EMPTY" "text has no settings";
    Utf16 "SMB-UTF16" "text is UTF-16 and was not judged";
    NulByte "SMB-NUL-BYTE" "line has a NUL byte, the server may read it differently";
    ByteOrderMark "SMB-BYTE-ORDER-MARK" "text starts with a byte order mark";
    CarriageReturn "SMB-CARRIAGE-RETURN" "line ends with a carriage return";
    MisleadingCharacter "SMB-MISLEADING-CHAR" "control, invisible or text direction character";
    LineUnclear "SMB-LINE-UNCLEAR" "line is neither a section nor a setting and was not judged";
    LineJoined "SMB-LINE-JOINED" "backslash at the end of the line hides the next line, or does not join it";
    SectionUnclear "SMB-SECTION-UNCLEAR" "section header is broken or its name is doubtful, its settings may count elsewhere";
    SectionRepeated "SMB-SECTION-REPEATED" "section appears again and was judged together with the first one";
    BeforeSection "SMB-BEFORE-SECTION" "setting stands before the first section and was judged as global";
    CommentInValue "SMB-COMMENT-IN-VALUE" "comment behind a value, it is part of the value";
    NameUnknown "SMB-NAME-UNKNOWN" "setting is not known, a typing error switches off what it should do";
    NameSpelling "SMB-NAME-SPELLING" "blanks differ from the documented name, so the setting does nothing";
    NameOfSamba "SMB-NAME-OF-SAMBA" "setting of Samba that ksmbd does not have, it does nothing";
    NameRemoved "SMB-NAME-REMOVED" "setting that newer versions no longer have, it was not judged";
    NameTooNew "SMB-NAME-TOO-NEW" "setting does not exist in this version, it does nothing";
    NameNotEverywhere "SMB-NAME-NOT-EVERYWHERE" "setting does not exist in every version, and the version is not stated";
    ModuleOption "SMB-MODULE-OPTION" "options of modules, they were not judged";
    ValueUnclear "SMB-VALUE-UNCLEAR" "value is not one of the documented ones";
    Repeated "SMB-REPEATED" "setting has two values, only one of them counts";
    ReadWriteConflict "SMB-READ-WRITE-CONFLICT" "read only and writable contradict each other, only one of them counts";
    WrongSection "SMB-WRONG-SECTION" "setting does not work in the section of a share";
    GlobalLate "SMB-GLOBAL-LATE" "share begins before a default in the global section, which does not count for it";
    NoEffect "SMB-NO-EFFECT" "setting has no effect without another one";
    NotSeen "SMB-NOT-SEEN" "more configuration comes from here, it can change every result";
    IncludeByClient "SMB-INCLUDE-BY-CLIENT" "the client chooses which file is included";
    TooManyShares "SMB-TOO-MANY-SHARES" "more shares than this crate keeps, the rest was not judged";
    ShareOff "SMB-SHARE-OFF" "share is switched off and was not judged";
    NoShares "SMB-NO-SHARES" "no share in the given text";
    UserShares "SMB-USER-SHARES" "users can add shares of their own, they were not judged";
    DomainController "SMB-DOMAIN-CONTROLLER" "server is a domain controller, only its file shares were judged";
    DomainMember "SMB-DOMAIN-MEMBER" "users come from a domain, which was not judged";

    Smb1 "SMB-SMB1" "SMB1 is allowed";
    Smb1Default "SMB-SMB1-DEFAULT" "SMB1 is allowed by default in this version, or may be if the version is not stated";
    Smb1Only "SMB-SMB1-ONLY" "nothing newer than SMB1 is allowed";
    NoSmb3 "SMB-NO-SMB3" "SMB3 is switched off, and encryption with it";
    ProtocolRange "SMB-PROTOCOL-RANGE" "lowest protocol is above the highest one";
    ClientSmb1 "SMB-CLIENT-SMB1" "SMB1 is or may be allowed when this machine connects to others";
    Ntlmv1 "SMB-NTLMV1" "NTLMv1 logins are allowed, their answers can be cracked";
    Ntlmv1Default "SMB-NTLMV1-DEFAULT" "NTLMv1 is allowed by default in this version, or may be if the version is not stated";
    Lanman "SMB-LANMAN" "LANMAN password hashes are allowed";
    RawNtlmv2 "SMB-RAW-NTLMV2" "NTLMv2 outside of a protected exchange is allowed, it can be relayed";
    NullPasswords "SMB-NULL-PASSWORDS" "accounts without a password can log in";
    PlainPasswords "SMB-PLAIN-PASSWORDS" "passwords cross the network in the clear";
    ClientLogin "SMB-CLIENT-LOGIN" "weak logins are allowed when this machine connects to others";
    SigningOptional "SMB-SIGNING" "signing is not required, messages can be changed on the way";
    EncryptionOptional "SMB-ENCRYPTION" "encryption is not required, content can be read on the way";
    EncryptionConflict "SMB-ENCRYPTION-CONFLICT" "share requires encryption that is off for the server, nobody gets in";
    Anonymous "SMB-ANONYMOUS" "clients without a name can ask for lists of users and shares";

    Everywhere "SMB-EVERYWHERE" "server listens on all interfaces";
    Outside "SMB-OUTSIDE" "server can listen on an outside interface or address";
    InterfaceUnknown "SMB-INTERFACE-UNKNOWN" "server can listen on an interface or address that the policy does not name";
    BindMissing "SMB-BIND-MISSING" "interfaces limits nothing without bind interfaces only";
    BindIgnored "SMB-BIND-IGNORED" "bind interfaces only does not work in this version, or may not if the version is not stated";
    LoopbackMissing "SMB-LOOPBACK-MISSING" "loopback is not among the interfaces, local tools may fail";
    Port "SMB-PORT" "server listens on another port than usual";
    Quic "SMB-QUIC" "server listens for SMB over QUIC, which firewall rules for SMB do not cover";
    Netbios "SMB-NETBIOS" "NetBIOS is not switched off";
    Wins "SMB-WINS" "server is a WINS server, clients register names without proof";

    HostsWide "SMB-HOSTS-WIDE" "list of allowed hosts covers everybody or a very large range";
    HostsByName "SMB-HOSTS-BY-NAME" "list of allowed hosts has names, which depend on DNS";
    HostsDenyOnly "SMB-HOSTS-DENY-ONLY" "some hosts are refused, all others get in";
    HostsUnclear "SMB-HOSTS-UNCLEAR" "hosts in neither list, or behind EXCEPT, may get in";
    HostsIpv4Only "SMB-HOSTS-IPV4-ONLY" "list refuses all of IPv4, nothing is said about IPv6";
    HostsTwice "SMB-HOSTS-TWICE" "a client has to pass the global list and that of the share";

    GuestWrite "SMB-GUEST-WRITE" "everybody in reach can write without a password";
    GuestRead "SMB-GUEST-READ" "everybody in reach can read without a password";
    GuestUnmapped "SMB-GUEST-UNMAPPED" "share is open without a password, map to guest only keeps unknown names out";
    GuestRestricted "SMB-GUEST-RESTRICTED" "share is open for guests, and a list of users may keep them out";
    GuestHomes "SMB-GUEST-HOMES" "home directories are open without a password";
    GuestPrint "SMB-GUEST-PRINT" "everybody in reach can print without a password";
    GuestRoot "SMB-GUEST-ROOT" "guests act as root";
    GuestSilent "SMB-GUEST-SILENT" "a wrong password makes a guest, nobody notices attempts";
    SecurityOld "SMB-SECURITY-OLD" "old security mode, guests were assumed to get in";
    ForceRoot "SMB-FORCE-ROOT" "everybody in the share acts as root or with the group of root";
    AdminUsers "SMB-ADMIN-USERS" "some users act as root in the share";
    UsersUnlimited "SMB-USERS-UNLIMITED" "valid users contains a substitution that fits every user";
    AnyUser "SMB-ANY-USER" "every user with a password can connect";
    HomesOpen "SMB-HOMES-OPEN" "home directories are not limited to their owner";
    PathSystem "SMB-PATH-SYSTEM" "share exposes a system directory or the whole file system";
    PathUnclear "SMB-PATH-UNCLEAR" "path of the share cannot be judged";
    PathMissing "SMB-PATH-MISSING" "share has no path";
    PathByClient "SMB-PATH-BY-CLIENT" "the client chooses a part of the path";
    LinksOutside "SMB-LINKS-OUTSIDE" "symbolic links lead out of the share";
    LinksAllowed "SMB-LINKS-ALLOWED" "links out of a share are allowed next to unix extensions";
    WorldWritable "SMB-WORLD-WRITABLE" "new files or directories are writable for every local user";
    SetId "SMB-SET-ID" "new files get the setuid or setgid bit";
    Modules "SMB-MODULES" "modules work on the share, they were not judged";

    CommandRuns "SMB-COMMAND" "server runs a command, it was not judged";
    CommandRoot "SMB-COMMAND-ROOT" "server runs a command as root or with rights that are not documented";
    CommandInput "SMB-COMMAND-INPUT" "text that a client chooses reaches the command";
    CommandReplaceable "SMB-COMMAND-REPLACEABLE" "command uses a path that others can write, or one with ..";
    MagicScript "SMB-MAGIC-SCRIPT" "a file from the client is executed on the server";
    PasswordFileOld "SMB-PASSWORD-FILE-OLD" "password hashes are in a text file";
    PasswordFilePlace "SMB-PASSWORD-FILE-PLACE" "password file is in a directory where every user can write";
    LdapPlain "SMB-LDAP-PLAIN" "connection to the LDAP server is not encrypted";
    SecretsLogged "SMB-SECRETS-LOGGED" "passwords or keys are written to the log";
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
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
    /// The setting it is about: a name from this crate's table, never text from
    /// the input.
    pub setting: Option<&'static str>,
    /// Line, counted from 1. `None` for something that is missing or concerns the
    /// whole text. The first line if there are several.
    pub line: Option<u32>,
    /// Line of the section header, if the finding is about one share. The setting
    /// itself may stand in `[global]`.
    pub share: Option<u32>,
    /// Another line involved.
    pub related: Option<u32>,
    /// Number of lines or shares, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            setting: None,
            line: None,
            share: None,
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn at(mut self, line: Option<u32>) -> Self {
        self.line = line;
        self
    }

    pub(crate) const fn setting(mut self, name: &'static str) -> Self {
        self.setting = Some(name);
        self
    }

    pub(crate) const fn share(mut self, line: u32) -> Self {
        self.share = Some(line);
        self
    }

    pub(crate) const fn related(mut self, line: Option<u32>) -> Self {
        self.related = line;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[high] SMB-SMB1: line 4: server min protocol: SMB1 is allowed`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        if let Some(share) = self.share {
            write!(f, "share at line {share}: ")?;
        }
        if let Some(setting) = self.setting {
            write!(f, "{setting}: ")?;
        }
        f.write_str(self.kind.message())?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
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

/// First line and number of lines of something that is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    first: Option<u32>,
    count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self {
        first: None,
        count: 0,
    };

    pub(crate) fn add(&mut self, line: u32) {
        self.first = self.first.or(Some(line));
        self.count = self.count.saturating_add(1);
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if self.count > 0 {
            let mut finding = Finding::new(severity, kind).at(self.first);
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

    /// The stored findings: first those about the text, then the whole server, then
    /// each share.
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

    #[test]
    fn messages() {
        let finding = Finding::new(Severity::High, FindingKind::Smb1)
            .at(Some(4))
            .setting("server min protocol");
        assert_eq!(
            finding.to_string(),
            "[high] SMB-SMB1: line 4: server min protocol: SMB1 is allowed"
        );
        let mut finding = Finding::new(Severity::Info, FindingKind::ShareOff)
            .share(9)
            .related(Some(2));
        finding.count = 3;
        assert_eq!(
            finding.to_string(),
            "[info] SMB-SHARE-OFF: share at line 9: share is switched off and was not judged \
             (see line 2) (3 times)"
        );
    }

    #[test]
    fn tallies() {
        let mut findings = Findings::<2>::new();
        let mut tally = Tally::NONE;
        tally.report(Severity::Low, FindingKind::CarriageReturn, &mut findings);
        assert!(findings.is_empty());
        tally.add(3);
        tally.add(5);
        tally.report(Severity::Low, FindingKind::CarriageReturn, &mut findings);
        let found = findings.iter().next().map(|finding| (finding.line, finding.count));
        assert_eq!(found, Some((Some(3), 2)));
    }

    #[test]
    fn severities() {
        assert!(Severity::High > Severity::Medium && Severity::Low > Severity::Info);
        assert_eq!(Severity::High.lower(), Severity::Medium);
        assert_eq!(Severity::Info.lower(), Severity::Info);
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("SMB-"), "{code}");
            assert!(
                code.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'),
                "{code}"
            );
            for other in FindingKind::ALL.iter().skip(index + 1) {
                assert_ne!(code, other.code());
                assert_ne!(kind.message(), other.message());
            }
        }
    }

    #[test]
    fn full_list_is_visible() {
        let mut findings = Findings::<1>::new();
        assert_eq!(findings.contains(FindingKind::Smb1), Some(false));
        assert_eq!(findings.highest_severity(), None);
        findings.add(Finding::new(Severity::Low, FindingKind::Repeated));
        findings.add(Finding::new(Severity::High, FindingKind::Smb1));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::Repeated), Some(true));
        assert_eq!(findings.contains(FindingKind::Smb1), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.add(Finding::new(Severity::Info, FindingKind::NoShares));
        assert!(!none.is_empty() && none.iter().next().is_none());
    }
}
