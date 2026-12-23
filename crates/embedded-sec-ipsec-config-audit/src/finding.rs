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
    NothingSupplied "IPS-NO-FILE" "no text was given, nothing was judged";
    NoSettings "IPS-FILE-EMPTY" "text has no settings";
    Utf16 "IPS-UTF16" "text is UTF-16 and was not judged";
    NulByte "IPS-NUL-BYTE" "NUL byte, a program may stop reading there";
    ByteOrderMark "IPS-BYTE-ORDER-MARK" "text starts with a byte order mark";
    CarriageReturn "IPS-CARRIAGE-RETURN" "line ends with a carriage return";
    MisleadingCharacter "IPS-MISLEADING-CHAR" "control, invisible or text direction character";
    PrivateKeyInText "IPS-PRIVATE-KEY-IN-TEXT" "private key is in the text itself";
    VersionOld "IPS-VERSION-OLD" "version is older than those this crate knows, its defaults may differ";
    VersionNew "IPS-VERSION-NEW" "version is newer than those this crate knows, its defaults may differ";
    LineMalformed "IPS-LINE-MALFORMED" "line cannot be read completely, strongSwan may refuse it or read it differently";
    QuoteOpen "IPS-QUOTE-OPEN" "quoted value does not end on its line, what follows may be read differently";
    BraceUnmatched "IPS-BRACE-UNMATCHED" "curly brackets do not match, settings may belong to another section";
    BraceInValue "IPS-BRACE-IN-VALUE" "curly bracket in the line of a value, the manual wants a new line before it";
    NameWithDot "IPS-NAME-WITH-DOT" "name has a dot, which is not allowed since version 5.7.0";
    HashInValue "IPS-HASH-IN-VALUE" "value is cut off at a number sign, it needs quotes";
    TooLarge "IPS-TOO-LARGE" "more sections, settings or references than this crate compares, the rest was not judged";
    Include "IPS-INCLUDE" "more settings are read here, their text can change every result";
    ReferenceMissing "IPS-REFERENCE-MISSING" "section that is referred to is not in the given text";
    SectionUnused "IPS-SECTION-UNUSED" "section is neither known nor referred to, nothing in it has an effect";
    SectionRepeated "IPS-SECTION-REPEATED" "section is given again, both are merged";
    SettingUnknown "IPS-SETTING-UNKNOWN" "name is not known here and was not judged";
    SettingRepeated "IPS-SETTING-REPEATED" "setting is given again, the later value was judged";
    ValueMalformed "IPS-VALUE-MALFORMED" "value is not known, the worse meaning was assumed";
    WithoutEffect "IPS-NO-EFFECT" "setting has no effect here";
    NotLoaded "IPS-NOT-LOADED" "connection is not loaded without a value for auto and was not judged";
    SidesAssumed "IPS-SIDES-ASSUMED" "left was taken as this device, strongSwan compares both sides with its own addresses";
    NotJudged "IPS-NOT-JUDGED" "setting can matter, but this crate does not judge it";
    NoConnections "IPS-NO-CONNECTIONS" "no connection in the given text";

    ProposalDefault "IPS-PROPOSAL-DEFAULT" "algorithms are those of the version, which may include 3DES, SHA-1 and MD5";
    NotStrict "IPS-PROPOSAL-NOT-STRICT" "default algorithms are added, because the exclamation mark is missing";
    AlgorithmUnknown "IPS-ALGORITHM-UNKNOWN" "word in a proposal is not known and was not judged";
    ProposalIncomplete "IPS-PROPOSAL-INCOMPLETE" "proposal lacks a part, or has parts that do not fit together";
    NoEncryption "IPS-NO-ENCRYPTION" "traffic may stay readable";
    NoIntegrity "IPS-NO-INTEGRITY" "encryption without protection against changes";
    CipherBroken "IPS-CIPHER-BROKEN" "DES may be chosen, its keys can be found by trying";
    CipherSmallBlock "IPS-CIPHER-SMALL-BLOCK" "cipher with small blocks may be chosen";
    Md5 "IPS-MD5" "MD5 may be chosen for integrity or key derivation";
    Sha1 "IPS-SHA1" "SHA-1 may be chosen for integrity or key derivation";
    GroupBroken "IPS-GROUP-BROKEN" "key exchange with 768 bits or less may be chosen";
    GroupWeak "IPS-GROUP-WEAK" "key exchange with 1024 bits may be chosen";
    GroupOld "IPS-GROUP-OLD" "key exchange that is no longer recommended may be chosen";
    NoForwardSecrecy "IPS-NO-PFS" "new keys for traffic may come without a key exchange of their own";
    ShortTag "IPS-SHORT-TAG" "integrity value of only 64 bits may be chosen";

    IkeV1 "IPS-IKEV1" "IKEv1 is used or accepted, it is no longer maintained as a standard";
    AggressivePsk "IPS-AGGRESSIVE-PSK" "aggressive mode gives everybody what is needed to guess the pre-shared key";
    AggressiveMode "IPS-AGGRESSIVE-MODE" "aggressive mode shows the identities";
    PeerUndefined "IPS-PEER-UNDEFINED" "nothing is said about how the peer has to authenticate";
    PeerAnyMethod "IPS-PEER-ANY-METHOD" "peer may authenticate in any way, versions before 6.2.0 do so if auth is missing";
    PeerAnyName "IPS-PEER-ANY-NAME" "every certificate of a trusted authority is accepted as this peer";
    SharedByMany "IPS-PSK-SHARED" "pre-shared key for peers at many addresses, who knows it can pretend to be the other side";
    EapUnprotected "IPS-EAP-UNPROTECTED" "EAP without a certificate of the other side, passwords can be collected or guessed";
    EapPassword "IPS-EAP-PASSWORD" "EAP method for passwords, only the certificate of the server protects it";
    Xauth "IPS-XAUTH" "password over XAuth, which only the first authentication protects";
    XauthUnchecked "IPS-XAUTH-UNCHECKED" "XAuth accepts every user without a check";
    WeakSignature "IPS-WEAK-SIGNATURE" "signatures with MD5 or SHA-1 are accepted or used";
    WeakKeySize "IPS-WEAK-KEY" "keys are allowed that are shorter than RSA with 2048 or ECDSA with 256 bits";
    NoRevocation "IPS-NO-REVOCATION" "certificate is accepted if it cannot be learned whether it was revoked";
    PpkOptional "IPS-PPK-OPTIONAL" "post-quantum key is not required, an attacker may be able to leave it out";

    RemoteOpen "IPS-REMOTE-OPEN" "peers at many addresses may send from and receive for every address";
    LocalOpen "IPS-LOCAL-OPEN" "peer may reach every address through this device";
    TransportMode "IPS-TRANSPORT-MODE" "transport mode shows the addresses and only protects the two hosts";
    Bypass "IPS-BYPASS" "traffic passes without protection";
    RuleNotInstalled "IPS-RULE-NOT-INSTALLED" "rule that passes or drops traffic needs a trap to be installed at the start";
    NoTrap "IPS-NO-TRAP" "without a trap, traffic leaves unprotected while the tunnel is down";
    PoliciesOff "IPS-NO-POLICIES" "no policies are installed, traffic does not have to use the tunnel";
    NoReplayProtection "IPS-NO-REPLAY-PROTECTION" "recorded packets are accepted again";
    NoRekey "IPS-NO-REKEY" "this side never renews the keys";
    ProgramRuns "IPS-PROGRAM" "script is started, it was not judged";
    FileReplaceable "IPS-FILE-REPLACEABLE" "path lies where every user can write, or has a .. in it";

    SecretInText "IPS-SECRET-IN-TEXT" "secrets are in the text, only root may read the file";
    SecretEmpty "IPS-SECRET-EMPTY" "secret is empty or missing";
    SecretShort "IPS-SECRET-SHORT" "secret is shorter than recommended";
    SecretPublished "IPS-SECRET-PUBLISHED" "secret is printed in public documentation";
    SecretMalformed "IPS-SECRET-MALFORMED" "encoded secret cannot be decoded";
    SecretForEverybody "IPS-SECRET-ANY-PEER" "pre-shared key is not limited to a peer";
    PskNotSeen "IPS-PSK-NOT-SEEN" "pre-shared key is used but not in the given text, it was not judged";

    ControlSocket "IPS-CONTROL-SOCKET" "control interface without authentication listens on TCP";
    LogSecrets "IPS-LOG-SECRETS" "log level 4 writes keys to the log";
    LogRaw "IPS-LOG-RAW" "log level 3 writes raw data to the log";
    KeysSaved "IPS-KEYS-SAVED" "keys of the connections are written to files";
    LoadTester "IPS-LOAD-TESTER" "load tester is on, its published credentials let everybody in";
    AggressivePskAllowed "IPS-AGGRESSIVE-PSK-ALLOWED" "aggressive mode with a pre-shared key is allowed for all connections";
    RevocationOff "IPS-REVOCATION-OFF" "a check for revoked certificates is off for all connections";
    RiskySwitch "IPS-RISKY-SWITCH" "setting is not at its safer default";
    FloodLimit "IPS-FLOOD-LIMIT" "limit against floods of new connections is zero or far above its default";
    RunsAsRoot "IPS-RUNS-AS-ROOT" "no other user than root is set for the daemon";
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
    /// The setting it is about: a name from this crate's tables, never text from
    /// the input.
    pub option: Option<&'static str>,
    /// Where: the setting, or the start of the section if a setting is missing.
    /// `None` for what concerns all texts. The first place if there are several.
    pub place: Option<Place>,
    /// Another line involved.
    pub related: Option<Place>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            option: None,
            place: None,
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

    pub(crate) const fn related(mut self, place: Place) -> Self {
        self.related = Some(place);
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] IPS-GROUP-WEAK: file 0, line 3: proposals: key exchange
    /// with 1024 bits may be chosen`.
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

/// Number of findings that [`Once`] remembers.
const REMEMBERED: usize = 48;

/// Drops a finding that is equal to one of the last ones. A section that several
/// connections inherit is judged with each of them.
pub(crate) struct Once<'r> {
    report: &'r mut dyn Report,
    seen: [Option<Finding>; REMEMBERED],
    next: usize,
}

impl<'r> Once<'r> {
    pub(crate) fn new(report: &'r mut dyn Report) -> Self {
        Self {
            report,
            seen: [None; REMEMBERED],
            next: 0,
        }
    }
}

impl Report for Once<'_> {
    fn add(&mut self, finding: Finding) {
        if self.seen.contains(&Some(finding)) {
            return;
        }
        if let Some(slot) = self.seen.get_mut(self.next) {
            *slot = Some(finding);
        }
        self.next = (self.next + 1) % REMEMBERED;
        self.report.add(finding);
    }
}

/// First place and number of places of something that is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    first: Option<Place>,
    option: Option<&'static str>,
    count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self {
        first: None,
        option: None,
        count: 0,
    };

    /// Counts a place of something that is not about one setting.
    pub(crate) fn add_line(&mut self, place: Place) {
        self.first = self.first.or(Some(place));
        self.count = self.count.saturating_add(1);
    }

    pub(crate) fn add(&mut self, place: Place, option: &'static str) {
        self.option = self.option.or(Some(option));
        self.add_line(place);
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if self.count > 0 {
            let mut finding = Finding::new(severity, kind);
            finding.place = self.first;
            finding.option = self.option;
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

    /// The stored findings: first those about characters, then `strongswan.conf`,
    /// `swanctl.conf`, `ipsec.conf` and `ipsec.secrets`, then those about all texts.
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
        let finding = Finding::new(Severity::Low, FindingKind::RunsAsRoot);
        assert_eq!(
            finding.option("user").to_string(),
            "[low] IPS-RUNS-AS-ROOT: user: no other user than root is set for the daemon"
        );
        let mut tally = Tally::NONE;
        let mut findings = Findings::<2>::new();
        tally.report(Severity::Info, FindingKind::ProgramRuns, &mut findings);
        assert!(findings.is_empty());
        tally.add(PLACE, "updown");
        tally.add(Place { file: 2, line: 1 }, "leftupdown");
        tally.report(Severity::Info, FindingKind::ProgramRuns, &mut findings);
        let texts: std::vec::Vec<_> = findings
            .iter()
            .map(|finding| finding.related(PLACE).to_string())
            .collect();
        assert_eq!(
            texts,
            ["[info] IPS-PROGRAM: file 1, line 4: updown: script is started, it was not \
              judged (see file 1, line 4) (2 places)"]
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("IPS-"), "{code}");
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
        findings.add(Finding::new(Severity::Low, FindingKind::NoSettings));
        findings.add(Finding::new(Severity::High, FindingKind::Utf16));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.highest_severity(), Some(Severity::High));
        assert_eq!(findings.contains(FindingKind::NoSettings), Some(true));
        assert_eq!(findings.contains(FindingKind::Utf16), None);
    }

    #[test]
    fn equal_findings_are_added_once() {
        let mut findings = Findings::<8>::new();
        let mut once = Once::new(&mut findings);
        let finding = Finding::new(Severity::Low, FindingKind::Sha1).at(PLACE);
        once.add(finding);
        once.add(finding);
        once.add(finding.option("ike"));
        assert_eq!(findings.len(), 2);
    }
}
