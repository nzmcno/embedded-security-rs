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
    NothingSupplied "TSC-NO-FILE" "no text was given, nothing was judged";
    NoSettings "TSC-FILE-EMPTY" "text has no settings";
    Utf16 "TSC-UTF16" "text is UTF-16 and was not judged";
    NulByte "TSC-NUL-BYTE" "line has a NUL byte and was not judged";
    ByteOrderMark "TSC-BYTE-ORDER-MARK" "text starts with a byte order mark";
    CarriageReturn "TSC-CARRIAGE-RETURN" "line ends with a carriage return";
    MisleadingCharacter "TSC-MISLEADING-CHAR" "control, invisible or text direction character";
    SecretInText "TSC-SECRET-IN-TEXT" "password or key is in the text itself";
    VersionOld "TSC-VERSION-OLD" "version is older than those this crate knows, its defaults may differ";
    VersionNew "TSC-VERSION-NEW" "version is newer than those this crate knows, its defaults may differ";
    OptionUnknown "TSC-OPTION-UNKNOWN" "setting is not known and was not judged";
    OptionForeign "TSC-OPTION-FOREIGN" "setting belongs to another time program and was not judged";
    OptionVersion "TSC-OPTION-VERSION" "setting is not known to exist in every version in question";
    OptionRepeated "TSC-OPTION-REPEATED" "setting is given again";
    ValueMissing "TSC-VALUE-MISSING" "setting has no value, or too few, and was not used";
    ValueMalformed "TSC-VALUE-MALFORMED" "value is out of range or cannot be judged";
    WordUnknown "TSC-WORD-UNKNOWN" "word in this line is not known, its effect was not judged";
    WrongSection "TSC-WRONG-SECTION" "line is outside the section Time and was not judged";
    WithoutEffect "TSC-NO-EFFECT" "setting has no effect here";
    NotJudged "TSC-NOT-JUDGED" "setting can change the result, its effect was not judged";
    TooManyKeys "TSC-TOO-MANY-KEYS" "more key numbers than this crate compares";
    ConfigurationNotSeen "TSC-INCLUDE" "more settings are read here, their text can change every result";
    DropIns "TSC-DROP-INS" "files in timesyncd.conf.d can change every result";

    NoSource "TSC-NO-SOURCE" "no usable time source in the given text";
    NoAuthentication "TSC-NO-AUTH" "no time source is authenticated, who is on the way can set the clock";
    PartlyAuthenticated "TSC-PARTLY-AUTH" "time source without authentication next to authenticated ones";
    StartOpen "TSC-START-OPEN" "servers asked only at the start have no authentication, they can set the clock by any amount";
    NeverSelected "TSC-NEVER-SELECTED" "no or too few sources can be selected, the clock is never set";
    KeyUnusable "TSC-KEY-UNUSABLE" "source names a key, but no key file is set or the key is not trusted";
    PeerOpen "TSC-PEER-OPEN" "symmetric peer without a key";
    SourceTrusted "TSC-SOURCE-TRUSTED" "source counts as right even if others disagree";
    FewSources "TSC-FEW-SOURCES" "fewer than four sources are compared, a wrong one can stay unnoticed";
    OneIsEnough "TSC-ONE-IS-ENOUGH" "a single reachable source is enough to set the clock";
    VendorServers "TSC-VENDOR-SERVERS" "servers built into systemd are used if there are no others";
    NetworkServers "TSC-NETWORK-SERVERS" "servers from the network configuration or DHCP are used, too";
    Autokey "TSC-AUTOKEY" "Autokey is broken and should not be used";
    CertificateUnchecked "TSC-CERT-UNCHECKED" "certificate of the server is not checked";
    CertificateTime "TSC-CERT-TIME" "expired certificates are accepted after the start";
    CertificateNoRoots "TSC-CERT-NO-ROOTS" "set of trusted certificates is empty, NTS cannot work";
    CertificateAdded "TSC-CERT-ADDED" "certificates are trusted in addition to those of the system";
    TlsOld "TSC-TLS-OLD" "TLS versions before 1.3 are allowed for NTS";
    SharedMemory "TSC-SHARED-MEMORY" "clock is read from shared memory, which other programs may write";
    BroadcastClient "TSC-BROADCAST-CLIENT" "time is taken from servers that announce themselves in the network";
    AuthenticationOff "TSC-AUTH-OFF" "unknown machines may become time sources without authentication";
    RootDistance "TSC-ROOT-DISTANCE" "sources with a larger error than by default are accepted";
    FixedPort "TSC-FIXED-PORT" "requests leave from a fixed port, which makes forged answers easier";

    StepAnytime "TSC-STEP-ANYTIME" "clock can jump by any amount at any time";
    StepFirst "TSC-STEP-FIRST" "first correction after each start may be of any size";
    StepUndocumented "TSC-STEP-UNDOCUMENTED" "manual does not say how far the clock may jump";
    NoStep "TSC-NO-STEP" "clock never jumps, a large error after the start remains for long";
    GivesUp "TSC-GIVES-UP" "large error after the start is refused, the clock stays wrong";
    NoLimit "TSC-NO-LIMIT" "no useful limit for the size of a correction";
    ClockNotSet "TSC-CLOCK-NOT-SET" "clock is not set";

    ServerOpen "TSC-SERVER-OPEN" "time service answers everybody";
    ServerLimited "TSC-SERVER" "time service for listed networks";
    LocalClock "TSC-LOCAL-CLOCK" "own clock counts as a time source, even if it is wrong";
    QueryOpen "TSC-QUERY-OPEN" "everybody may query ntpd, long answers can be sent to a victim";
    QueryNetwork "TSC-QUERY-NETWORK" "some addresses may query ntpd";
    ModifyOpen "TSC-MODIFY-OPEN" "requests to change settings are not refused, a key is the only protection";
    AssociationsOpen "TSC-ASSOCIATIONS" "everybody may ask for an association or a trap";
    ModeSeven "TSC-MODE7" "old control protocol is on, which includes monlist";
    SourcesBlocked "TSC-SOURCES-BLOCKED" "restrictions also block the answers of the time sources";
    BroadcastServer "TSC-BROADCAST-SERVER" "time is sent to a broadcast or multicast address";
    MonitoringOpen "TSC-MONITORING-OPEN" "chronyd can be monitored from the network";
    MonitoringHalf "TSC-MONITORING-HALF" "one of two settings for monitoring from the network is there";
    MoreCommands "TSC-MORE-COMMANDS" "monitoring may show more than by default, such as clients";
    SignedReplies "TSC-MS-SNTP" "answers are signed for Windows clients, which allows password guessing";
    SaveConfig "TSC-SAVECONFIG" "settings can be written to a file on request over the network";

    FileReplaceable "TSC-FILE-REPLACEABLE" "path lies where every user can write, or has a .. in it";
    RunsAsRoot "TSC-RUNS-AS-ROOT" "chronyd keeps root as its user";
    UserUnknown "TSC-USER-NOT-SET" "user is not set here, by default chronyd stays root";
    ProgramRuns "TSC-PROGRAM" "another program is started, it was not judged";

    KeysForeign "TSC-KEYS-FOREIGN" "this program has no key file, nothing was judged";
    KeyMalformed "TSC-KEY-MALFORMED" "line of the key file cannot be judged";
    KeyMd5 "TSC-KEY-MD5" "key is used with MD5, perhaps because no type is given";
    KeySha1 "TSC-KEY-SHA1" "key is used with SHA-1";
    KeyTypeUnknown "TSC-KEY-TYPE" "type of the key is not known";
    KeyShort "TSC-KEY-SHORT" "key is shorter than 128 bits";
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
    /// Where. `None` for something that is missing or concerns the whole
    /// configuration. The first place if there are several.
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

    pub(crate) const fn at(mut self, place: Option<Place>) -> Self {
        self.place = place;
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
    /// For example `[medium] TSC-RUNS-AS-ROOT: file 0, line 3: user: chronyd keeps
    /// root as its user`.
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

    pub(crate) const fn is_empty(self) -> bool {
        self.count == 0
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if !self.is_empty() {
            let mut finding = Finding::new(severity, kind).at(self.first);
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

    /// The stored findings: first those about characters, then those about single
    /// lines, then those about the settings as a whole.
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
        let finding = Finding::new(Severity::Medium, FindingKind::RunsAsRoot);
        assert_eq!(
            finding.option("user").to_string(),
            "[medium] TSC-RUNS-AS-ROOT: user: chronyd keeps root as its user"
        );
        let mut tally = Tally::NONE;
        let mut findings = Findings::<2>::new();
        tally.report(Severity::Low, FindingKind::PeerOpen, &mut findings);
        assert!(findings.is_empty() && tally.is_empty());
        tally.add(PLACE, "peer");
        tally.add(Place { file: 2, line: 1 }, "server");
        tally.report(Severity::Low, FindingKind::PeerOpen, &mut findings);
        let texts: std::vec::Vec<_> = findings
            .iter()
            .map(|finding| finding.related(Some(PLACE)).to_string())
            .collect();
        assert_eq!(
            texts,
            ["[low] TSC-PEER-OPEN: file 1, line 4: peer: symmetric peer without a key \
              (see file 1, line 4) (2 places)"]
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("TSC-"), "{code}");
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
}
