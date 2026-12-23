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
    NothingSupplied "DMQ-NO-FILE" "no text was given, nothing was judged";
    NoSettings "DMQ-FILE-EMPTY" "text has no settings";
    Utf16 "DMQ-UTF16" "text is UTF-16 and was not judged";
    NulByte "DMQ-NUL-BYTE" "line has a NUL byte and was not judged";
    ByteOrderMark "DMQ-BYTE-ORDER-MARK" "text starts with a byte order mark";
    CarriageReturn "DMQ-CARRIAGE-RETURN" "line ends with a carriage return";
    MisleadingCharacter "DMQ-MISLEADING-CHAR" "control, invisible or text direction character";
    QuoteOpen "DMQ-QUOTE-OPEN" "quote is never closed, the rest of the line counts as quoted";
    EscapeUnknown "DMQ-ESCAPE-UNKNOWN" "backslash sequence that the manual does not list";
    OptionUnknown "DMQ-OPTION-UNKNOWN" "option is not known and was not judged";
    OptionDashes "DMQ-OPTION-DASHES" "option starts with a dash, which does not belong in the file";
    OptionCommand "DMQ-OPTION-COMMAND" "option belongs on the command line only";
    OptionVersion "DMQ-OPTION-VERSION" "option is not known to exist in every version in question";
    OptionRepeated "DMQ-OPTION-REPEATED" "option is set again, which value counts is not documented";
    ValueMissing "DMQ-VALUE-MISSING" "option has no value and was judged as not set";
    ValueUnexpected "DMQ-VALUE-UNEXPECTED" "option takes no value and was judged as set";
    ValueMalformed "DMQ-VALUE-MALFORMED" "value cannot be judged";
    TooManyNames "DMQ-TOO-MANY-NAMES" "more exceptions than this crate keeps, the rest was not used";
    ConfigurationNotSeen "DMQ-INCLUDE" "more configuration is read here, its text can change every result";
    DataNotSeen "DMQ-DATA-FILE" "names, hosts or DHCP options are read here, they were not judged";
    WithoutEffect "DMQ-NO-EFFECT" "setting needs another option that is not in the given text";

    DnsOff "DMQ-DNS-OFF" "DNS is switched off, its settings were not judged";
    DnsEverywhere "DMQ-DNS-EVERYWHERE" "DNS answers on all interfaces";
    DnsOutside "DMQ-DNS-OUTSIDE" "DNS answers on an outside interface or address";
    DnsLocalSubnets "DMQ-DNS-LOCAL-SUBNETS" "DNS answers everybody in the subnets of all interfaces, also outside";
    ServesTheRest "DMQ-ALL-BUT-EXCLUDED" "service on every interface that is not excluded, also on new ones";
    InterfaceUnknown "DMQ-INTERFACE-UNKNOWN" "service on an interface or address that the policy does not name";
    LocalServiceOff "DMQ-LOCAL-SERVICE-OFF" "local-service has no effect next to this interface, address or auth-server option";
    AuthServer "DMQ-AUTH-SERVER" "authoritative DNS server is switched on, its zones are public";
    ZoneTransfer "DMQ-ZONE-TRANSFER" "zone transfers are not limited to listed addresses";
    DhcpOutside "DMQ-DHCP-OUTSIDE" "DHCP can be offered on an outside interface or address";
    RouterOutside "DMQ-RA-OUTSIDE" "router advertisements can be sent on an outside interface or address";
    DhcpAuthoritative "DMQ-DHCP-AUTHORITATIVE" "DHCP server acts as the only one on its networks";
    RelayReplies "DMQ-RELAY-REPLIES" "DHCP relay accepts replies from every interface";
    LeasequeryOpen "DMQ-LEASEQUERY" "DHCP relays at any address, or in a very large range, may query the leases";
    ClientNames "DMQ-CLIENT-NAMES" "DHCP clients choose their names in the DNS, also names like wpad";
    ClientRouting "DMQ-CLIENT-ROUTING" "DHCP gives clients a router, DNS server or proxy set by hand";

    RebindOff "DMQ-REBIND-OFF" "private addresses in outside answers are not blocked";
    RebindLocalhost "DMQ-REBIND-LOCALHOST" "outside answers may point to the asking machine itself";
    RebindDomain "DMQ-REBIND-DOMAIN" "domains are exempt from the rebinding check";
    DnssecOff "DMQ-DNSSEC-OFF" "DNSSEC is not checked";
    DnssecProxy "DMQ-DNSSEC-PROXY" "DNSSEC result of the upstream server is passed on unchecked";
    TrustAnchorMissing "DMQ-ANCHOR-MISSING" "DNSSEC has no usable trust anchor for the root in the given text";
    TrustAnchorOld "DMQ-ANCHOR-OLD" "root trust anchors do not include key 38696, which signs since October 2026";
    TrustAnchorNegative "DMQ-ANCHOR-NEGATIVE" "domain is exempt from DNSSEC";
    DnssecUnsigned "DMQ-DNSSEC-UNSIGNED" "unsigned answers are accepted without proof, forged ones too";
    DnssecNoTimecheck "DMQ-DNSSEC-NO-TIME" "expired signatures are accepted until dnsmasq receives SIGINT";
    DnssecDebug "DMQ-DNSSEC-DEBUG" "answers that fail DNSSEC are passed on";
    DnssecCache "DMQ-DNSSEC-CACHE" "cache is smaller than DNSSEC allows";
    FixedQueryPort "DMQ-QUERY-PORT" "queries leave from a fixed port, which makes forged answers easier";
    ServerForAll "DMQ-SERVER-ALL" "all queries, or those of a whole top-level domain, go to a server set here";
    ServerForNames "DMQ-SERVER-NAMES" "queries for some names go to a server of their own";
    ServerByName "DMQ-SERVER-BY-NAME" "upstream server is given by name, which is looked up without protection";
    AnswersForAll "DMQ-ANSWER-ALL" "all names, or a whole top-level domain, get an answer set here";
    AnswersFixed "DMQ-ANSWER-NAMES" "some names get an answer that is set or changed here";
    NamesBlocked "DMQ-NAMES-BLOCKED" "some names are blocked or answered with this machine or a null address";
    ResolvConfUsed "DMQ-RESOLV-CONF" "servers from resolv.conf are used in addition to those set here";
    UpstreamNotSeen "DMQ-UPSTREAM-NOT-SEEN" "upstream servers come from a file that was not judged";
    NoUpstream "DMQ-NO-UPSTREAM" "no upstream server for ordinary names in the given text";
    AllServers "DMQ-ALL-SERVERS" "every query goes to all upstream servers";
    StrictOrder "DMQ-STRICT-ORDER" "servers are asked in fixed order";
    ClientIdentity "DMQ-CLIENT-IDENTITY" "queries sent upstream identify the client or this device";
    QueriesLeak "DMQ-QUERIES-LEAK" "queries about local names or addresses are sent upstream";
    RuntimeControl "DMQ-RUNTIME-CONTROL" "other programs can change settings while dnsmasq runs";

    TftpOutside "DMQ-TFTP-OUTSIDE" "TFTP serves files on an outside interface or address";
    TftpNoRoot "DMQ-TFTP-NO-ROOT" "no TFTP root directory that holds for every interface";
    TftpRootBroad "DMQ-TFTP-ROOT-BROAD" "TFTP root directory is the whole file system or a system directory";
    TftpContent "DMQ-TFTP-CONTENT" "everybody in reach can read the TFTP files, their content was not judged";
    TftpNotSecure "DMQ-TFTP-NOT-SECURE" "TFTP serves every file that dnsmasq can read, not only its own";
    TftpAsRoot "DMQ-TFTP-AS-ROOT" "TFTP runs as root, tftp-secure has no effect then";
    TftpNoFail "DMQ-TFTP-NO-FAIL" "dnsmasq starts although the TFTP root directory is missing";
    TftpUniqueRoot "DMQ-TFTP-UNIQUE" "clients without a directory of their own get the common TFTP files";

    ScriptAsRoot "DMQ-SCRIPT-ROOT" "program for DHCP events runs as root";
    ScriptRuns "DMQ-SCRIPT" "program runs on DHCP events, it was not judged";
    ProgramReplaceable "DMQ-PROGRAM-REPLACEABLE" "program lies where every user can write, or behind a path with ..";
    ConfigurationProgram "DMQ-CONF-SCRIPT" "output of a program is used as configuration";
    RunsAsRoot "DMQ-RUNS-AS-ROOT" "dnsmasq keeps root rights after the start";
    DumpFile "DMQ-DUMPFILE" "packets are copied to a file, with the names that clients ask for";
    LogQueries "DMQ-LOG-QUERIES" "queries of clients are logged, which also wears out flash memory";
    LogDhcp "DMQ-LOG-DHCP" "details of DHCP clients are logged, which also wears out flash memory";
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
    /// The option it is about: a name from this crate's table, never text from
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
    /// For example `[medium] DMQ-REBIND-OFF: stop-dns-rebind: private addresses in
    /// outside answers are not blocked`.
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

    pub(crate) const fn first(self) -> Option<Place> {
        self.first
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

    /// The stored findings: first those about the syntax, then interfaces, DNS,
    /// DHCP, TFTP, programs and files.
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
        let finding = Finding::new(Severity::Medium, FindingKind::RebindOff);
        assert_eq!(
            finding.option("stop-dns-rebind").to_string(),
            "[medium] DMQ-REBIND-OFF: stop-dns-rebind: \
             private addresses in outside answers are not blocked"
        );
        let mut tally = Tally::NONE;
        let mut findings = Findings::<2>::new();
        tally.report(Severity::Low, FindingKind::CarriageReturn, &mut findings);
        assert!(findings.is_empty() && tally.first().is_none());
        tally.add(PLACE);
        tally.add(Place { file: 2, line: 1 });
        tally.report(Severity::Low, FindingKind::CarriageReturn, &mut findings);
        let texts: std::vec::Vec<_> = findings
            .iter()
            .map(|finding| finding.related(Some(PLACE)).to_string())
            .collect();
        assert_eq!(
            texts,
            ["[low] DMQ-CARRIAGE-RETURN: file 1, line 4: line ends with a carriage return \
              (see file 1, line 4) (2 places)"]
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("DMQ-"), "{code}");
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
