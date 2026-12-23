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
    /// A protection is weak, or the text does not mean what it seems to say.
    Medium,
    /// Something is open to everybody in reach, or the file was not judged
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
        /// What was found. No variant carries text from the configuration.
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
    FileMissing "OWA-FILE-MISSING" "the file does not exist, nothing was judged";
    FileEmpty "OWA-FILE-EMPTY" "the file has no settings, nothing was judged";
    SectionMissing "OWA-SECTION-MISSING" "no section of the kind that this file is judged by";
    Utf16 "OWA-UTF16" "text is UTF-16, nothing was judged";
    ByteOrderMark "OWA-BYTE-ORDER-MARK" "text starts with a byte order mark";
    CarriageReturn "OWA-CARRIAGE-RETURN" "lines end with a carriage return";
    MisleadingCharacter "OWA-MISLEADING-CHAR" "control or text direction character";
    Syntax "OWA-SYNTAX" "statement cannot be read, the router may refuse the whole file";
    QuoteOpen "OWA-QUOTE-OPEN" "quote is never closed, the text after it was not judged";
    QuoteOverLines "OWA-QUOTE-LINES" "quoted value goes on in the next line, check for a missing quote";
    Semicolon "OWA-SEMICOLON" "semicolon outside quotes, read as the end of the statement";
    NameInvalid "OWA-NAME-INVALID" "name has a character other than letters, digits and _";
    PackageOther "OWA-PACKAGE-OTHER" "sections of another package, not judged";
    TooManySections "OWA-TOO-MANY-SECTIONS" "more sections than the capacity, the rest was not judged";
    SectionUnknown "OWA-SECTION-UNKNOWN" "unknown kind of section, not judged";
    SectionRepeated "OWA-SECTION-REPEATED" "an earlier section has the same name";
    OptionRepeated "OWA-OPTION-REPEATED" "option is set again, the last value was judged";
    OptionListMixed "OWA-OPTION-LIST-MIXED" "option and list are used for the same name";
    OptionIgnored "OWA-OPTION-IGNORED" "option has no effect: unknown, no longer supported or other letter case";
    ListUnexpected "OWA-LIST-UNEXPECTED" "list for an option that takes one value";
    ValueEmpty "OWA-VALUE-EMPTY" "empty value, its meaning is not certain";
    ValueUnclear "OWA-VALUE-UNCLEAR" "value cannot be judged";
    BoolUnclear "OWA-BOOL-UNCLEAR" "neither a known yes nor a known no";

    WifiOpen "OWA-WIFI-OPEN" "no encryption, also the default if encryption is missing";
    WifiEncryptionUnclear "OWA-WIFI-ENCRYPTION-UNCLEAR" "encryption is not recognised in full, the network may be open";
    WifiWep "OWA-WIFI-WEP" "WEP gives no protection";
    WifiWpa1 "OWA-WIFI-WPA1" "WPA1 is allowed";
    WifiTkip "OWA-WIFI-TKIP" "the obsolete cipher TKIP is allowed";
    WifiNoPassword "OWA-WIFI-OWE" "encrypted, but anybody may join";
    WifiTransition "OWA-WIFI-WPA2-ALLOWED" "WPA3 with WPA2 allowed for older clients";
    WifiFrameProtectionOff "OWA-WIFI-PMF-OFF" "management frames are not protected";
    WifiFrameProtectionLow "OWA-WIFI-PMF-CONFLICT" "frame protection is set lower than this encryption requires";
    WifiKeyMissing "OWA-WIFI-KEY-MISSING" "no key here to judge";
    WifiKeyInvalid "OWA-WIFI-KEY-INVALID" "key does not have 8 to 63 characters or 64 hexadecimal digits";
    WifiKeyShort "OWA-WIFI-KEY-SHORT" "key is short";
    WifiKeyExample "OWA-WIFI-KEY-EXAMPLE" "key is a well-known value, one repeated character or the network name";
    WpsPushbutton "OWA-WPS-BUTTON" "WPS push button is on";
    WpsPin "OWA-WPS-PIN" "WPS with a PIN is set up";
    WifiNoIsolation "OWA-WIFI-ISOLATE-OFF" "clients of an open or guest network can reach each other";

    SectionSkipped "OWA-FW-SECTION-SKIPPED" "firewall4 skips the section because of this option";
    DefaultsMissing "OWA-FW-DEFAULTS-MISSING" "no defaults section, firewall4 then uses drop for all policies";
    DefaultsInvalid "OWA-FW-DEFAULTS-INVALID" "firewall4 ends with an error because of this option and loads no rules";
    DefaultsIgnored "OWA-FW-DEFAULTS-IGNORED" "only the first defaults section counts";
    DefaultsInputAccept "OWA-FW-DEFAULT-INPUT" "interfaces without a zone can reach the router";
    DefaultsForwardAccept "OWA-FW-DEFAULT-FORWARD" "traffic between all zones is forwarded";
    ZoneRepeated "OWA-FW-ZONE-REPEATED" "zone name is used before, firewall4 ignores this zone";
    ZoneUnclear "OWA-FW-ZONE-UNCLEAR" "not known whether this zone is outside";
    TooManyZones "OWA-FW-TOO-MANY-ZONES" "more than 16 zones, the rest was not judged";
    OutsideZoneMissing "OWA-FW-OUTSIDE-MISSING" "no zone for the outside networks, access from outside was not judged";
    OutsideNetworkMissing "OWA-FW-NETWORK-NO-ZONE" "an outside network is in no zone, the defaults apply to it";
    OutsideInputAccept "OWA-FW-INPUT-ACCEPT" "everything on the router is reachable from outside";
    OutsideForwardAccept "OWA-FW-FORWARD-ACCEPT" "traffic between the networks of the outside zone is forwarded";
    OutsideOutputAccept "OWA-FW-OUTPUT-ACCEPT" "the router may connect to any address outside, as shipped";
    OutsideOneFamily "OWA-FW-ONE-FAMILY" "zone covers one IP version, the defaults apply to the other";
    OutsideForwarding "OWA-FW-FORWARDING" "everything from outside is forwarded to another zone";
    RuleOpensAll "OWA-FW-RULE-ALL" "rule opens all ports of the router to the outside";
    RuleOpensManagement "OWA-FW-RULE-MANAGEMENT" "rule opens a management port to the outside";
    RuleOpensPort "OWA-FW-RULE-PORT" "rule opens a port of the router to the outside";
    RuleOpensInside "OWA-FW-RULE-INSIDE" "rule forwards all ports from outside to another zone";
    RuleForwards "OWA-FW-RULE-FORWARD" "rule forwards a port from outside to another zone";
    RuleWithoutTarget "OWA-FW-RULE-NO-TARGET" "rule has no target and no effect";
    RuleWithoutSource "OWA-FW-RULE-NO-SOURCE" "blocking rule without src is about what the router sends, not about what arrives";
    RuleWithoutEffect "OWA-FW-RULE-NO-EFFECT" "an earlier rule decides about the same traffic";
    RuleBlocksOneFamily "OWA-FW-RULE-ONE-FAMILY" "rule blocks one IP version, the other one stays open";
    RedirectToManagement "OWA-FW-REDIRECT-MANAGEMENT" "redirect from outside to a management port";
    RedirectAllPorts "OWA-FW-REDIRECT-ALL" "redirect without a port sends everything to one place";
    RedirectPort "OWA-FW-REDIRECT-PORT" "redirect from outside";
    IncludeNotJudged "OWA-FW-INCLUDE" "included file was not judged";

    SshRootPassword "OWA-SSH-ROOT-PASSWORD" "root can log in with a password";
    SshPassword "OWA-SSH-PASSWORD" "users other than root can log in with a password";
    SshListensEverywhere "OWA-SSH-ALL-INTERFACES" "SSH listens on all interfaces";
    SshListensOutside "OWA-SSH-OUTSIDE" "SSH listens on an outside network";
    SshGatewayPorts "OWA-SSH-GATEWAY-PORTS" "other hosts can use forwarded ports";
    PortNotInPolicy "OWA-PORT-NOT-LISTED" "port is missing in the management ports of the policy";

    HttpOnly "OWA-HTTP-ONLY" "web interface without HTTPS";
    HttpNoRedirect "OWA-HTTP-NO-REDIRECT" "HTTP is not redirected to HTTPS";
    HttpNoCertificate "OWA-HTTP-NO-CERT" "HTTPS without a certificate or key option";
    HttpNoListener "OWA-HTTP-NO-LISTENER" "no address to listen on";
    HttpListensEverywhere "OWA-HTTP-ALL-ADDRESSES" "web server listens on all addresses";
    HttpPrivateFilterOff "OWA-HTTP-RFC1918-OFF" "requests from private to public addresses are not refused";
    HttpCgi "OWA-HTTP-CGI" "CGI programs are reachable";
    HttpUbus "OWA-HTTP-UBUS" "ubus is reachable over HTTP";
    HttpUbusCors "OWA-HTTP-UBUS-CORS" "web pages of other origins may use ubus";
    HttpUbusNoAuth "OWA-HTTP-UBUS-NO-AUTH" "ubus over HTTP does not check the session";

    DnsRebindOff "OWA-DNS-REBIND-OFF" "protection against DNS rebinding is off";
    DnsNotOnlyLocal "OWA-DNS-NOT-LOCAL" "DNS answers hosts outside the local networks";
    DhcpOutside "OWA-DHCP-OUTSIDE" "DHCP is not switched off for an outside network";

    LoginEmptyPassword "OWA-LOGIN-EMPTY" "login accepts any password";
    LoginPlainPassword "OWA-LOGIN-PLAIN" "password is not a hash with a known prefix";
    LoginWeakHash "OWA-LOGIN-WEAK-HASH" "password hash is MD5";
    LoginFullAccess "OWA-LOGIN-FULL-ACCESS" "a user other than root may change everything";
}

impl FindingKind {
    /// Whether the firewall decides who can use the service that this finding is
    /// about. The two files are not compared: audit `/etc/config/firewall` as
    /// well.
    #[must_use]
    pub const fn depends_on_firewall(self) -> bool {
        matches!(
            self,
            Self::SshRootPassword
                | Self::SshPassword
                | Self::SshListensEverywhere
                | Self::SshListensOutside
                | Self::SshGatewayPorts
                | Self::HttpOnly
                | Self::HttpNoRedirect
                | Self::HttpListensEverywhere
                | Self::HttpCgi
                | Self::HttpUbus
                | Self::HttpUbusNoAuth
                | Self::DnsNotOnlyLocal
                | Self::LoginEmptyPassword
        )
    }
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
    /// How serious it is, or would be if the section were active.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The option it is about: a name from this crate's tables, never text from
    /// the input.
    pub option: Option<&'static str>,
    /// Line, counted from 1. For a missing option the line of its section.
    /// `None` for findings about the whole file.
    pub line: Option<u32>,
    /// Another line involved, for example the earlier rule.
    pub related: Option<u32>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
    /// The section is switched off, so this applies only after it is switched
    /// on. Always `false` for findings about the syntax and about option names.
    pub inactive: bool,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            option: None,
            line: None,
            related: None,
            count: 1,
            inactive: false,
        }
    }

    pub(crate) const fn at(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    pub(crate) const fn option(mut self, option: &'static str) -> Self {
        self.option = Some(option);
        self
    }

    pub(crate) const fn related(mut self, line: Option<u32>) -> Self {
        self.related = line;
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] OWA-OPTION-REPEATED: line 7, input: option is set
    /// again, the last value was judged`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        match (self.line, self.option) {
            (Some(line), Some(option)) => write!(f, "line {line}, {option}: ")?,
            (Some(line), None) => write!(f, "line {line}: ")?,
            (None, Some(option)) => write!(f, "{option}: ")?,
            (None, None) => {}
        }
        f.write_str(self.kind.message())?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        if self.kind.depends_on_firewall() {
            f.write_str(" (from outside only if the firewall allows it)")?;
        }
        if self.inactive {
            f.write_str(" (section is switched off)")?;
        }
        Ok(())
    }
}

/// Receiver of findings.
pub(crate) trait Report {
    fn add(&mut self, finding: Finding);
}

/// For reading a part again without the findings of the first time.
pub(crate) struct Silent;

impl Report for Silent {
    fn add(&mut self, _: Finding) {}
}

/// Marks what passes through as belonging to a section that is switched off.
pub(crate) struct Marked<'r> {
    pub(crate) report: &'r mut dyn Report,
    pub(crate) inactive: bool,
}

impl Report for Marked<'_> {
    fn add(&mut self, mut finding: Finding) {
        finding.inactive |= self.inactive;
        self.report.add(finding);
    }
}

/// First line and number of places of something that is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    line: u32,
    count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self { line: 0, count: 0 };

    pub(crate) fn add(&mut self, line: u32) {
        if self.count == 0 {
            self.line = line;
        }
        self.count = self.count.saturating_add(1);
    }

    pub(crate) const fn is_none(self) -> bool {
        self.count == 0
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if self.count > 0 {
            report.add(Finding::new(severity, kind).at(self.line).counted(self.count));
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence the highest severities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
    highest_inactive: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
            highest_inactive: None,
        }
    }

    /// The stored findings: first those about the syntax, then those about the
    /// settings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind, active or not. `None` if none is
    /// stored but some were dropped, so that it is not known.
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

    /// `true` if nothing was found, stored or dropped. See the README for what
    /// is not checked.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity of what is in effect, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }

    /// The highest severity of sections that are switched off, including dropped
    /// findings.
    #[must_use]
    pub const fn highest_inactive_severity(&self) -> Option<Severity> {
        self.highest_inactive
    }
}

impl<const N: usize> Report for Findings<N> {
    fn add(&mut self, finding: Finding) {
        let highest = if finding.inactive {
            &mut self.highest_inactive
        } else {
            &mut self.highest
        };
        *highest = (*highest).max(Some(finding.severity));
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
        let finding = Finding::new(Severity::Medium, FindingKind::RuleWithoutEffect).at(12);
        assert_eq!(
            finding.option("target").related(Some(7)).to_string(),
            "[medium] OWA-FW-RULE-NO-EFFECT: line 12, target: \
             an earlier rule decides about the same traffic (see line 7)"
        );
        assert_eq!(
            Finding::new(Severity::High, FindingKind::FileMissing).to_string(),
            "[high] OWA-FILE-MISSING: the file does not exist, nothing was judged"
        );
        let mut finding = Finding::new(Severity::Low, FindingKind::SshListensEverywhere);
        finding.inactive = true;
        assert_eq!(
            finding.at(1).counted(2).to_string(),
            "[low] OWA-SSH-ALL-INTERFACES: line 1: SSH listens on all interfaces (2 places) \
             (from outside only if the firewall allows it) (section is switched off)"
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("OWA-"), "{code}");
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
        assert!(findings.is_empty());
        assert_eq!(findings.contains(FindingKind::WifiOpen), Some(false));
        findings.add(Finding::new(Severity::Low, FindingKind::WpsPushbutton));
        Marked {
            report: &mut findings,
            inactive: true,
        }
        .add(Finding::new(Severity::High, FindingKind::WifiOpen));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.highest_severity(), Some(Severity::Low));
        assert_eq!(findings.highest_inactive_severity(), Some(Severity::High));
        assert_eq!(findings.contains(FindingKind::WpsPushbutton), Some(true));
        assert_eq!(findings.contains(FindingKind::WifiOpen), None);
        assert!(!Findings::<0>::new().items.iter().any(Option::is_some));
    }

    #[test]
    fn tally() {
        let mut tally = Tally::NONE;
        let mut findings = Findings::<2>::new();
        tally.report(Severity::Low, FindingKind::Semicolon, &mut findings);
        assert!(tally.is_none() && findings.is_empty());
        tally.add(4);
        tally.add(9);
        tally.report(Severity::Low, FindingKind::Semicolon, &mut findings);
        let finding = findings.iter().next().copied();
        assert_eq!(
            finding,
            Some(
                Finding::new(Severity::Low, FindingKind::Semicolon)
                    .at(4)
                    .counted(2)
            )
        );
    }
}
