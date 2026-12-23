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
    /// Programs can open ports to devices that are not their own, or the text was
    /// not judged.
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
        /// What was found, and what to do. No variant carries text from the input.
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
    Utf16 "UPD-UTF16" "text is UTF-16 and was not judged; save it as UTF-8";
    MisleadingCharacter "UPD-CHARACTER" "invisible or control character; delete the line and type it again";
    LineLong "UPD-LINE-LONG" "line has more than 1023 bytes, its rest is read as a line of its own; shorten it";
    LineInvalid "UPD-LINE-INVALID" "line is neither a setting nor a rule, the service may not start; correct or delete it";
    OptionUnknown "UPD-OPTION-UNKNOWN" "name is not known, the service may not start or leaves the line out; correct the name, letter case counts";
    OptionNew "UPD-OPTION-NEW" "setting does not exist in this version, the service may not start or leaves the line out; delete it or update";
    OptionFirewall "UPD-OPTION-FIREWALL" "setting is for another firewall, the service may not start or leaves the line out; delete it";
    OptionBuild "UPD-OPTION-BUILD" "setting exists only if the program was built with it; check that the service starts";
    ValueInvalid "UPD-VALUE-INVALID" "value is not one that the program knows, so something else counts; correct it, a comment needs a line of its own";
    ValueRepeated "UPD-VALUE-REPEATED" "setting has two values, and only one counts; keep one line";
    VersionUnknown "UPD-VERSION-UNKNOWN" "version is not stated, so the text was judged like for an old one; state the version";

    VersionUpnp "UPD-VERSION-UPNP" "version has known weaknesses in UPnP; update, unless your distribution has corrected it";
    VersionPcp "UPD-VERSION-PCP" "version has a known weakness in PCP; update, unless your distribution has corrected it";
    NothingEnabled "UPD-NOTHING-ENABLED" "UPnP, NAT-PMP and PCP are off and the service ends; do not start it, or remove it";
    ProtocolsBoth "UPD-PROTOCOLS-BOTH" "both UPnP and NAT-PMP with PCP are on; switch off what no program needs";
    SecureModeOff "UPD-SECURE-MODE-OFF" "programs can open ports for other devices over UPnP; set secure_mode=yes";
    ThirdParty "UPD-THIRD-PARTY" "programs can open ports for other devices over PCP, and the sender is not checked; delete the line";
    Ipv6NoRules "UPD-IPV6-NO-RULES" "the rules do not hold for IPv6, each program can open ports for its own device; if none needs this, set ipv6_disable=yes";

    InterfaceMissing "UPD-INTERFACE-MISSING" "interface is not in the text, so inside and outside were not compared; name it here, not on the command line";
    SameInterface "UPD-SAME-INTERFACE" "interface is both inside and outside, so the internet can ask for ports; name the inner interface only";
    ListenPublic "UPD-LISTEN-PUBLIC" "service listens on a public address, or does not start; name the inner interface";
    ListenWide "UPD-LISTEN-WIDE" "mask takes public addresses for devices at home; use the mask of the inner network";
    ListenAddress "UPD-LISTEN-ADDRESS" "with an address, the web port is open on every interface and only the sender is compared, and a build with IPv6 may not start; write the name of the interface";
    ListenSeveral "UPD-LISTEN-SEVERAL" "with several entries, the web port is open on every interface and only the sender is compared; refuse it from outside in the firewall";
    ListenInvalid "UPD-LISTEN-INVALID" "interface, address or mask cannot be read, the service may not start; correct it";

    ExtIpInvalid "UPD-EXT-IP-INVALID" "outer address is not an IPv4 address, the service may not start; correct or delete it";
    ExtIpPrivate "UPD-EXT-IP-PRIVATE" "outer address is not public, the service may not start; delete the line";
    ExtIpStun "UPD-EXT-IP-STUN" "a fixed outer address and STUN exclude each other, the service does not start; delete one of them";
    StunHostMissing "UPD-STUN-HOST-MISSING" "STUN has no server, the service does not start; name one or switch STUN off";
    Stun "UPD-STUN" "a server on the internet is asked for the outer address and sees this router; choose one that you trust, or switch STUN off";
    PrivateOuter "UPD-PRIVATE-OUTER" "ports are opened although the outer address is private, another router stands before this one; check that router, too";

    LifetimeOrder "UPD-LIFETIME-ORDER" "min_lifetime is not below max_lifetime, the service may not start; correct both";
    CleanOff "UPD-CLEAN-OFF" "ports that no program uses any more can stay open; set clean_ruleset_interval=600";
    PathTemporary "UPD-PATH-TEMPORARY" "path is in a directory where every local program can write; use a directory of the service";
    PathRelative "UPD-PATH-RELATIVE" "path does not begin with a slash and depends on how the service starts; write the full path";
    UuidExample "UPD-UUID-EXAMPLE" "device number is the one that every example has; create one with uuidgen";
    UuidForm "UPD-UUID-FORM" "device number does not have the form of a UUID; create one with uuidgen";
    DeviceData "UPD-DEVICE-DATA" "every device at home can read these details of the router; delete what nobody needs";
    UrlCredentials "UPD-URL-CREDENTIALS" "address contains a user name or password that every device at home can read; delete it and change the password";

    RulesNone "UPD-RULES-NONE" "no rules, so every request for a port is accepted; add rules and a last one that denies everything";
    RulesOpenEnd "UPD-RULES-OPEN-END" "requests that fit no rule are accepted; end with deny 0-65535 0.0.0.0/0 0-65535";
    RulesTooMany "UPD-RULES-TOO-MANY" "more rules than this crate keeps, the rest was not judged; use fewer";
    RulesTooComplex "UPD-RULES-TOO-COMPLEX" "rules cut each other too often to compare all of them; use fewer and simpler ones";
    AllowEverything "UPD-ALLOW-EVERYTHING" "together with the rules before it, this rule allows every port to every device at home; allow only what is needed";
    AllowOuterLow "UPD-ALLOW-OUTER-LOW" "programs can open outer ports below 1024, where well-known services are expected; begin at 1024";
    AllowInnerLow "UPD-ALLOW-INNER-LOW" "programs can lead the internet to inner ports below 1024, such as remote login, web pages and file shares; begin at 1024";
    AllowInnerAdmin "UPD-ALLOW-INNER-ADMIN" "allowed inner ports include usual ones for remote control and administration, 3389, 5900, 8080 or 8443; deny them before if no program needs them";
    AllowWide "UPD-ALLOW-WIDE" "rule allows addresses outside the home network; use the address and mask of the home network";
    AllowOther "UPD-ALLOW-OTHER" "rule allows only addresses that are not at home; delete or correct it";
    RuleNoEffect "UPD-RULE-NO-EFFECT" "rules before this one decide everything it could; delete or move it";
    DenyNoEffect "UPD-DENY-NO-EFFECT" "rule denies nothing, a rule before it already allows this; move it to the front";
    DenyPartly "UPD-DENY-PARTLY" "a rule before this one already allows a part of what it denies; move it to the front";
    RuleUnreadable "UPD-RULE-UNREADABLE" "rule cannot be read, the service may not start or leaves it out; correct or delete it";
    RuleMaskMissing "UPD-RULE-MASK-MISSING" "without a mask, the rule is for this one address and not for a network; add the mask, such as /24, or /0 for all";
    RuleMaskOdd "UPD-RULE-MASK-ODD" "mask has holes, so the rule is for scattered addresses; use a mask such as /24";
    RuleHostBits "UPD-RULE-HOST-BITS" "address is that of a device, but the mask makes the rule hold for its whole network; write /32 or the address of the network";
    RuleOctal "UPD-RULE-OCTAL" "a number in the address begins with 0 and is read as octal; delete the zeros";
    RuleText "UPD-RULE-TEXT" "text behind a rule protects nothing, the asking program chooses it and versions before 2.3.10 ignore it; delete the text";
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
    /// Another line involved.
    pub related: Option<u32>,
    /// Number of lines, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            setting: None,
            line: None,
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

    pub(crate) const fn related(mut self, line: Option<u32>) -> Self {
        self.related = line;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[high] UPD-SECURE-MODE-OFF: line 4: secure_mode: programs can…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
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
        self.first = Some(self.first.map_or(line, |first| first.min(line)));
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

    /// The stored findings: first those about single lines, then the settings, then
    /// what the rules do together.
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
        let mut finding = Finding::new(Severity::Low, FindingKind::PathRelative)
            .at(Some(4))
            .setting("lease_file");
        assert_eq!(
            finding.to_string(),
            "[low] UPD-PATH-RELATIVE: line 4: lease_file: path does not begin with a slash \
             and depends on how the service starts; write the full path"
        );
        finding = finding.related(Some(2));
        finding.count = 3;
        assert!(finding.to_string().ends_with("full path (see line 2) (3 times)"));
    }

    #[test]
    fn tallies() {
        let mut findings = Findings::<2>::new();
        let mut tally = Tally::NONE;
        tally.report(Severity::Low, FindingKind::LineLong, &mut findings);
        assert!(findings.is_empty());
        tally.add(5);
        tally.add(3);
        tally.report(Severity::Low, FindingKind::LineLong, &mut findings);
        let found = findings.iter().next().map(|finding| (finding.line, finding.count));
        assert_eq!(found, Some((Some(3), 2)));
    }

    #[test]
    fn full_list() {
        let mut findings = Findings::<1>::new();
        findings.add(Finding::new(Severity::Info, FindingKind::Stun));
        assert_eq!(findings.contains(FindingKind::ThirdParty), Some(false));
        findings.add(Finding::new(Severity::High, FindingKind::ThirdParty));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::Stun), Some(true));
        assert_eq!(findings.contains(FindingKind::ThirdParty), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));
    }

    #[test]
    fn codes_are_unique_and_messages_say_what_to_do() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            assert!(kind.code().starts_with("UPD-"));
            assert!(kind.message().contains("; "), "{}", kind.code());
            assert!(FindingKind::ALL
                .iter()
                .skip(index + 1)
                .all(|other| other.code() != kind.code()));
        }
    }
}
