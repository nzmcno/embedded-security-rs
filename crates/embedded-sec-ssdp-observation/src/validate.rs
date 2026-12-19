//! Validation of parsed SSDP messages against UDA 2.0 clause 1 (paraphrased)
//! and an explicit caller policy.

use core::fmt;

use crate::fields::{
    classify_ipv4, is_multicast_host, is_uuid_text, parse_decimal_u32, parse_location,
    parse_max_age, parse_nts, parse_usn, server_has_upnp_token, Nts, UrlHost,
};
use crate::message::{KnownHeader as K, Method, MessageKind, SsdpMessage, StartLine};

/// Largest `BOOTID.UPNP.ORG` / `NEXTBOOTID.UPNP.ORG` value (31-bit).
pub const MAX_BOOT_ID: u32 = 0x7FFF_FFFF;
/// Largest non-reserved `CONFIGID.UPNP.ORG` value (2^24 - 1). UDA 2.0
/// §1.2.2 (paraphrased): devices assign 0..=16777215; higher 31-bit values
/// are reserved for future assignment by the technical committee.
pub const MAX_CONFIG_ID: u32 = 0x00FF_FFFF;

/// Severity of a finding. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational; often benign.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Request method is neither `NOTIFY` nor `M-SEARCH`.
    NonStandardMethod,
    /// Request target is not `*`.
    RequestTargetNotAsterisk,
    /// Version is not exactly `HTTP/1.1`.
    VersionNotHttp11,
    /// Response status is not 200.
    ResponseStatusNot200(u16),
    /// A header mandatory for this message type is absent.
    MissingHeader(K),
    /// A known header appears more than once (ambiguous; first is used).
    DuplicateHeader(K),
    /// `NTS` is not `ssdp:alive`, `ssdp:byebye` or `ssdp:update`.
    UnknownNts,
    /// `MAN` is not exactly `"ssdp:discover"` (with quotes).
    ManInvalid,
    /// `MX` is not a decimal number.
    MxInvalid,
    /// `MX` is outside the policy range (default 1..=5).
    MxOutOfRange(u32),
    /// `CACHE-CONTROL` has no parsable `max-age`.
    CacheControlInvalid,
    /// `max-age` outside the policy range.
    MaxAgeOutOfPolicy(u32),
    /// `LOCATION` is not an absolute http/https URL (or has userinfo, bad port).
    LocationInvalid,
    /// `LOCATION` longer than the policy maximum.
    LocationTooLong(usize),
    /// `LOCATION` host is an IPv4 literal outside private, loopback and
    /// link-local ranges (policy-controlled).
    LocationNonPrivate,
    /// `LOCATION` host is a name, so its address cannot be checked here.
    LocationHostname,
    /// `LOCATION` host is an IPv6 literal; range not checked.
    LocationIpv6NotChecked,
    /// `USN` does not start with `uuid:` or has an empty part.
    UsnMalformed,
    /// `USN` UUID is not in RFC 4122 text form.
    UsnUuidNonStandard,
    /// `USN` does not correspond to `NT` (NOTIFY) or `ST` (response).
    UsnTypeMismatch,
    /// `BOOTID.UPNP.ORG` or `NEXTBOOTID.UPNP.ORG` is not a 31-bit number.
    BootIdInvalid,
    /// `CONFIGID.UPNP.ORG` is not a number in 0..=[`MAX_CONFIG_ID`].
    ConfigIdInvalid,
    /// `SERVER` lacks a `UPnP/x.y` product token.
    ServerMissingUpnpToken,
    /// `HOST` of a NOTIFY is not the SSDP multicast address.
    HostNotMulticast,
    /// The header section did not end with an empty line.
    Unterminated,
    /// Octets follow the header section (SSDP has no body).
    BodyPresent(usize),
}

impl FindingKind {
    /// Default severity.
    pub fn severity(&self) -> Severity {
        match self {
            Self::NonStandardMethod
            | Self::ResponseStatusNot200(_)
            | Self::MaxAgeOutOfPolicy(_)
            | Self::LocationHostname
            | Self::LocationIpv6NotChecked
            | Self::UsnUuidNonStandard
            | Self::ServerMissingUpnpToken
            | Self::HostNotMulticast
            | Self::Unterminated => Severity::Info,
            Self::RequestTargetNotAsterisk
            | Self::VersionNotHttp11
            | Self::MissingHeader(_)
            | Self::UnknownNts
            | Self::ManInvalid
            | Self::MxInvalid
            | Self::MxOutOfRange(_)
            | Self::CacheControlInvalid
            | Self::UsnMalformed
            | Self::UsnTypeMismatch
            | Self::BootIdInvalid
            | Self::ConfigIdInvalid
            | Self::BodyPresent(_) => Severity::Low,
            Self::DuplicateHeader(_)
            | Self::LocationInvalid
            | Self::LocationTooLong(_)
            | Self::LocationNonPrivate => Severity::Medium,
        }
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NonStandardMethod => "SSDP-NONSTANDARD-METHOD",
            Self::RequestTargetNotAsterisk => "SSDP-TARGET-NOT-ASTERISK",
            Self::VersionNotHttp11 => "SSDP-VERSION-NOT-HTTP11",
            Self::ResponseStatusNot200(_) => "SSDP-STATUS-NOT-200",
            Self::MissingHeader(_) => "SSDP-MISSING-HEADER",
            Self::DuplicateHeader(_) => "SSDP-DUPLICATE-HEADER",
            Self::UnknownNts => "SSDP-UNKNOWN-NTS",
            Self::ManInvalid => "SSDP-MAN-INVALID",
            Self::MxInvalid => "SSDP-MX-INVALID",
            Self::MxOutOfRange(_) => "SSDP-MX-OUT-OF-RANGE",
            Self::CacheControlInvalid => "SSDP-CACHE-CONTROL-INVALID",
            Self::MaxAgeOutOfPolicy(_) => "SSDP-MAX-AGE-OUT-OF-POLICY",
            Self::LocationInvalid => "SSDP-LOCATION-INVALID",
            Self::LocationTooLong(_) => "SSDP-LOCATION-TOO-LONG",
            Self::LocationNonPrivate => "SSDP-LOCATION-NON-PRIVATE",
            Self::LocationHostname => "SSDP-LOCATION-HOSTNAME",
            Self::LocationIpv6NotChecked => "SSDP-LOCATION-IPV6-NOT-CHECKED",
            Self::UsnMalformed => "SSDP-USN-MALFORMED",
            Self::UsnUuidNonStandard => "SSDP-USN-UUID-NONSTANDARD",
            Self::UsnTypeMismatch => "SSDP-USN-TYPE-MISMATCH",
            Self::BootIdInvalid => "SSDP-BOOTID-INVALID",
            Self::ConfigIdInvalid => "SSDP-CONFIGID-INVALID",
            Self::ServerMissingUpnpToken => "SSDP-SERVER-NO-UPNP-TOKEN",
            Self::HostNotMulticast => "SSDP-HOST-NOT-MULTICAST",
            Self::Unterminated => "SSDP-UNTERMINATED",
            Self::BodyPresent(_) => "SSDP-BODY-PRESENT",
        }
    }
}

/// A finding. Carries no header values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    /// Creates a finding.
    pub const fn new(kind: FindingKind) -> Self {
        Self { kind }
    }

    /// Shortcut for `self.kind.severity()`.
    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.code())?;
        match self.kind {
            FindingKind::MissingHeader(h) | FindingKind::DuplicateHeader(h) => {
                write!(f, " ({})", h.name())
            }
            FindingKind::ResponseStatusNot200(v) => write!(f, " ({v})"),
            FindingKind::MxOutOfRange(v) | FindingKind::MaxAgeOutOfPolicy(v) => write!(f, " ({v})"),
            FindingKind::LocationTooLong(v) | FindingKind::BodyPresent(v) => write!(f, " ({v})"),
            _ => Ok(()),
        }
    }
}

/// Caller policy for [`validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SsdpPolicy {
    /// Smallest acceptable `max-age` in seconds. Default 1800 (UDA asks
    /// advertisements to use at least 1800 s).
    pub min_max_age_s: u32,
    /// Largest acceptable `max-age`. Default 86 400.
    pub max_max_age_s: u32,
    /// Longest acceptable `LOCATION`. Default 256.
    pub max_location_len: usize,
    /// Report `LocationNonPrivate`. Default `true`.
    pub flag_non_private_location: bool,
    /// Require `BOOTID.UPNP.ORG`/`CONFIGID.UPNP.ORG` on alive, byebye and
    /// search responses (UDA 1.1 and later). Default `false` because many
    /// UDA 1.0 devices omit them.
    pub require_uda11_headers: bool,
    /// Require `CPFN.UPNP.ORG` in multicast `M-SEARCH` (UDA 2.0 §1.3.2).
    /// Default `false` because UDA 1.0/1.1 control points never send it.
    pub require_uda20_cpfn: bool,
    /// Smallest acceptable `MX`. Default 1.
    pub mx_min: u32,
    /// Largest acceptable `MX`. Default 5.
    pub mx_max: u32,
}

impl SsdpPolicy {
    /// Defaults as documented on each field.
    pub const fn new() -> Self {
        Self {
            min_max_age_s: 1800,
            max_max_age_s: 86_400,
            max_location_len: 256,
            flag_non_private_location: true,
            require_uda11_headers: false,
            require_uda20_cpfn: false,
            mx_min: 1,
            mx_max: 5,
        }
    }

    /// Sets the `max-age` range.
    pub const fn with_max_age_range(self, min_max_age_s: u32, max_max_age_s: u32) -> Self {
        Self {
            min_max_age_s,
            max_max_age_s,
            ..self
        }
    }

    /// Sets the `LOCATION` length limit.
    pub const fn with_max_location_len(self, max_location_len: usize) -> Self {
        Self {
            max_location_len,
            ..self
        }
    }

    /// Enables or disables `LocationNonPrivate`.
    pub const fn with_flag_non_private_location(self, flag_non_private_location: bool) -> Self {
        Self {
            flag_non_private_location,
            ..self
        }
    }

    /// Enables or disables UDA 1.1 header requirements.
    pub const fn with_require_uda11_headers(self, require_uda11_headers: bool) -> Self {
        Self {
            require_uda11_headers,
            ..self
        }
    }

    /// Enables or disables the UDA 2.0 `CPFN.UPNP.ORG` requirement for
    /// multicast `M-SEARCH`.
    pub const fn with_require_uda20_cpfn(self, require_uda20_cpfn: bool) -> Self {
        Self {
            require_uda20_cpfn,
            ..self
        }
    }

    /// Sets the `MX` range.
    pub const fn with_mx_range(self, mx_min: u32, mx_max: u32) -> Self {
        Self {
            mx_min,
            mx_max,
            ..self
        }
    }
}

impl Default for SsdpPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary of one [`validate`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// Number of findings emitted (saturating).
    pub findings: u16,
    /// Highest severity emitted.
    pub highest: Option<Severity>,
    /// Interpreted `NTS` for NOTIFY messages.
    pub nts: Option<Nts>,
}

struct Emitter<'s> {
    sink: &'s mut dyn FnMut(Finding),
    report: Report,
}

impl Emitter<'_> {
    fn emit(&mut self, kind: FindingKind) {
        self.report.findings = self.report.findings.saturating_add(1);
        let s = kind.severity();
        self.report.highest = Some(self.report.highest.map_or(s, |h| h.max(s)));
        (self.sink)(Finding::new(kind));
    }
}

const ALIVE: &[K] = &[K::Host, K::CacheControl, K::Location, K::Nt, K::Nts, K::Server, K::Usn];
const BYEBYE: &[K] = &[K::Host, K::Nt, K::Nts, K::Usn];
const UPDATE: &[K] = &[
    K::Host,
    K::Location,
    K::Nt,
    K::Nts,
    K::Usn,
    K::BootId,
    K::ConfigId,
    K::NextBootId,
];
const NOTIFY_OTHER: &[K] = &[K::Host, K::Nt, K::Nts, K::Usn];
const MSEARCH: &[K] = &[K::Host, K::Man, K::St];
const RESPONSE: &[K] = &[K::CacheControl, K::Ext, K::Location, K::Server, K::St, K::Usn];
const UDA11: &[K] = &[K::BootId, K::ConfigId];
const NONE: &[K] = &[];

/// Validates a parsed message and reports findings to `on_finding`.
///
/// Mandatory headers per type (UDA 2.0 clause 1, paraphrased):
/// alive: HOST, CACHE-CONTROL, LOCATION, NT, NTS, SERVER, USN;
/// byebye: HOST, NT, NTS, USN; update: HOST, LOCATION, NT, NTS, USN,
/// BOOTID, CONFIGID, NEXTBOOTID; M-SEARCH: HOST, MAN, ST and, when sent to
/// the multicast address, MX (and, with `require_uda20_cpfn`,
/// CPFN.UPNP.ORG); 200 response: CACHE-CONTROL, EXT, LOCATION,
/// SERVER, ST, USN. With `require_uda11_headers`, alive, byebye and
/// responses also need BOOTID and CONFIGID.
pub fn validate<const H: usize, F: FnMut(Finding)>(
    msg: &SsdpMessage<'_, H>,
    policy: &SsdpPolicy,
    mut on_finding: F,
) -> Report {
    let mut em = Emitter {
        sink: &mut on_finding,
        report: Report::default(),
    };
    check_start_line(msg, &mut em);
    if !msg.is_terminated() {
        em.emit(FindingKind::Unterminated);
    }
    if msg.body_len() > 0 {
        em.emit(FindingKind::BodyPresent(msg.body_len()));
    }
    for h in K::ALL {
        if msg.count(h) > 1 {
            em.emit(FindingKind::DuplicateHeader(h));
        }
    }

    let kind = msg.kind();
    let nts = match kind {
        MessageKind::Notify => Some(msg.get(K::Nts).map_or(Nts::Other, parse_nts)),
        _ => None,
    };
    em.report.nts = nts;

    let (required, uda11): (&[K], bool) = match (kind, nts) {
        (MessageKind::Notify, Some(Nts::Alive)) => (ALIVE, true),
        (MessageKind::Notify, Some(Nts::ByeBye)) => (BYEBYE, true),
        (MessageKind::Notify, Some(Nts::Update)) => (UPDATE, false),
        (MessageKind::Notify, _) => (NOTIFY_OTHER, false),
        (MessageKind::MSearch, _) => (MSEARCH, false),
        (MessageKind::Response { status: 200 }, _) => (RESPONSE, true),
        _ => (NONE, false),
    };
    for &h in required {
        if msg.get(h).is_none() {
            em.emit(FindingKind::MissingHeader(h));
        }
    }
    if uda11 && policy.require_uda11_headers {
        for &h in UDA11 {
            if msg.get(h).is_none() {
                em.emit(FindingKind::MissingHeader(h));
            }
        }
    }

    match kind {
        MessageKind::Notify => {
            if nts == Some(Nts::Other) && msg.get(K::Nts).is_some() {
                em.emit(FindingKind::UnknownNts);
            }
            if let Some(host) = msg.get(K::Host) {
                if !is_multicast_host(host) {
                    em.emit(FindingKind::HostNotMulticast);
                }
            }
            check_usn(msg, msg.get(K::Nt), &mut em);
            if matches!(nts, Some(Nts::Alive) | Some(Nts::Update)) {
                check_location(msg, policy, &mut em);
            }
            if nts == Some(Nts::Alive) {
                check_cache_control(msg, policy, &mut em);
                check_server(msg, &mut em);
            }
        }
        MessageKind::MSearch => check_msearch(msg, policy, &mut em),
        MessageKind::Response { status: 200 } => {
            check_usn(msg, msg.get(K::St), &mut em);
            check_location(msg, policy, &mut em);
            check_cache_control(msg, policy, &mut em);
            check_server(msg, &mut em);
        }
        _ => {}
    }
    check_ids(msg, &mut em);
    em.report
}

fn check_start_line<const H: usize>(msg: &SsdpMessage<'_, H>, em: &mut Emitter<'_>) {
    match msg.start_line() {
        StartLine::Request {
            method,
            target,
            version,
        } => {
            if matches!(method, Method::Other(_)) {
                em.emit(FindingKind::NonStandardMethod);
            }
            if target != b"*" {
                em.emit(FindingKind::RequestTargetNotAsterisk);
            }
            if version != b"HTTP/1.1" {
                em.emit(FindingKind::VersionNotHttp11);
            }
        }
        StartLine::Response {
            version, status, ..
        } => {
            if version != b"HTTP/1.1" {
                em.emit(FindingKind::VersionNotHttp11);
            }
            if status != 200 {
                em.emit(FindingKind::ResponseStatusNot200(status));
            }
        }
    }
}

fn check_msearch<const H: usize>(msg: &SsdpMessage<'_, H>, policy: &SsdpPolicy, em: &mut Emitter<'_>) {
    if let Some(man) = msg.get(K::Man) {
        if !man.eq_ignore_ascii_case(b"\"ssdp:discover\"") {
            em.emit(FindingKind::ManInvalid);
        }
    }
    let multicast = msg.get(K::Host).is_some_and(is_multicast_host);
    match msg.get(K::Mx) {
        Some(v) => match parse_decimal_u32(v) {
            Ok(n) if n >= policy.mx_min && n <= policy.mx_max => {}
            Ok(n) => em.emit(FindingKind::MxOutOfRange(n)),
            Err(_) => em.emit(FindingKind::MxInvalid),
        },
        None if multicast => em.emit(FindingKind::MissingHeader(K::Mx)),
        None => {}
    }
    if policy.require_uda20_cpfn && multicast && msg.get(K::Cpfn).is_none() {
        em.emit(FindingKind::MissingHeader(K::Cpfn));
    }
}

fn check_usn<const H: usize>(msg: &SsdpMessage<'_, H>, type_value: Option<&[u8]>, em: &mut Emitter<'_>) {
    let Some(v) = msg.get(K::Usn) else {
        return;
    };
    match parse_usn(v) {
        Err(_) => em.emit(FindingKind::UsnMalformed),
        Ok(usn) => {
            if !is_uuid_text(usn.uuid) {
                em.emit(FindingKind::UsnUuidNonStandard);
            }
            if let Some(t) = type_value {
                if !usn.matches_type(t) {
                    em.emit(FindingKind::UsnTypeMismatch);
                }
            }
        }
    }
}

fn check_location<const H: usize>(
    msg: &SsdpMessage<'_, H>,
    policy: &SsdpPolicy,
    em: &mut Emitter<'_>,
) {
    let Some(v) = msg.get(K::Location) else {
        return;
    };
    if v.len() > policy.max_location_len {
        em.emit(FindingKind::LocationTooLong(v.len()));
    }
    match parse_location(v) {
        Err(_) => em.emit(FindingKind::LocationInvalid),
        Ok(url) => match url.host {
            UrlHost::Ipv4(a) => {
                if policy.flag_non_private_location && !classify_ipv4(a).is_private_scope() {
                    em.emit(FindingKind::LocationNonPrivate);
                }
            }
            UrlHost::Ipv6(_) => em.emit(FindingKind::LocationIpv6NotChecked),
            UrlHost::Name(_) => em.emit(FindingKind::LocationHostname),
        },
    }
}

fn check_cache_control<const H: usize>(
    msg: &SsdpMessage<'_, H>,
    policy: &SsdpPolicy,
    em: &mut Emitter<'_>,
) {
    let Some(v) = msg.get(K::CacheControl) else {
        return;
    };
    match parse_max_age(v) {
        Ok(n) if n >= policy.min_max_age_s && n <= policy.max_max_age_s => {}
        Ok(n) => em.emit(FindingKind::MaxAgeOutOfPolicy(n)),
        Err(_) => em.emit(FindingKind::CacheControlInvalid),
    }
}

fn check_server<const H: usize>(msg: &SsdpMessage<'_, H>, em: &mut Emitter<'_>) {
    if let Some(v) = msg.get(K::Server) {
        if !server_has_upnp_token(v) {
            em.emit(FindingKind::ServerMissingUpnpToken);
        }
    }
}

fn check_ids<const H: usize>(msg: &SsdpMessage<'_, H>, em: &mut Emitter<'_>) {
    let boot_ok = |v: &[u8]| parse_decimal_u32(v).is_ok_and(|n| n <= MAX_BOOT_ID);
    if msg.get(K::BootId).is_some_and(|v| !boot_ok(v)) || msg.get(K::NextBootId).is_some_and(|v| !boot_ok(v)) {
        em.emit(FindingKind::BootIdInvalid);
    }
    if msg
        .get(K::ConfigId)
        .is_some_and(|v| !parse_decimal_u32(v).is_ok_and(|n| n <= MAX_CONFIG_ID))
    {
        em.emit(FindingKind::ConfigIdInvalid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::ParseLimits;
    use std::string::ToString;
    use std::vec::Vec;

    fn run(bytes: &[u8], policy: &SsdpPolicy) -> Vec<FindingKind> {
        let msg: SsdpMessage<'_, 32> = SsdpMessage::parse(bytes, &ParseLimits::new()).unwrap();
        let mut v = Vec::new();
        validate(&msg, policy, |f| v.push(f.kind));
        v
    }

    #[test]
    fn display_includes_detail() {
        assert_eq!(
            Finding::new(FindingKind::MissingHeader(K::Usn)).to_string(),
            "SSDP-MISSING-HEADER (USN)"
        );
        assert_eq!(Finding::new(FindingKind::MxOutOfRange(9)).to_string(), "SSDP-MX-OUT-OF-RANGE (9)");
    }

    #[test]
    fn mx_boundaries() {
        let base = |mx: &str| {
            let mut s = std::string::String::from(
                "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\nMX: ",
            );
            s.push_str(mx);
            s.push_str("\r\n\r\n");
            s
        };
        let p = SsdpPolicy::new();
        assert!(run(base("1").as_bytes(), &p).is_empty());
        assert!(run(base("5").as_bytes(), &p).is_empty());
        assert_eq!(run(base("0").as_bytes(), &p), [FindingKind::MxOutOfRange(0)]);
        assert_eq!(run(base("6").as_bytes(), &p), [FindingKind::MxOutOfRange(6)]);
        assert_eq!(run(base("x").as_bytes(), &p), [FindingKind::MxInvalid]);
    }

    #[test]
    fn cpfn_required_only_when_enabled_and_multicast() {
        let multicast = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\nMX: 2\r\n\r\n";
        let with_cpfn = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\nMX: 2\r\nCPFN.UPNP.ORG: Example CP\r\n\r\n";
        let unicast = b"M-SEARCH * HTTP/1.1\r\nHOST: 192.0.2.10:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n";
        let off = SsdpPolicy::new();
        let on = SsdpPolicy::new().with_require_uda20_cpfn(true);
        assert!(run(multicast, &off).is_empty());
        assert_eq!(run(multicast, &on), [FindingKind::MissingHeader(K::Cpfn)]);
        assert!(run(with_cpfn, &on).is_empty());
        // Unicast M-SEARCH: neither MX nor CPFN is required.
        assert!(run(unicast, &on).is_empty());
        assert_eq!(
            Finding::new(FindingKind::MissingHeader(K::Cpfn)).to_string(),
            "SSDP-MISSING-HEADER (CPFN.UPNP.ORG)"
        );
    }

    #[test]
    fn report_tracks_highest_severity() {
        let msg: SsdpMessage<'_, 8> = SsdpMessage::parse(
            b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: x\r\nUSN: y\r\n\r\n",
            &ParseLimits::new(),
        )
        .unwrap();
        let r = validate(&msg, &SsdpPolicy::new(), |_| {});
        // DuplicateHeader(USN) (Medium) + UsnMalformed (Low)
        assert_eq!(r.findings, 2);
        assert_eq!(r.highest, Some(Severity::Medium));
        assert_eq!(r.nts, Some(Nts::ByeBye));
    }

    #[test]
    fn boot_and_config_id_ranges() {
        let msg = |boot: &str, config: &str| {
            let mut s = std::string::String::from(
                "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice\r\n",
            );
            s.push_str("BOOTID.UPNP.ORG: ");
            s.push_str(boot);
            s.push_str("\r\nCONFIGID.UPNP.ORG: ");
            s.push_str(config);
            s.push_str("\r\n\r\n");
            s
        };
        let p = SsdpPolicy::new();
        assert!(run(msg("2147483647", "16777215").as_bytes(), &p).is_empty());
        assert_eq!(
            run(msg("2147483648", "16777216").as_bytes(), &p),
            [FindingKind::BootIdInvalid, FindingKind::ConfigIdInvalid]
        );
    }
}
