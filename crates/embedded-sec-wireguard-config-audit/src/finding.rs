//! Results of an audit.

use core::fmt;

use crate::field::Field;
use crate::prefix::Family;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Unusual; check that it is intended.
    Low,
    /// Official WireGuard programs refuse the value, or traffic does not go where
    /// the configuration suggests.
    Medium,
    /// A key is public, missing or unusable, or the input was not evaluated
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

/// Place in a configuration. All numbers count from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Location {
    // 0 stands for "none". The order of the fields is the order of application.
    line: u32,
    peer: u32,
    entry: u32,
}

impl Location {
    /// The configuration as a whole.
    pub(crate) const NONE: Self = Self {
        line: 0,
        peer: 0,
        entry: 0,
    };

    pub(crate) const fn new(line: u32, peer: u32) -> Self {
        Self {
            line,
            peer,
            entry: 0,
        }
    }

    /// The entry with this index, counted from 0, of the list at this place.
    pub(crate) fn entry_at(self, index: usize) -> Self {
        Self {
            entry: u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1),
            ..self
        }
    }

    /// Line of the text. `None` for typed settings and for findings about the
    /// configuration as a whole.
    #[must_use]
    pub const fn line(&self) -> Option<u32> {
        non_zero(self.line)
    }

    /// Number of the peer, in the order of the configuration.
    #[must_use]
    pub const fn peer(&self) -> Option<u32> {
        non_zero(self.peer)
    }

    /// Position in the list on that line, or in the `allowed_ips` of the typed
    /// settings.
    #[must_use]
    pub const fn entry(&self) -> Option<u32> {
        non_zero(self.entry)
    }
}

const fn non_zero(number: u32) -> Option<u32> {
    if number == 0 {
        None
    } else {
        Some(number)
    }
}

impl fmt::Display for Location {
    /// For example `line 7, peer 2, entry 1`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (name, number) in [
            ("line", self.line),
            ("peer", self.peer),
            ("entry", self.entry),
        ] {
            if number != 0 {
                write!(f, "{separator}{name} {number}")?;
                separator = ", ";
            }
        }
        if separator.is_empty() {
            f.write_str("configuration")?;
        }
        Ok(())
    }
}

/// What was found. No variant carries text from the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// A text for `wg` has peers but no `[Interface]` section, as is usual for
    /// `wg addconf`. Nothing is known about the private key and the port.
    InterfaceMissing,
    /// There is no private key.
    PrivateKeyMissing,
    /// The private key is all zero, which removes it.
    PrivateKeyZero,
    /// The private key is printed in public documentation.
    PrivateKeyExample,
    /// The peer has no public key.
    PublicKeyMissing,
    /// The public key of the peer is all zero.
    PublicKeyZero,
    /// The public key of the peer is printed in public documentation.
    PublicKeyExample,
    /// The preshared key is all zero, which equals none.
    PresharedKeyZero,
    /// The preshared key is printed in public documentation.
    PresharedKeyExample,
    /// The value cannot be read.
    ValueMalformed(Field),
    /// There is nothing after the `=`.
    ValueEmpty(Field),
    /// The number is too large or too small.
    ValueOutOfRange(Field),
    /// The list has an empty entry.
    ListGap(Field),
    /// A key that takes one value is given again. Each value is checked alone;
    /// comparisons between lines use the last one.
    KeyRepeated(Field),
    /// Neither wg(8) nor wg-quick(8) documents this key. Not evaluated.
    KeyUnknown,
    /// The key belongs to the other kind of section. Not evaluated.
    KeyInWrongSection(Field),
    /// Only wg-quick handles this key, but the text is for `wg`.
    KeyQuickOnly(Field),
    /// Sections or keys differ from the manual pages in letter case. These do not
    /// say whether that is allowed. Reported once.
    KeyCase,
    /// The line is neither a section nor `key = value`.
    LineMalformed,
    /// A line comes before the first section. Such lines are not evaluated;
    /// reported once.
    LineOutsideSection,
    /// The section is neither `[Interface]` nor `[Peer]`. Its lines are not
    /// evaluated.
    SectionUnknown,
    /// Another `[Interface]` section. All of them are evaluated as one.
    SectionRepeated,
    /// The line has a control character, a Unicode line separator or a text
    /// direction character, and may look different from what is read.
    MisleadingCharacter,
    /// The text starts with a UTF-8 byte order mark.
    ByteOrderMark,
    /// The text is UTF-16. Nothing was evaluated.
    Utf16,
    /// More peers than the capacity. The rest was not compared with others.
    TooManyPeers,
    /// More prefixes than the capacity. The rest was not compared with others.
    TooManyPrefixes,
    /// No `Address`, so the interface has none unless something else sets it.
    AddressMissing,
    /// A `DNS` entry looks like an address but is none. It becomes a search
    /// domain.
    DnsNotAnAddress,
    /// `DNS` has only names, which are search domains, and no server.
    DnsWithoutServer,
    /// The MTU is below 1280, the least that IPv6 needs, and IPv6 is in use.
    MtuTooSmallForIpv6,
    /// `Table` is neither `off`, `auto` nor a number.
    TableUnclear,
    /// `SaveConfig = true`: changes to the file made while the interface is up are
    /// lost.
    SaveConfig,
    /// `SaveConfig` is neither `true` nor `false`.
    SaveConfigUnclear,
    /// Commands that run with the rights of wg-quick, usually root. Their text is
    /// not evaluated. Reported once per key.
    Hook(Field),
    /// A hook line contains `#`. For wg(8) the rest is a comment; WireGuard for
    /// Windows keeps it.
    HookWithHash(Field),
    /// There are no peers.
    NoPeers,
    /// The port is random, but a peer without endpoint has to connect to it.
    PortRandom,
    /// An earlier peer has the same public key. The outcome is not documented; the
    /// two are evaluated as one.
    PeerRepeated,
    /// The peer has an endpoint but no `AllowedIPs`, so it carries no traffic.
    PeerWithoutPrefixes,
    /// The peer has neither endpoint nor `AllowedIPs`.
    PeerUnreachable,
    /// The entry has no prefix length and is read as a single address.
    PrefixWithoutLength,
    /// The address has bits after the prefix length. They are ignored.
    PrefixHostBits,
    /// The same peer has this prefix again later.
    PrefixRepeated,
    /// A later peer has the same prefix and gets all of its traffic.
    PrefixTaken,
    /// Like [`PrefixTaken`](Self::PrefixTaken) for `0.0.0.0/0` or `::/0`.
    DefaultRouteTaken,
    /// More specific prefixes of other peers cover this one completely, so it is
    /// never used.
    PrefixShadowed,
    /// Other peers have more specific prefixes inside this one and get that part
    /// of its traffic. Reported once per prefix.
    PrefixSplit,
    /// Most traffic of an IP version goes to a peer without endpoint. It is lost
    /// until that peer connects.
    DefaultRouteWithoutEndpoint,
    /// Most traffic of the other IP version enters the tunnel, traffic of this one
    /// does not.
    Bypass(Family),
    /// The endpoint lies inside a prefix other than `/0`. The encrypted packets
    /// may be routed into the tunnel.
    EndpointInTunnel,
    /// The endpoint is an IPv6 address without brackets.
    EndpointBareIpv6,
    /// The endpoint has no port.
    EndpointWithoutPort,
    /// The endpoint is the unspecified, a multicast or the broadcast address.
    EndpointUnusable,
    /// The endpoint is a host name. It is resolved when the configuration is
    /// loaded. The address behind it was not checked. Reported once.
    EndpointName,
    /// A peer with an endpoint has no keepalive. Only needed behind NAT or a
    /// firewall. Reported once.
    KeepaliveOff,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InterfaceMissing => "WGA-INTERFACE-MISSING",
            Self::PrivateKeyMissing => "WGA-PRIVATE-KEY-MISSING",
            Self::PrivateKeyZero => "WGA-PRIVATE-KEY-ZERO",
            Self::PrivateKeyExample => "WGA-PRIVATE-KEY-EXAMPLE",
            Self::PublicKeyMissing => "WGA-PUBLIC-KEY-MISSING",
            Self::PublicKeyZero => "WGA-PUBLIC-KEY-ZERO",
            Self::PublicKeyExample => "WGA-PUBLIC-KEY-EXAMPLE",
            Self::PresharedKeyZero => "WGA-PSK-ZERO",
            Self::PresharedKeyExample => "WGA-PSK-EXAMPLE",
            Self::ValueMalformed(_) => "WGA-VALUE-MALFORMED",
            Self::ValueEmpty(_) => "WGA-VALUE-EMPTY",
            Self::ValueOutOfRange(_) => "WGA-VALUE-RANGE",
            Self::ListGap(_) => "WGA-LIST-GAP",
            Self::KeyRepeated(_) => "WGA-KEY-REPEATED",
            Self::KeyUnknown => "WGA-KEY-UNKNOWN",
            Self::KeyInWrongSection(_) => "WGA-KEY-SECTION",
            Self::KeyQuickOnly(_) => "WGA-KEY-QUICK-ONLY",
            Self::KeyCase => "WGA-KEY-CASE",
            Self::LineMalformed => "WGA-LINE-MALFORMED",
            Self::LineOutsideSection => "WGA-LINE-OUTSIDE",
            Self::SectionUnknown => "WGA-SECTION-UNKNOWN",
            Self::SectionRepeated => "WGA-SECTION-REPEATED",
            Self::MisleadingCharacter => "WGA-MISLEADING-CHAR",
            Self::ByteOrderMark => "WGA-BYTE-ORDER-MARK",
            Self::Utf16 => "WGA-UTF16",
            Self::TooManyPeers => "WGA-TOO-MANY-PEERS",
            Self::TooManyPrefixes => "WGA-TOO-MANY-PREFIXES",
            Self::AddressMissing => "WGA-ADDRESS-MISSING",
            Self::DnsNotAnAddress => "WGA-DNS-NOT-ADDRESS",
            Self::DnsWithoutServer => "WGA-DNS-NO-SERVER",
            Self::MtuTooSmallForIpv6 => "WGA-MTU-IPV6",
            Self::TableUnclear => "WGA-TABLE-UNCLEAR",
            Self::SaveConfig => "WGA-SAVE-CONFIG",
            Self::SaveConfigUnclear => "WGA-SAVE-UNCLEAR",
            Self::Hook(_) => "WGA-HOOK",
            Self::HookWithHash(_) => "WGA-HOOK-HASH",
            Self::NoPeers => "WGA-NO-PEERS",
            Self::PortRandom => "WGA-PORT-RANDOM",
            Self::PeerRepeated => "WGA-PEER-REPEATED",
            Self::PeerWithoutPrefixes => "WGA-PEER-NO-PREFIX",
            Self::PeerUnreachable => "WGA-PEER-UNREACHABLE",
            Self::PrefixWithoutLength => "WGA-PREFIX-NO-LENGTH",
            Self::PrefixHostBits => "WGA-PREFIX-HOST-BITS",
            Self::PrefixRepeated => "WGA-PREFIX-REPEATED",
            Self::PrefixTaken => "WGA-PREFIX-TAKEN",
            Self::DefaultRouteTaken => "WGA-DEFAULT-TAKEN",
            Self::PrefixShadowed => "WGA-PREFIX-SHADOWED",
            Self::PrefixSplit => "WGA-PREFIX-SPLIT",
            Self::DefaultRouteWithoutEndpoint => "WGA-DEFAULT-NO-ENDPOINT",
            Self::Bypass(_) => "WGA-BYPASS",
            Self::EndpointInTunnel => "WGA-ENDPOINT-IN-TUNNEL",
            Self::EndpointBareIpv6 => "WGA-ENDPOINT-IPV6-BARE",
            Self::EndpointWithoutPort => "WGA-ENDPOINT-NO-PORT",
            Self::EndpointUnusable => "WGA-ENDPOINT-UNUSABLE",
            Self::EndpointName => "WGA-ENDPOINT-NAME",
            Self::KeepaliveOff => "WGA-KEEPALIVE-OFF",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InterfaceMissing => "no [Interface] section, private key and port not checked",
            Self::PrivateKeyMissing => "private key is missing",
            Self::PrivateKeyZero => "private key is all zero",
            Self::PrivateKeyExample => "private key is a published example",
            Self::PublicKeyMissing => "public key is missing",
            Self::PublicKeyZero => "public key is all zero",
            Self::PublicKeyExample => "public key is a published example",
            Self::PresharedKeyZero => "preshared key is all zero and adds nothing",
            Self::PresharedKeyExample => "preshared key is a published example",
            Self::ValueMalformed(field) => return write!(f, "value of {field} cannot be read"),
            Self::ValueEmpty(field) => return write!(f, "{field} has no value"),
            Self::ValueOutOfRange(field) => return write!(f, "value of {field} is out of range"),
            Self::ListGap(field) => return write!(f, "{field} has an empty entry"),
            Self::KeyRepeated(field) => return write!(f, "{field} is given more than once"),
            Self::KeyUnknown => "unknown key, not evaluated",
            Self::KeyInWrongSection(field) => {
                return write!(f, "{field} belongs to the other section, not evaluated")
            }
            Self::KeyQuickOnly(field) => return write!(f, "{field} is not a key for wg"),
            Self::KeyCase => "letter case differs from the manual",
            Self::LineMalformed => "neither a section nor key = value",
            Self::LineOutsideSection => "before the first section, not evaluated",
            Self::SectionUnknown => "unknown section, not evaluated",
            Self::SectionRepeated => "another [Interface] section",
            Self::MisleadingCharacter => "misleading control or text direction character",
            Self::ByteOrderMark => "text starts with a byte order mark",
            Self::Utf16 => "text is UTF-16, not evaluated",
            Self::TooManyPeers => "more peers than can be compared",
            Self::TooManyPrefixes => "more prefixes than can be compared",
            Self::AddressMissing => "interface has no Address",
            Self::DnsNotAnAddress => "DNS entry looks like an address but is none",
            Self::DnsWithoutServer => "DNS has search domains but no server",
            Self::MtuTooSmallForIpv6 => "MTU is below 1280, too small for IPv6",
            Self::TableUnclear => "Table is neither off, auto nor a number",
            Self::SaveConfig => "SaveConfig overwrites changes to the file",
            Self::SaveConfigUnclear => "SaveConfig is neither true nor false",
            Self::Hook(field) => return write!(f, "{field} runs commands, not evaluated"),
            Self::HookWithHash(field) => return write!(f, "{field} contains #"),
            Self::NoPeers => "no peers",
            Self::PortRandom => "peer must connect here, but the port is random",
            Self::PeerRepeated => "an earlier peer has the same public key",
            Self::PeerWithoutPrefixes => "peer has no AllowedIPs",
            Self::PeerUnreachable => "peer has neither Endpoint nor AllowedIPs",
            Self::PrefixWithoutLength => "no prefix length, read as a single address",
            Self::PrefixHostBits => "address has bits after the prefix length",
            Self::PrefixRepeated => "same prefix again on this peer",
            Self::PrefixTaken => "a later peer takes the same prefix",
            Self::DefaultRouteTaken => "a later peer takes the default route",
            Self::PrefixShadowed => "other peers cover this prefix completely",
            Self::PrefixSplit => "other peers have parts of this prefix",
            Self::DefaultRouteWithoutEndpoint => "default route to a peer without endpoint",
            Self::Bypass(family) => return write!(f, "{family} traffic bypasses the tunnel"),
            Self::EndpointInTunnel => "endpoint lies inside AllowedIPs",
            Self::EndpointBareIpv6 => "IPv6 endpoint has no brackets",
            Self::EndpointWithoutPort => "endpoint has no port",
            Self::EndpointUnusable => "endpoint is not the address of a host",
            Self::EndpointName => "endpoint is a host name, address not checked",
            Self::KeepaliveOff => "peer with endpoint has no keepalive",
        };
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
    /// Where. The first place if there are several.
    pub location: Location,
    /// The other place involved, for example the peer that takes a prefix.
    pub related: Option<Location>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, location: Location) -> Self {
        Self {
            severity,
            kind,
            location,
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn related_to(mut self, location: Location) -> Self {
        self.related = Some(location);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] WGA-PREFIX-TAKEN: line 7, peer 1, entry 1: a later
    /// peer takes the same prefix (see line 10, peer 2, entry 1)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: {}: {}",
            self.severity,
            self.kind.code(),
            self.location,
            self.kind
        )?;
        if let Some(related) = self.related {
            write!(f, " (see {related})")?;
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
/// lines and peers come first, in reading order, then those that need the whole
/// configuration.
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

    pub(crate) fn report(&mut self, severity: Severity, kind: FindingKind, location: Location) {
        self.push(Finding::new(severity, kind, location));
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored.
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
        let first = Location::new(7, 1).entry_at(0);
        let second = Location::new(10, 2).entry_at(1);
        let finding = Finding::new(Severity::Medium, FindingKind::PrefixTaken, first);
        assert_eq!(
            finding.related_to(second).to_string(),
            "[medium] WGA-PREFIX-TAKEN: line 7, peer 1, entry 1: \
             a later peer takes the same prefix (see line 10, peer 2, entry 2)"
        );
        let hook = FindingKind::Hook(Field::PostUp);
        assert_eq!(
            Finding::new(Severity::Info, hook, Location::new(4, 0))
                .counted(3)
                .to_string(),
            "[info] WGA-HOOK: line 4: PostUp runs commands, not evaluated (3 places)"
        );
        assert_eq!(Location::NONE.to_string(), "configuration");
        let bypass = FindingKind::Bypass(Family::V6);
        assert_eq!(bypass.to_string(), "IPv6 traffic bypasses the tunnel");
    }

    #[test]
    fn locations() {
        let place = Location::new(0, 2).entry_at(usize::MAX);
        assert_eq!(place.line(), None);
        assert_eq!(place.peer(), Some(2));
        assert_eq!(place.entry(), Some(u32::MAX));
        // Lines decide first, then entries on the same line.
        assert!(Location::new(3, 1) < Location::new(4, 1));
        assert!(Location::new(3, 1).entry_at(0) < Location::new(3, 1).entry_at(1));
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.report(Severity::High, FindingKind::Utf16, Location::NONE);
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.report(Severity::Info, FindingKind::KeyCase, Location::NONE);
        one.report(Severity::Low, FindingKind::NoPeers, Location::NONE);
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::KeyCase));
        assert!(!one.contains(FindingKind::NoPeers));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
