//! Results of an audit.

use core::fmt;

use crate::net::Family;
use crate::settings::{ManagedPort, Transport};

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Check that it is intended.
    Low,
    /// Probably wider than intended, or something could not be decided.
    Medium,
    /// Open to everybody, or a part of the rules was not evaluated.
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

/// Built-in chain of the table `filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Chain {
    /// Packets to the gateway itself.
    Input,
    /// Packets through the gateway.
    Forward,
    /// Packets from the gateway itself.
    Output,
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Input => "INPUT",
            Self::Forward => "FORWARD",
            Self::Output => "OUTPUT",
        })
    }
}

/// A table that is not evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Table {
    /// `raw`
    Raw,
    /// `mangle`
    Mangle,
    /// `security`
    Security,
    /// A table with another name.
    Other,
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Raw => "raw",
            Self::Mangle => "mangle",
            Self::Security => "security",
            Self::Other => "with an unknown name",
        })
    }
}

/// Place in the supplied text. Never a name or an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Location {
    family: Option<Family>,
    // 0 stands for "none".
    chain: u16,
    line: u32,
}

impl Location {
    /// No place in a text.
    pub(crate) const NONE: Self = Self {
        family: None,
        chain: 0,
        line: 0,
    };

    /// The text of this family as a whole.
    pub(crate) const fn text(family: Family) -> Self {
        Self::line_of(family, 0)
    }

    pub(crate) const fn line_of(family: Family, line: u32) -> Self {
        Self {
            family: Some(family),
            chain: 0,
            line,
        }
    }

    pub(crate) const fn new(family: Family, place: Place) -> Self {
        Self {
            family: Some(family),
            chain: place.chain.saturating_add(1),
            line: place.line,
        }
    }

    /// Which of the two texts. `None` if the finding is about neither.
    #[must_use]
    pub const fn family(&self) -> Option<Family> {
        self.family
    }

    /// Line of the text, counted from 1.
    #[must_use]
    pub const fn line(&self) -> Option<u32> {
        if self.line == 0 {
            None
        } else {
            Some(self.line)
        }
    }

    /// Number of the chain within its table, counted from 1 in the order of the
    /// lines that begin with `:`.
    #[must_use]
    pub const fn chain(&self) -> Option<u16> {
        if self.chain == 0 {
            None
        } else {
            Some(self.chain)
        }
    }
}

impl fmt::Display for Location {
    /// For example `IPv4 line 7 (chain 1)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(family) = self.family else {
            return f.write_str("settings");
        };
        write!(f, "{family}")?;
        if self.line != 0 {
            write!(f, " line {}", self.line)?;
        }
        if self.chain != 0 {
            write!(f, " (chain {})", self.chain)?;
        }
        Ok(())
    }
}

/// Index of a chain and a line in it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) chain: u16,
    pub(crate) line: u32,
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// No `ip6tables-save` text was supplied. Nothing is known about IPv6.
    Ipv6NotGiven,
    /// The text has no table `filter`. There may be no iptables rules, or a
    /// firewall that `iptables-save` does not show. Nothing was evaluated.
    FilterMissing,
    /// The first line says that the text belongs to the other IP version. Nothing
    /// was evaluated.
    WrongFamily,
    /// The text says that rules of iptables-legacy exist, which it does not show.
    LegacyTables,
    /// The text says that tables exist which only `nft` can show.
    NftTables,
    /// The text comes from iptables-nft. Rules made with `nft` are not in it.
    NftBackend,
    /// A table with rules that is not evaluated.
    TableIgnored(Table),
    /// The table `filter` or `nat` comes again. Only the first one was evaluated.
    TableRepeated,
    /// Lines that are neither chain nor rule, or rules of a chain that was not
    /// declared or did not fit. Not evaluated.
    LineUnreadable,
    /// The text ends, or the next table begins, before `COMMIT`.
    NotCommitted,
    /// More chains than the capacity. The rest was not evaluated.
    TooManyChains,
    /// More rules than the capacity. The rest was not evaluated.
    TooManyRules,
    /// More ports in the settings than [`MAX_PORTS`](crate::MAX_PORTS). The rest
    /// was not evaluated.
    TooManyPorts,
    /// More interfaces or destinations in the rules than can be told apart.
    TooManyNames,
    /// Chains call each other more deeply than this crate follows.
    TooDeep,
    /// The work limit was reached. The evaluation is incomplete.
    WorkLimit,
    /// The built-in chain is not in the table, so iptables does not filter there.
    ChainMissing(Chain),
    /// Rules with a condition or target that this crate does not judge. Their
    /// effect counts as unknown.
    RuleUnclear,
    /// No rule names an interface that the settings call an outside interface,
    /// while rules do name others. Check the spelling.
    OutsideNotNamed,
    /// The policy `ACCEPT` applies to new connections that no rule stopped.
    PolicyOpen(Chain),
    /// A rule accepts all new connections.
    AcceptAll(Chain),
    /// A rule accepts all new connections, but not on every interface. The crate
    /// cannot tell which interface faces the outside.
    AcceptInterface(Chain),
    /// All new connections to a destination or network are forwarded.
    AcceptDestination,
    /// A wide range of ports is open, or all ports of the protocol.
    PortRange(Chain, Transport),
    /// The port accepts new connections from public addresses.
    PortOpen(Chain, ManagedPort),
    /// Whether the port is open depends on a rule that this crate cannot judge.
    PortUnclear(Chain, ManagedPort),
    /// Whether the chain is open depends on a rule that this crate cannot judge.
    ChainUnclear(Chain),
    /// A rule accepts new connections because of their source port, which the
    /// sender chooses.
    SourcePort,
    /// The policy is `ACCEPT`; only the rules block. If they are flushed, or a rule
    /// is added in the wrong place, the chain is open.
    PolicyFallback(Chain),
    /// Rules that no packet reaches, because an earlier rule decides all that they
    /// match.
    RuleUnreached,
    /// Chains with rules that no built-in chain uses.
    ChainUnused,
    /// Rules with a packet counter of 0 while others have counted. Only a hint.
    ZeroPackets,
    /// A port forward. Whether the table `filter` lets it through is not checked.
    PortForward,
    /// A forward without a limit on ports.
    ForwardAll,
    /// A forward of or to a port of the settings.
    ManagedForward(ManagedPort),
    /// IPv6 lets in new connections that the IPv4 rules stop.
    Ipv6Weaker(Chain),
    /// Neighbour solicitations or advertisements do not get in. IPv6 fails without
    /// them.
    NeighborDiscoveryBlocked,
    /// `Packet Too Big` does not get through. Connections stall if a link on the
    /// path has a smaller MTU.
    PacketTooBigBlocked(Chain),
    /// Whether ICMPv6 messages that IPv6 needs get through depends on a rule that
    /// this crate cannot judge.
    Icmpv6Unclear,
    /// The table `filter` lets no IPv6 in at all.
    Ipv6Closed,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Ipv6NotGiven => "FWA-IPV6-MISSING",
            Self::FilterMissing => "FWA-FILTER-MISSING",
            Self::WrongFamily => "FWA-WRONG-FAMILY",
            Self::LegacyTables => "FWA-LEGACY-TABLES",
            Self::NftTables => "FWA-NFT-TABLES",
            Self::NftBackend => "FWA-NFT-BACKEND",
            Self::TableIgnored(_) => "FWA-TABLE-IGNORED",
            Self::TableRepeated => "FWA-TABLE-REPEATED",
            Self::LineUnreadable => "FWA-LINE-UNREADABLE",
            Self::NotCommitted => "FWA-NOT-COMMITTED",
            Self::TooManyChains => "FWA-TOO-MANY-CHAINS",
            Self::TooManyRules => "FWA-TOO-MANY-RULES",
            Self::TooManyPorts => "FWA-TOO-MANY-PORTS",
            Self::TooManyNames => "FWA-TOO-MANY-NAMES",
            Self::TooDeep => "FWA-TOO-DEEP",
            Self::WorkLimit => "FWA-WORK-LIMIT",
            Self::ChainMissing(_) => "FWA-CHAIN-MISSING",
            Self::RuleUnclear => "FWA-RULE-UNCLEAR",
            Self::OutsideNotNamed => "FWA-OUTSIDE-NOT-NAMED",
            Self::PolicyOpen(_) => "FWA-POLICY-OPEN",
            Self::AcceptAll(_) => "FWA-ACCEPT-ALL",
            Self::AcceptInterface(_) => "FWA-ACCEPT-INTERFACE",
            Self::AcceptDestination => "FWA-ACCEPT-DESTINATION",
            Self::PortRange(..) => "FWA-PORT-RANGE",
            Self::PortOpen(..) => "FWA-PORT-OPEN",
            Self::PortUnclear(..) => "FWA-PORT-UNCLEAR",
            Self::ChainUnclear(_) => "FWA-CHAIN-UNCLEAR",
            Self::SourcePort => "FWA-SOURCE-PORT",
            Self::PolicyFallback(_) => "FWA-POLICY-FALLBACK",
            Self::RuleUnreached => "FWA-RULE-UNREACHED",
            Self::ChainUnused => "FWA-CHAIN-UNUSED",
            Self::ZeroPackets => "FWA-ZERO-PACKETS",
            Self::PortForward => "FWA-PORT-FORWARD",
            Self::ForwardAll => "FWA-FORWARD-ALL",
            Self::ManagedForward(_) => "FWA-MANAGED-FORWARD",
            Self::Ipv6Weaker(_) => "FWA-IPV6-WEAKER",
            Self::NeighborDiscoveryBlocked => "FWA-ICMPV6-NEIGHBOR",
            Self::PacketTooBigBlocked(_) => "FWA-ICMPV6-TOO-BIG",
            Self::Icmpv6Unclear => "FWA-ICMPV6-UNCLEAR",
            Self::Ipv6Closed => "FWA-IPV6-CLOSED",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Ipv6NotGiven => "no ip6tables-save text, nothing is known about IPv6",
            Self::FilterMissing => {
                "no table filter: no iptables rules, or a firewall that this text does not show"
            }
            Self::WrongFamily => "text of the other IP version, not evaluated",
            Self::LegacyTables => "there are iptables-legacy rules that this text does not show",
            Self::NftTables => "there are nftables rules that this text does not show",
            Self::NftBackend => "rules made with nft are not in this text",
            Self::TableIgnored(table) => return write!(f, "table {table} is not evaluated"),
            Self::TableRepeated => "table comes again, only the first one was evaluated",
            Self::LineUnreadable => "line cannot be read, not evaluated",
            Self::NotCommitted => "table ends without COMMIT, the text may be incomplete",
            Self::TooManyChains => "more chains than fit, the rest was not evaluated",
            Self::TooManyRules => "more rules than fit, the rest was not evaluated",
            Self::TooManyPorts => "more ports than fit, the rest was not evaluated",
            Self::TooManyNames => "more interfaces or destinations than can be told apart",
            Self::TooDeep => "chains call each other too deeply",
            Self::WorkLimit => "work limit reached, evaluation incomplete",
            Self::ChainMissing(chain) => {
                return write!(f, "chain {chain} is missing, iptables does not filter there")
            }
            Self::RuleUnclear => "condition or target not judged, effect unknown",
            Self::OutsideNotNamed => "no rule names an outside interface of the settings",
            Self::PolicyOpen(chain) => {
                return write!(f, "{chain} policy accepts new connections that no rule stops")
            }
            Self::AcceptAll(chain) => {
                return write!(f, "{chain} accepts all new connections")
            }
            Self::AcceptInterface(chain) => {
                return write!(f, "{chain} accepts all new connections on some interfaces")
            }
            Self::AcceptDestination => "all new connections to a destination are forwarded",
            Self::PortRange(chain, transport) => {
                return write!(f, "{chain} accepts a wide range of {transport} ports")
            }
            Self::PortOpen(chain, port) => {
                return write!(f, "{chain} accepts {port} from public addresses")
            }
            Self::PortUnclear(chain, port) => {
                return write!(f, "{chain}: cannot tell whether {port} is open")
            }
            Self::ChainUnclear(chain) => {
                return write!(f, "{chain}: cannot tell whether new connections get through")
            }
            Self::SourcePort => "new connections accepted because of their source port",
            Self::PolicyFallback(chain) => {
                return write!(f, "{chain} policy is ACCEPT, only the rules block")
            }
            Self::RuleUnreached => "never reached, an earlier rule decides",
            Self::ChainUnused => "chain is not used",
            Self::ZeroPackets => "rule has not matched since the counters were reset",
            Self::PortForward => "port forward",
            Self::ForwardAll => "forward without a limit on ports",
            Self::ManagedForward(port) => return write!(f, "forward of {port}"),
            Self::Ipv6Weaker(chain) => {
                return write!(f, "{chain} lets in more over IPv6 than over IPv4")
            }
            Self::NeighborDiscoveryBlocked => "ICMPv6 neighbour discovery is blocked",
            Self::PacketTooBigBlocked(chain) => {
                return write!(f, "{chain} blocks ICMPv6 Packet Too Big")
            }
            Self::Icmpv6Unclear => "cannot tell whether necessary ICMPv6 gets through",
            Self::Ipv6Closed => "the rules let no IPv6 in",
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
    /// The other place involved, for example the rule that hides this one.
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
    /// For example `[low] FWA-RULE-UNREACHED: IPv4 line 9 (chain 1): never reached,
    /// an earlier rule decides (see IPv4 line 7 (chain 1))`.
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

    /// Whether there is a finding of this kind. `None` if none is stored but some
    /// were dropped, so that nobody can tell.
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

/// Several places that are reported as one finding.
#[derive(Clone, Copy)]
pub(crate) struct Places {
    first: Option<Location>,
    count: u32,
}

impl Places {
    pub(crate) const NONE: Self = Self {
        first: None,
        count: 0,
    };

    pub(crate) fn add(&mut self, location: Location) {
        self.first.get_or_insert(location);
        self.count = self.count.saturating_add(1);
    }

    /// The places as one finding, if there are any.
    pub(crate) fn finding(self, severity: Severity, kind: FindingKind) -> Option<Finding> {
        let first = self.first?;
        Some(Finding::new(severity, kind, first).counted(self.count))
    }

    /// Reports the places, if there are any.
    pub(crate) fn report<const N: usize>(
        self,
        severity: Severity,
        kind: FindingKind,
        findings: &mut Findings<N>,
    ) {
        if let Some(finding) = self.finding(severity, kind) {
            findings.push(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        let here = Location::new(Family::V4, Place { chain: 0, line: 9 });
        let earlier = Location::new(Family::V4, Place { chain: 0, line: 7 });
        let finding = Finding::new(Severity::Low, FindingKind::RuleUnreached, here);
        assert_eq!(
            finding.related_to(earlier).counted(2).to_string(),
            "[low] FWA-RULE-UNREACHED: IPv4 line 9 (chain 1): never reached, an earlier rule \
             decides (see IPv4 line 7 (chain 1)) (2 places)"
        );
        let open = FindingKind::PortOpen(Chain::Input, ManagedPort::tcp(22));
        assert_eq!(open.to_string(), "INPUT accepts TCP port 22 from public addresses");
        assert_eq!(Location::NONE.to_string(), "settings");
        assert_eq!(Location::text(Family::V6).to_string(), "IPv6");
        assert_eq!(Location::line_of(Family::V6, 3).to_string(), "IPv6 line 3");
        let raw = FindingKind::TableIgnored(Table::Raw);
        assert_eq!(raw.to_string(), "table raw is not evaluated");
    }

    #[test]
    fn locations() {
        let place = Location::new(Family::V6, Place { chain: 4, line: 12 });
        assert_eq!(place.family(), Some(Family::V6));
        assert_eq!((place.chain(), place.line()), (Some(5), Some(12)));
        assert_eq!(Location::NONE.family(), None);
        assert_eq!((Location::NONE.chain(), Location::NONE.line()), (None, None));
    }

    #[test]
    fn a_full_list_counts_and_does_not_claim_absence() {
        let mut one = Findings::<1>::new();
        assert!(one.is_empty());
        assert_eq!(one.contains(FindingKind::TooDeep), Some(false));
        one.report(Severity::Info, FindingKind::NftBackend, Location::NONE);
        one.report(Severity::High, FindingKind::TooDeep, Location::NONE);
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert_eq!(one.contains(FindingKind::NftBackend), Some(true));
        assert_eq!(one.contains(FindingKind::TooDeep), None);
        assert_eq!(one.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.report(Severity::Low, FindingKind::ChainUnused, Location::NONE);
        assert!(!none.is_empty());
        assert_eq!(none.len(), 0);
    }

    #[test]
    fn places() {
        let mut findings = Findings::<4>::new();
        Places::NONE.report(Severity::Low, FindingKind::ChainUnused, &mut findings);
        assert!(findings.is_empty());
        let mut places = Places::NONE;
        places.add(Location::line_of(Family::V4, 5));
        places.add(Location::line_of(Family::V4, 8));
        places.report(Severity::Low, FindingKind::ChainUnused, &mut findings);
        let finding = findings.iter().next().copied();
        assert_eq!(finding.map(|f| (f.location.line(), f.count)), Some((Some(5), 2)));
    }
}
