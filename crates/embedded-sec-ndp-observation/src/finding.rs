//! Typed findings with evidence and severity, and the bounded output buffer.

use core::fmt;
use core::net::Ipv6Addr;

use crate::addr::Ipv6Prefix;
use crate::error::Error;
use crate::mac::MacAddr;
use crate::message::{MessageType, RouterPreference};
use crate::validate::Violation;

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational (inventory).
    Info,
    /// Unusual but often legitimate.
    Low,
    /// Protocol violation, configuration change or likely misconfiguration.
    Medium,
    /// Policy violation or strong spoofing indicator.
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

/// Message that supplied a neighbour mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LearnSource {
    /// Router Solicitation Source Link-Layer Address option.
    RouterSolicitation,
    /// Router Advertisement Source Link-Layer Address option.
    RouterAdvertisement,
    /// Neighbor Solicitation Source Link-Layer Address option.
    NeighborSolicitation,
    /// Neighbor Advertisement Target Link-Layer Address option.
    NeighborAdvertisement,
}

/// Why a Router Advertisement is considered rogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RogueReason {
    /// Source address is not in the authorized router list.
    NotAllowlisted,
    /// Source address is authorized but the observed MAC (link-layer source
    /// or Source Link-Layer Address option) differs from the configured one.
    MacMismatch {
        /// Configured MAC.
        expected: MacAddr,
        /// Observed MAC.
        observed: MacAddr,
    },
}

/// A change in a router's advertised configuration compared with its
/// previous Router Advertisement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigChange {
    /// M flag (DHCPv6 addresses) changed.
    ManagedFlag {
        /// Previous value.
        old: bool,
        /// New value.
        new: bool,
    },
    /// O flag (DHCPv6 other configuration) changed.
    OtherFlag {
        /// Previous value.
        old: bool,
        /// New value.
        new: bool,
    },
    /// Effective default router preference changed (both lifetimes non-zero).
    Preference {
        /// Previous effective value.
        old: RouterPreference,
        /// New effective value.
        new: RouterPreference,
    },
    /// Cur Hop Limit changed (both values non-zero).
    CurHopLimit {
        /// Previous value.
        old: u8,
        /// New value.
        new: u8,
    },
    /// MTU option value changed.
    Mtu {
        /// Previous value.
        old: u32,
        /// New value.
        new: u32,
    },
    /// Set of RDNSS servers (non-zero lifetime) changed.
    Rdnss {
        /// Previous number of servers (saturating).
        old_count: u8,
        /// New number of servers (saturating).
        new_count: u8,
        /// A server not present before, if any (among the stored ones).
        first_new: Option<Ipv6Addr>,
    },
    /// DNS search list changed (fingerprint comparison; names not stored).
    Dnssl,
    /// Captive-portal URI changed (fingerprint comparison; URI not stored).
    CaptivePortal,
    /// PREF64 NAT64 prefix changed.
    Pref64 {
        /// Previous prefix.
        old: Ipv6Prefix,
        /// New prefix.
        new: Ipv6Prefix,
    },
}

impl ConfigChange {
    /// Severity: changes that redirect name resolution or translation are
    /// medium; the others low.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Rdnss { .. }
            | Self::Dnssl
            | Self::CaptivePortal
            | Self::Pref64 { .. }
            | Self::ManagedFlag { .. }
            | Self::OtherFlag { .. } => Severity::Medium,
            Self::Preference { .. } | Self::CurHopLimit { .. } | Self::Mtu { .. } => Severity::Low,
        }
    }
}

/// Why a Prefix Information option is unusable for SLAAC (RFC 4862 §5.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrefixIssue {
    /// Preferred lifetime greater than valid lifetime (§5.5.3 c).
    PreferredExceedsValid,
    /// Link-local prefix (§5.5.3 b).
    LinkLocal,
}

/// Kind of Duplicate Address Detection conflict (RFC 4862 §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DadConflictKind {
    /// A DAD probe targets an address already bound to another MAC.
    AddressInUse,
    /// A Neighbor Advertisement defended an address with a pending probe.
    Defended,
    /// Two different MACs probed the same address within the DAD window.
    SimultaneousProbe,
}

/// An observation worth reporting. Findings are indicators, not proof:
/// router failover, renumbering, address reuse and proxies can produce them
/// legitimately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// A Neighbor Discovery message could not be parsed.
    Malformed {
        /// ICMPv6 type octet (0 if the input was empty).
        icmp_type: u8,
        /// Parse error.
        error: Error,
        /// IPv6 source.
        source: Ipv6Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// A message failed an RFC 4861 / RFC 6980 validity rule.
    Invalid {
        /// Message type.
        message_type: MessageType,
        /// Violated rule.
        violation: Violation,
        /// IPv6 source.
        source: Ipv6Addr,
        /// Link-layer source, if supplied.
        link_source: Option<MacAddr>,
        /// Observation time.
        at_ms: u64,
    },
    /// An option's contents are invalid; the option was ignored.
    InvalidOption {
        /// Message type.
        message_type: MessageType,
        /// Option type.
        option_type: u8,
        /// Decoding error.
        error: Error,
        /// IPv6 source.
        source: Ipv6Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// The link-layer source differs from the Source Link-Layer Address option.
    LinkLayerMismatch {
        /// IPv6 source.
        source: Ipv6Addr,
        /// Link-layer source.
        link_source: MacAddr,
        /// MAC in the Source Link-Layer Address option.
        option_mac: MacAddr,
        /// Observation time.
        at_ms: u64,
    },
    /// Router Advertisement from a router outside the authorized list.
    RogueRouter {
        /// Router (IPv6 source).
        router: Ipv6Addr,
        /// Observed MAC, if any.
        mac: Option<MacAddr>,
        /// Reason.
        reason: RogueReason,
        /// Observation time.
        at_ms: u64,
    },
    /// First Router Advertisement seen from this router.
    NewRouter {
        /// Router.
        router: Ipv6Addr,
        /// Observed MAC, if any.
        mac: Option<MacAddr>,
        /// Advertised router lifetime.
        router_lifetime_s: u16,
        /// Observation time.
        at_ms: u64,
    },
    /// An authorized router that was a default router now advertises
    /// router lifetime 0 (deprecation).
    RouterDeprecated {
        /// Router.
        router: Ipv6Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// Router lifetime 0 from a router that is not authorized (not in the
    /// allowlist, MAC mismatch, or unknown when no allowlist is configured).
    ZeroLifetimeFromUnauthorizedRouter {
        /// Router.
        router: Ipv6Addr,
        /// Observed MAC, if any.
        mac: Option<MacAddr>,
        /// Observation time.
        at_ms: u64,
    },
    /// A router's advertised configuration changed.
    RouterConfigChanged {
        /// Router.
        router: Ipv6Addr,
        /// What changed.
        change: ConfigChange,
        /// Observation time.
        at_ms: u64,
    },
    /// A prefix outside the expected prefix list was advertised.
    UnexpectedPrefix {
        /// Router.
        router: Ipv6Addr,
        /// Prefix.
        prefix: Ipv6Prefix,
        /// Observation time.
        at_ms: u64,
    },
    /// A known router started advertising a new prefix.
    PrefixAdded {
        /// Router.
        router: Ipv6Addr,
        /// Prefix.
        prefix: Ipv6Prefix,
        /// Valid lifetime.
        valid_lifetime_s: u32,
        /// Preferred lifetime.
        preferred_lifetime_s: u32,
        /// Observation time.
        at_ms: u64,
    },
    /// A tracked prefix's preferred lifetime dropped to 0.
    PrefixDeprecated {
        /// Router.
        router: Ipv6Addr,
        /// Prefix.
        prefix: Ipv6Prefix,
        /// Observation time.
        at_ms: u64,
    },
    /// A tracked prefix was advertised with valid lifetime 0.
    PrefixWithdrawn {
        /// Router.
        router: Ipv6Addr,
        /// Prefix.
        prefix: Ipv6Prefix,
        /// Observation time.
        at_ms: u64,
    },
    /// A Prefix Information option that hosts must ignore for SLAAC.
    InvalidPrefix {
        /// Router.
        router: Ipv6Addr,
        /// Prefix.
        prefix: Ipv6Prefix,
        /// Issue.
        issue: PrefixIssue,
        /// Observation time.
        at_ms: u64,
    },
    /// An RDNSS server outside the expected list was advertised.
    UnexpectedRdnss {
        /// Router.
        router: Ipv6Addr,
        /// Server address.
        server: Ipv6Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// MTU option below the IPv6 minimum link MTU of 1280 (RFC 8200 §5).
    MtuBelowMinimum {
        /// Router.
        router: Ipv6Addr,
        /// Advertised MTU.
        mtu: u32,
        /// Observation time.
        at_ms: u64,
    },
    /// An IPv6 address previously bound to one MAC was claimed by another
    /// (IPv6 analogue of an ARP mapping change; possible spoofing).
    NeighborMappingChanged {
        /// IPv6 address.
        ip: Ipv6Addr,
        /// MAC of the existing binding.
        previous_mac: MacAddr,
        /// MAC now claiming the address.
        observed_mac: MacAddr,
        /// Message that carried the new mapping.
        learned_from: LearnSource,
        /// Override flag for Neighbor Advertisements, `None` otherwise.
        override_flag: Option<bool>,
        /// `false` when an NA without the override flag claimed the address:
        /// hosts keep their entry (RFC 4861 §7.2.5) and so does the monitor.
        applied: bool,
        /// Observation time.
        at_ms: u64,
    },
    /// The address switched back to the MAC it had before the last change
    /// within the flip-flop window.
    NeighborFlipFlop {
        /// IPv6 address.
        ip: Ipv6Addr,
        /// MAC before this change.
        previous_mac: MacAddr,
        /// MAC now claiming the address (the one before the last change).
        observed_mac: MacAddr,
        /// Observation time.
        at_ms: u64,
    },
    /// Duplicate Address Detection conflict.
    DadConflict {
        /// Tentative address.
        target: Ipv6Addr,
        /// Conflict kind.
        kind: DadConflictKind,
        /// MAC of the probing node, if known.
        prober_mac: Option<MacAddr>,
        /// MAC of the other party (binding owner, defender or other prober).
        other_mac: Option<MacAddr>,
        /// Observation time.
        at_ms: u64,
    },
    /// Redirect from a known (authorized or previously seen) router.
    RedirectObserved {
        /// Redirecting router.
        router: Ipv6Addr,
        /// Better first hop.
        target: Ipv6Addr,
        /// Redirected destination.
        destination: Ipv6Addr,
        /// Observation time.
        at_ms: u64,
    },
    /// Redirect from a source that is not a known router (RFC 4861 §8.1
    /// requires the current first-hop router).
    RedirectFromUnknownRouter {
        /// Redirecting source.
        router: Ipv6Addr,
        /// Better first hop.
        target: Ipv6Addr,
        /// Redirected destination.
        destination: Ipv6Addr,
        /// Observation time.
        at_ms: u64,
    },
}

/// Discriminant of a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// [`Finding::Malformed`].
    Malformed,
    /// [`Finding::Invalid`].
    Invalid,
    /// [`Finding::InvalidOption`].
    InvalidOption,
    /// [`Finding::LinkLayerMismatch`].
    LinkLayerMismatch,
    /// [`Finding::RogueRouter`].
    RogueRouter,
    /// [`Finding::NewRouter`].
    NewRouter,
    /// [`Finding::RouterDeprecated`].
    RouterDeprecated,
    /// [`Finding::ZeroLifetimeFromUnauthorizedRouter`].
    ZeroLifetimeFromUnauthorizedRouter,
    /// [`Finding::RouterConfigChanged`].
    RouterConfigChanged,
    /// [`Finding::UnexpectedPrefix`].
    UnexpectedPrefix,
    /// [`Finding::PrefixAdded`].
    PrefixAdded,
    /// [`Finding::PrefixDeprecated`].
    PrefixDeprecated,
    /// [`Finding::PrefixWithdrawn`].
    PrefixWithdrawn,
    /// [`Finding::InvalidPrefix`].
    InvalidPrefix,
    /// [`Finding::UnexpectedRdnss`].
    UnexpectedRdnss,
    /// [`Finding::MtuBelowMinimum`].
    MtuBelowMinimum,
    /// [`Finding::NeighborMappingChanged`].
    NeighborMappingChanged,
    /// [`Finding::NeighborFlipFlop`].
    NeighborFlipFlop,
    /// [`Finding::DadConflict`].
    DadConflict,
    /// [`Finding::RedirectObserved`].
    RedirectObserved,
    /// [`Finding::RedirectFromUnknownRouter`].
    RedirectFromUnknownRouter,
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed neighbor discovery message",
            Self::Invalid => "invalid neighbor discovery message",
            Self::InvalidOption => "invalid neighbor discovery option",
            Self::LinkLayerMismatch => "link-layer source differs from source link-layer option",
            Self::RogueRouter => "router advertisement from unauthorized router",
            Self::NewRouter => "new router observed",
            Self::RouterDeprecated => "router deprecated itself (lifetime 0)",
            Self::ZeroLifetimeFromUnauthorizedRouter => {
                "router lifetime 0 from unauthorized router"
            }
            Self::RouterConfigChanged => "router configuration changed",
            Self::UnexpectedPrefix => "unexpected prefix advertised",
            Self::PrefixAdded => "prefix added",
            Self::PrefixDeprecated => "prefix deprecated",
            Self::PrefixWithdrawn => "prefix withdrawn",
            Self::InvalidPrefix => "invalid prefix information",
            Self::UnexpectedRdnss => "unexpected dns server advertised",
            Self::MtuBelowMinimum => "advertised mtu below 1280",
            Self::NeighborMappingChanged => "inconsistent ipv6-to-mac mapping observed",
            Self::NeighborFlipFlop => "ipv6-to-mac mapping flip-flop",
            Self::DadConflict => "duplicate address detection conflict",
            Self::RedirectObserved => "redirect observed",
            Self::RedirectFromUnknownRouter => "redirect from unknown router",
        })
    }
}

impl Finding {
    /// Kind of finding.
    #[must_use]
    pub const fn kind(&self) -> FindingKind {
        match self {
            Self::Malformed { .. } => FindingKind::Malformed,
            Self::Invalid { .. } => FindingKind::Invalid,
            Self::InvalidOption { .. } => FindingKind::InvalidOption,
            Self::LinkLayerMismatch { .. } => FindingKind::LinkLayerMismatch,
            Self::RogueRouter { .. } => FindingKind::RogueRouter,
            Self::NewRouter { .. } => FindingKind::NewRouter,
            Self::RouterDeprecated { .. } => FindingKind::RouterDeprecated,
            Self::ZeroLifetimeFromUnauthorizedRouter { .. } => {
                FindingKind::ZeroLifetimeFromUnauthorizedRouter
            }
            Self::RouterConfigChanged { .. } => FindingKind::RouterConfigChanged,
            Self::UnexpectedPrefix { .. } => FindingKind::UnexpectedPrefix,
            Self::PrefixAdded { .. } => FindingKind::PrefixAdded,
            Self::PrefixDeprecated { .. } => FindingKind::PrefixDeprecated,
            Self::PrefixWithdrawn { .. } => FindingKind::PrefixWithdrawn,
            Self::InvalidPrefix { .. } => FindingKind::InvalidPrefix,
            Self::UnexpectedRdnss { .. } => FindingKind::UnexpectedRdnss,
            Self::MtuBelowMinimum { .. } => FindingKind::MtuBelowMinimum,
            Self::NeighborMappingChanged { .. } => FindingKind::NeighborMappingChanged,
            Self::NeighborFlipFlop { .. } => FindingKind::NeighborFlipFlop,
            Self::DadConflict { .. } => FindingKind::DadConflict,
            Self::RedirectObserved { .. } => FindingKind::RedirectObserved,
            Self::RedirectFromUnknownRouter { .. } => FindingKind::RedirectFromUnknownRouter,
        }
    }

    /// Severity assigned by this crate.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Invalid {
                violation: Violation::HopLimit(_),
                ..
            } => Severity::High,
            Self::RouterConfigChanged { change, .. } => change.severity(),
            Self::RogueRouter { .. }
            | Self::UnexpectedPrefix { .. }
            | Self::UnexpectedRdnss { .. }
            | Self::NeighborFlipFlop { .. }
            | Self::RedirectFromUnknownRouter { .. } => Severity::High,
            Self::Malformed { .. }
            | Self::Invalid { .. }
            | Self::LinkLayerMismatch { .. }
            | Self::ZeroLifetimeFromUnauthorizedRouter { .. }
            | Self::InvalidPrefix { .. }
            | Self::MtuBelowMinimum { .. }
            | Self::NeighborMappingChanged { .. }
            | Self::DadConflict { .. } => Severity::Medium,
            Self::InvalidOption { .. }
            | Self::RouterDeprecated { .. }
            | Self::PrefixAdded { .. }
            | Self::PrefixDeprecated { .. }
            | Self::PrefixWithdrawn { .. }
            | Self::RedirectObserved { .. } => Severity::Low,
            Self::NewRouter { .. } => Severity::Info,
        }
    }

    /// Observation time.
    #[must_use]
    pub const fn at_ms(&self) -> u64 {
        match self {
            Self::Malformed { at_ms, .. }
            | Self::Invalid { at_ms, .. }
            | Self::InvalidOption { at_ms, .. }
            | Self::LinkLayerMismatch { at_ms, .. }
            | Self::RogueRouter { at_ms, .. }
            | Self::NewRouter { at_ms, .. }
            | Self::RouterDeprecated { at_ms, .. }
            | Self::ZeroLifetimeFromUnauthorizedRouter { at_ms, .. }
            | Self::RouterConfigChanged { at_ms, .. }
            | Self::UnexpectedPrefix { at_ms, .. }
            | Self::PrefixAdded { at_ms, .. }
            | Self::PrefixDeprecated { at_ms, .. }
            | Self::PrefixWithdrawn { at_ms, .. }
            | Self::InvalidPrefix { at_ms, .. }
            | Self::UnexpectedRdnss { at_ms, .. }
            | Self::MtuBelowMinimum { at_ms, .. }
            | Self::NeighborMappingChanged { at_ms, .. }
            | Self::NeighborFlipFlop { at_ms, .. }
            | Self::DadConflict { at_ms, .. }
            | Self::RedirectObserved { at_ms, .. }
            | Self::RedirectFromUnknownRouter { at_ms, .. } => *at_ms,
        }
    }
}

/// Fixed-capacity output buffer for up to `M` findings.
///
/// When full, further findings are counted in [`dropped`](Self::dropped);
/// nothing is discarded silently. Call [`clear`](Self::clear) after
/// consuming the contents.
#[derive(Debug, Clone)]
pub struct Findings<const M: usize> {
    items: [Option<Finding>; M],
    len: usize,
    dropped: u32,
}

impl<const M: usize> Findings<M> {
    /// Creates an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; M],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit since the last [`clear`](Self::clear).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored finding at `index`, in report order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Finding> {
        if index >= self.len {
            return None;
        }
        self.items.get(index).and_then(Option::as_ref)
    }

    /// Iterates over stored findings in report order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Returns `true` if a stored finding has the given kind.
    #[must_use]
    pub fn contains_kind(&self, kind: FindingKind) -> bool {
        self.iter().any(|f| f.kind() == kind)
    }

    /// Number of stored findings of the given kind.
    #[must_use]
    pub fn count_kind(&self, kind: FindingKind) -> usize {
        self.iter().filter(|f| f.kind() == kind).count()
    }

    /// Highest severity among stored findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }

    /// Removes all stored findings and resets the drop counter.
    pub fn clear(&mut self) {
        for slot in &mut self.items {
            *slot = None;
        }
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const M: usize> Default for Findings<M> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    const R: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);

    fn new_router(t: u64) -> Finding {
        Finding::NewRouter {
            router: R,
            mac: None,
            router_lifetime_s: 1800,
            at_ms: t,
        }
    }

    #[test]
    fn buffer_bounds_and_drops() {
        let mut out: Findings<1> = Findings::new();
        out.push(new_router(1));
        out.push(new_router(2));
        assert_eq!(out.len(), 1);
        assert_eq!(out.dropped(), 1);
        assert_eq!(out.get(0).map(Finding::at_ms), Some(1));
        assert!(out.get(1).is_none());
        assert!(out.contains_kind(FindingKind::NewRouter));
        assert_eq!(out.count_kind(FindingKind::NewRouter), 1);
        assert_eq!(out.max_severity(), Some(Severity::Info));
        out.clear();
        assert!(out.is_empty());
        assert_eq!(out.dropped(), 0);
        assert_eq!(out.max_severity(), None);
    }

    #[test]
    fn zero_capacity_buffer_counts_everything() {
        let mut out: Findings<0> = Findings::new();
        out.push(new_router(1));
        assert_eq!(out.len(), 0);
        assert_eq!(out.dropped(), 1);
    }

    #[test]
    fn severities() {
        let hop = Finding::Invalid {
            message_type: MessageType::RouterAdvertisement,
            violation: Violation::HopLimit(64),
            source: R,
            link_source: None,
            at_ms: 0,
        };
        assert_eq!(hop.severity(), Severity::High);
        let code = Finding::Invalid {
            message_type: MessageType::RouterAdvertisement,
            violation: Violation::NonZeroCode(1),
            source: R,
            link_source: None,
            at_ms: 0,
        };
        assert_eq!(code.severity(), Severity::Medium);
        let dns = Finding::RouterConfigChanged {
            router: R,
            change: ConfigChange::Dnssl,
            at_ms: 0,
        };
        assert_eq!(dns.severity(), Severity::Medium);
        let mtu = Finding::RouterConfigChanged {
            router: R,
            change: ConfigChange::Mtu { old: 1500, new: 1400 },
            at_ms: 0,
        };
        assert_eq!(mtu.severity(), Severity::Low);
        assert!(Severity::High > Severity::Medium && Severity::Low > Severity::Info);
        assert_eq!(Severity::High.to_string(), "high");
        assert!(!FindingKind::DadConflict.to_string().is_empty());
    }
}
