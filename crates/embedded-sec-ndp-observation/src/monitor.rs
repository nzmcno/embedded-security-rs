//! Passive, bounded Neighbor Discovery observation state.

use core::net::Ipv6Addr;

use crate::addr::{is_multicast, is_unspecified, Ipv6Prefix};
use crate::error::Error;
use crate::finding::{
    ConfigChange, DadConflictKind, Finding, Findings, LearnSource, PrefixIssue, RogueReason,
};
use crate::mac::MacAddr;
use crate::message::{parse_ndp, MessageType, NdpBody, NdpMessage, NeighborAdvertisement, RouterAdvertisement};
use crate::option::{LinkLayerAddr, NdOption, PrefixInformation, INFINITE_LIFETIME};
use crate::state::{
    choose_slot, elapsed_at_least, DadProbe, NeighborBinding, PrefixEntry, RouterState, Slot,
    MAX_RDNSS_PER_ROUTER,
};
use crate::validate::{validate, Ipv6Meta, Violation};

/// IPv6 minimum link MTU (RFC 8200 §5).
pub const IPV6_MIN_MTU: u32 = 1280;

/// A router the operator authorizes to send Router Advertisements
/// (passive analogue of an RA-Guard policy, RFC 6105 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorizedRouter {
    /// Router link-local source address.
    pub address: Ipv6Addr,
    /// Expected MAC; `None` accepts any MAC.
    pub mac: Option<MacAddr>,
}

impl AuthorizedRouter {
    /// Authorizes `address` with any MAC.
    #[must_use]
    pub const fn new(address: Ipv6Addr) -> Self {
        Self { address, mac: None }
    }

    /// Authorizes `address` only together with `mac`.
    #[must_use]
    pub const fn with_mac(address: Ipv6Addr, mac: MacAddr) -> Self {
        Self {
            address,
            mac: Some(mac),
        }
    }
}

/// Caller policy, passed to every observation. `None` lists disable the
/// corresponding check; `Some(&[])` means "nothing is expected".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdpPolicy<'a> {
    /// Routers allowed to send RAs. Others yield [`Finding::RogueRouter`].
    pub authorized_routers: Option<&'a [AuthorizedRouter]>,
    /// Prefixes expected in Prefix Information options (exact prefix and
    /// length). Others yield [`Finding::UnexpectedPrefix`].
    pub expected_prefixes: Option<&'a [Ipv6Prefix]>,
    /// RDNSS servers expected. Others yield [`Finding::UnexpectedRdnss`].
    pub expected_rdnss: Option<&'a [Ipv6Addr]>,
    /// Verify ICMPv6 checksums (disable when the receive path already did).
    pub verify_checksum: bool,
}

impl<'a> NdpPolicy<'a> {
    /// No allowlists, checksum verification on.
    pub const DEFAULT: Self = Self {
        authorized_routers: None,
        expected_prefixes: None,
        expected_rdnss: None,
        verify_checksum: true,
    };
}

impl Default for NdpPolicy<'_> {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Timing configuration of an [`NdpMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NdpMonitorConfig {
    /// A binding not seen for at least this long is stale: another MAC may
    /// replace it silently. `0` = never stale.
    pub neighbor_ttl_ms: u64,
    /// A change back to the previous MAC within this time after the last
    /// change is a flip-flop. `0` disables flip-flop detection.
    pub flip_flop_window_ms: u64,
    /// A router not heard for at least this long is forgotten (treated as
    /// new when it returns). `0` = never.
    pub router_ttl_ms: u64,
    /// A DAD probe stays pending for this long (inclusive).
    pub dad_window_ms: u64,
}

impl NdpMonitorConfig {
    /// Bindings never stale, 10 min flip-flop window, routers never
    /// forgotten, 3 s DAD window (RFC 4862 default: one probe after up to
    /// 1 s random delay, 1 s RetransTimer; plus margin).
    pub const DEFAULT: Self = Self {
        neighbor_ttl_ms: 0,
        flip_flop_window_ms: 600_000,
        router_ttl_ms: 0,
        dad_window_ms: 3_000,
    };
}

impl Default for NdpMonitorConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Monitor counters (saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NdpStats {
    /// Messages handed to the monitor (including ignored and malformed).
    pub messages: u64,
    /// ICMPv6 messages that are not Neighbor Discovery (ignored, no finding).
    pub ignored: u64,
    /// Messages that failed to parse.
    pub malformed: u64,
    /// Messages that failed validation.
    pub invalid: u64,
    /// Options with invalid contents.
    pub invalid_options: u64,
    /// Options of unknown type (ignored per RFC 4861 §4.6).
    pub unknown_options: u64,
    /// New neighbour bindings stored.
    pub neighbors_learned: u64,
    /// Neighbour bindings evicted (least recently seen) because the table was full.
    pub neighbor_evictions: u32,
    /// Stale bindings replaced by another MAC without a finding.
    pub stale_replacements: u32,
    /// Router entries evicted because the table was full.
    pub router_evictions: u32,
    /// Prefix entries evicted because the table was full.
    pub prefix_evictions: u32,
    /// Prefix entries found expired (valid lifetime elapsed).
    pub prefix_expirations: u32,
    /// Pending DAD probes evicted because the table was full.
    pub dad_evictions: u32,
}

impl NdpStats {
    const ZERO: Self = Self {
        messages: 0,
        ignored: 0,
        malformed: 0,
        invalid: 0,
        invalid_options: 0,
        unknown_options: 0,
        neighbors_learned: 0,
        neighbor_evictions: 0,
        stale_replacements: 0,
        router_evictions: 0,
        prefix_evictions: 0,
        prefix_expirations: 0,
        dad_evictions: 0,
    };
}

/// Result of one observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// Valid ND message; state updated, findings appended.
    Accepted(MessageType),
    /// Failed validation; reported, state unchanged.
    Invalid(MessageType, Violation),
    /// Failed to parse; reported, state unchanged.
    Malformed(Error),
    /// Not a Neighbor Discovery message (ICMPv6 type carried); no finding.
    Ignored(u8),
}

/// Facts collected from one message's options.
#[derive(Clone, Copy)]
struct OptionSummary {
    slla: Option<MacAddr>,
    tlla: Option<MacAddr>,
    mtu: Option<u32>,
    rdnss: [Ipv6Addr; MAX_RDNSS_PER_ROUTER],
    rdnss_len: u8,
    rdnss_count: u8,
    rdnss_present: bool,
    dnssl_fp: Option<u64>,
    captive_fp: Option<u64>,
    pref64: Option<Ipv6Prefix>,
}

impl OptionSummary {
    const EMPTY: Self = Self {
        slla: None,
        tlla: None,
        mtu: None,
        rdnss: [Ipv6Addr::UNSPECIFIED; MAX_RDNSS_PER_ROUTER],
        rdnss_len: 0,
        rdnss_count: 0,
        rdnss_present: false,
        dnssl_fp: None,
        captive_fp: None,
        pref64: None,
    };

    fn rdnss(&self) -> &[Ipv6Addr] {
        self.rdnss.get(..usize::from(self.rdnss_len)).unwrap_or(&[])
    }

    fn add_rdnss(&mut self, server: Ipv6Addr) {
        if self.rdnss().contains(&server) {
            return;
        }
        if let Some(slot) = self.rdnss.get_mut(usize::from(self.rdnss_len)) {
            *slot = server;
            self.rdnss_len += 1;
        }
        self.rdnss_count = self.rdnss_count.saturating_add(1);
    }
}

/// FNV-1a 64-bit over ASCII-lowercased bytes. Non-cryptographic change
/// fingerprint only (collisions can be crafted; see README limitations).
fn fnv1a_lower(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for b in bytes {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

/// Passive Neighbor Discovery monitor with up to `N` neighbour bindings,
/// `R` routers, `P` prefixes and `D` pending DAD probes.
///
/// Feed every received ICMPv6 message with its IPv6 metadata; findings are
/// appended to a caller-owned [`Findings`] buffer. The monitor never
/// generates traffic. Messages that fail parsing or validation never change
/// state.
///
/// RAM ≈ `72 × N + 192 × R + 88 × P + 40 × D + 128` bytes (estimate, not
/// measured). Each observation is O(options × (N + R + P + D)).
#[derive(Debug, Clone)]
pub struct NdpMonitor<const N: usize, const R: usize, const P: usize, const D: usize> {
    config: NdpMonitorConfig,
    neighbors: [Option<NeighborBinding>; N],
    routers: [Option<RouterState>; R],
    prefixes: [Option<PrefixEntry>; P],
    dad: [Option<DadProbe>; D],
    stats: NdpStats,
}

impl<const N: usize, const R: usize, const P: usize, const D: usize> NdpMonitor<N, R, P, D> {
    /// Creates an empty monitor.
    #[must_use]
    pub const fn new(config: NdpMonitorConfig) -> Self {
        Self {
            config,
            neighbors: [None; N],
            routers: [None; R],
            prefixes: [None; P],
            dad: [None; D],
            stats: NdpStats::ZERO,
        }
    }

    /// Configuration in use.
    #[must_use]
    pub const fn config(&self) -> &NdpMonitorConfig {
        &self.config
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> NdpStats {
        self.stats
    }

    /// Current binding for `ip`, if any (stale bindings included).
    #[must_use]
    pub fn neighbor(&self, ip: &Ipv6Addr) -> Option<&NeighborBinding> {
        self.neighbors.iter().flatten().find(|b| b.ip == *ip)
    }

    /// All bindings in slot order.
    pub fn neighbors(&self) -> impl Iterator<Item = &NeighborBinding> + '_ {
        self.neighbors.iter().flatten()
    }

    /// State of router `address`, if tracked (forgotten routers included
    /// until their slot is reused or [`expire`](Self::expire) runs).
    #[must_use]
    pub fn router(&self, address: &Ipv6Addr) -> Option<&RouterState> {
        self.routers.iter().flatten().find(|r| r.address == *address)
    }

    /// All tracked routers in slot order.
    pub fn routers(&self) -> impl Iterator<Item = &RouterState> + '_ {
        self.routers.iter().flatten()
    }

    /// All tracked prefixes in slot order.
    pub fn prefixes(&self) -> impl Iterator<Item = &PrefixEntry> + '_ {
        self.prefixes.iter().flatten()
    }

    /// Number of stored DAD probes (pending or not yet purged).
    #[must_use]
    pub fn dad_probes(&self) -> usize {
        self.dad.iter().flatten().count()
    }

    /// Removes expired state at `now_ms`: stale bindings (neighbour TTL),
    /// forgotten routers (router TTL), expired prefixes (valid lifetime),
    /// and DAD probes outside the window. Returns the number of entries
    /// removed. Deterministic; optional (lookups already ignore expired state).
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let cfg = self.config;
        let mut removed = 0_usize;
        for slot in &mut self.neighbors {
            if slot.is_some_and(|b| elapsed_at_least(now_ms, b.last_seen_ms, cfg.neighbor_ttl_ms)) {
                *slot = None;
                removed += 1;
            }
        }
        for slot in &mut self.routers {
            if slot.is_some_and(|r| elapsed_at_least(now_ms, r.last_seen_ms, cfg.router_ttl_ms)) {
                *slot = None;
                removed += 1;
            }
        }
        for slot in &mut self.prefixes {
            if slot.is_some_and(|p| p.is_expired(now_ms)) {
                *slot = None;
                removed += 1;
                self.stats.prefix_expirations = self.stats.prefix_expirations.saturating_add(1);
            }
        }
        for slot in &mut self.dad {
            if slot.is_some_and(|p| now_ms.saturating_sub(p.at_ms) > cfg.dad_window_ms) {
                *slot = None;
                removed += 1;
            }
        }
        removed
    }

    /// Parses, validates and observes one ICMPv6 message.
    ///
    /// `icmp` is the complete ICMPv6 message (type octet to end of the IPv6
    /// payload); `meta` describes the carrying IPv6 packet. Non-ND ICMPv6
    /// types are counted and ignored without a finding.
    pub fn observe<const M: usize>(
        &mut self,
        policy: &NdpPolicy<'_>,
        icmp: &[u8],
        meta: &Ipv6Meta,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Outcome {
        match parse_ndp(icmp) {
            Ok(message) => self.observe_message(policy, &message, meta, now_ms, out),
            Err(Error::NotNeighborDiscovery(icmp_type)) => {
                self.stats.messages = self.stats.messages.saturating_add(1);
                self.stats.ignored = self.stats.ignored.saturating_add(1);
                Outcome::Ignored(icmp_type)
            }
            Err(error) => {
                self.stats.messages = self.stats.messages.saturating_add(1);
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                out.push(Finding::Malformed {
                    icmp_type: icmp.first().copied().unwrap_or(0),
                    error,
                    source: meta.source,
                    at_ms: now_ms,
                });
                Outcome::Malformed(error)
            }
        }
    }

    /// Validates and observes an already parsed message.
    pub fn observe_message<const M: usize>(
        &mut self,
        policy: &NdpPolicy<'_>,
        message: &NdpMessage<'_>,
        meta: &Ipv6Meta,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Outcome {
        self.stats.messages = self.stats.messages.saturating_add(1);
        let message_type = message.message_type();
        if let Err(violation) = validate(message, meta, policy.verify_checksum) {
            self.stats.invalid = self.stats.invalid.saturating_add(1);
            out.push(Finding::Invalid {
                message_type,
                violation,
                source: meta.source,
                link_source: meta.link_source,
                at_ms: now_ms,
            });
            return Outcome::Invalid(message_type, violation);
        }
        let summary = self.scan_options(message, meta.source, now_ms, out);
        match message.body {
            NdpBody::RouterSolicitation => {
                if !is_unspecified(&meta.source) {
                    self.check_link_layer(meta, &summary, now_ms, out);
                    if let Some(mac) = summary.slla {
                        self.learn(meta.source, mac, LearnSource::RouterSolicitation, None, now_ms, out);
                    }
                }
            }
            NdpBody::RouterAdvertisement(ra) => {
                self.observe_ra(policy, message, &ra, meta, &summary, now_ms, out);
                // RA source link-layer option binds the router's link-local
                // address (RFC 4861 §6.3.4), as documented in the README.
                if let Some(mac) = summary.slla {
                    self.learn(meta.source, mac, LearnSource::RouterAdvertisement, None, now_ms, out);
                }
            }
            NdpBody::NeighborSolicitation { target } => {
                if is_unspecified(&meta.source) {
                    self.observe_dad_probe(target, meta.link_source, now_ms, out);
                } else {
                    self.check_link_layer(meta, &summary, now_ms, out);
                    if let Some(mac) = summary.slla {
                        self.learn(meta.source, mac, LearnSource::NeighborSolicitation, None, now_ms, out);
                    }
                }
            }
            NdpBody::NeighborAdvertisement(na) => {
                self.observe_na(&na, meta, &summary, now_ms, out);
            }
            NdpBody::Redirect {
                target,
                destination,
            } => {
                self.observe_redirect(policy, meta.source, target, destination, now_ms, out);
            }
        }
        Outcome::Accepted(message_type)
    }

    fn scan_options<const M: usize>(
        &mut self,
        message: &NdpMessage<'_>,
        source: Ipv6Addr,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> OptionSummary {
        let message_type = message.message_type();
        let mut s = OptionSummary::EMPTY;
        for raw in message.options() {
            let decoded = match raw.decode() {
                Ok(option) => option,
                Err(error) => {
                    self.report_invalid_option(message_type, raw.option_type(), error, source, now_ms, out);
                    continue;
                }
            };
            match decoded {
                NdOption::SourceLinkLayer(LinkLayerAddr::Ethernet(mac)) => {
                    if s.slla.is_none() {
                        s.slla = Some(mac);
                    }
                }
                NdOption::TargetLinkLayer(LinkLayerAddr::Ethernet(mac)) => {
                    if s.tlla.is_none() {
                        s.tlla = Some(mac);
                    }
                }
                NdOption::Mtu(mtu) => {
                    if s.mtu.is_none() {
                        s.mtu = Some(mtu);
                    }
                }
                NdOption::Rdnss(rdnss) => {
                    s.rdnss_present = true;
                    if rdnss.lifetime_s() != 0 {
                        for server in rdnss.addresses() {
                            s.add_rdnss(server);
                        }
                    }
                }
                NdOption::Dnssl(dnssl) => match dnssl.validate() {
                    Err(error) => {
                        self.report_invalid_option(message_type, raw.option_type(), error, source, now_ms, out);
                    }
                    Ok(_) => {
                        let mut fp = s.dnssl_fp.unwrap_or(0);
                        if dnssl.lifetime_s() != 0 {
                            for name in dnssl.names().flatten() {
                                fp = fp.wrapping_add(fnv1a_lower(name.wire()));
                            }
                        }
                        s.dnssl_fp = Some(fp);
                    }
                },
                NdOption::CaptivePortal(portal) => {
                    if s.captive_fp.is_none() {
                        s.captive_fp = Some(fnv1a_lower(portal.uri()));
                    }
                }
                NdOption::Pref64(pref64) => {
                    if s.pref64.is_none() && pref64.lifetime_s != 0 {
                        s.pref64 = Some(pref64.prefix);
                    }
                }
                NdOption::Unknown { .. } => {
                    self.stats.unknown_options = self.stats.unknown_options.saturating_add(1);
                }
                _ => {}
            }
        }
        s
    }

    fn report_invalid_option<const M: usize>(
        &mut self,
        message_type: MessageType,
        option_type: u8,
        error: Error,
        source: Ipv6Addr,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        self.stats.invalid_options = self.stats.invalid_options.saturating_add(1);
        out.push(Finding::InvalidOption {
            message_type,
            option_type,
            error,
            source,
            at_ms: now_ms,
        });
    }

    fn check_link_layer<const M: usize>(
        &self,
        meta: &Ipv6Meta,
        summary: &OptionSummary,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        if let (Some(link_source), Some(option_mac)) = (meta.link_source, summary.slla) {
            if link_source != option_mac {
                out.push(Finding::LinkLayerMismatch {
                    source: meta.source,
                    link_source,
                    option_mac,
                    at_ms: now_ms,
                });
            }
        }
    }

    // ----- routers and prefixes -------------------------------------------

    fn router_expired(&self, r: &RouterState, now_ms: u64) -> bool {
        elapsed_at_least(now_ms, r.last_seen_ms, self.config.router_ttl_ms)
    }

    /// Slot of `address` (expired or not) and its live state.
    fn router_lookup(&self, address: &Ipv6Addr, now_ms: u64) -> (Option<usize>, Option<RouterState>) {
        let index = self
            .routers
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|r| r.address == *address));
        let live = index
            .and_then(|i| self.routers.get(i).copied().flatten())
            .filter(|r| !self.router_expired(r, now_ms));
        (index, live)
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_ra<const M: usize>(
        &mut self,
        policy: &NdpPolicy<'_>,
        message: &NdpMessage<'_>,
        ra: &RouterAdvertisement,
        meta: &Ipv6Meta,
        s: &OptionSummary,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let router = meta.source;
        self.check_link_layer(meta, s, now_ms, out);
        let observed_mac = meta.link_source.or(s.slla);
        let (index, previous) = self.router_lookup(&router, now_ms);

        let authorized = match policy.authorized_routers {
            None => previous.is_some(),
            Some(list) => match list.iter().find(|r| r.address == router) {
                None => {
                    out.push(Finding::RogueRouter {
                        router,
                        mac: observed_mac,
                        reason: RogueReason::NotAllowlisted,
                        at_ms: now_ms,
                    });
                    false
                }
                Some(entry) => match entry.mac {
                    None => true,
                    Some(expected) => {
                        let mismatch = [meta.link_source, s.slla]
                            .into_iter()
                            .flatten()
                            .find(|m| *m != expected);
                        match mismatch {
                            Some(observed) => {
                                out.push(Finding::RogueRouter {
                                    router,
                                    mac: Some(observed),
                                    reason: RogueReason::MacMismatch { expected, observed },
                                    at_ms: now_ms,
                                });
                                false
                            }
                            None => true,
                        }
                    }
                },
            },
        };

        if ra.router_lifetime_s == 0 {
            if authorized {
                if previous.is_some_and(|p| p.router_lifetime_s > 0) {
                    out.push(Finding::RouterDeprecated {
                        router,
                        at_ms: now_ms,
                    });
                }
            } else {
                out.push(Finding::ZeroLifetimeFromUnauthorizedRouter {
                    router,
                    mac: observed_mac,
                    at_ms: now_ms,
                });
            }
        }

        match &previous {
            None => out.push(Finding::NewRouter {
                router,
                mac: observed_mac,
                router_lifetime_s: ra.router_lifetime_s,
                at_ms: now_ms,
            }),
            Some(p) => compare_config(p, ra, s, now_ms, out),
        }

        if let Some(mtu) = s.mtu {
            if mtu < IPV6_MIN_MTU {
                out.push(Finding::MtuBelowMinimum {
                    router,
                    mtu,
                    at_ms: now_ms,
                });
            }
        }

        // Second pass over the options: every RDNSS address (not only the
        // stored ones) against the allowlist, and every Prefix Information.
        for raw in message.options() {
            match raw.decode() {
                Ok(NdOption::Rdnss(rdnss)) => {
                    if let Some(expected) = policy.expected_rdnss {
                        if rdnss.lifetime_s() != 0 {
                            for server in rdnss.addresses() {
                                if !expected.contains(&server) {
                                    out.push(Finding::UnexpectedRdnss {
                                        router,
                                        server,
                                        at_ms: now_ms,
                                    });
                                }
                            }
                        }
                    }
                }
                Ok(NdOption::PrefixInformation(pio)) => {
                    self.observe_prefix(policy, router, previous.is_some(), &pio, now_ms, out);
                }
                _ => {}
            }
        }

        let state = RouterState {
            address: router,
            mac: observed_mac.or(previous.and_then(|p| p.mac)),
            authorized,
            first_seen_ms: previous.map_or(now_ms, |p| p.first_seen_ms),
            last_seen_ms: now_ms,
            router_lifetime_s: ra.router_lifetime_s,
            managed: ra.managed,
            other: ra.other,
            preference: ra.preference.effective(),
            cur_hop_limit: if ra.cur_hop_limit != 0 {
                ra.cur_hop_limit
            } else {
                previous.map_or(0, |p| p.cur_hop_limit)
            },
            mtu: s.mtu.or(previous.and_then(|p| p.mtu)),
            rdnss: match (&previous, s.rdnss_present) {
                (Some(p), false) => p.rdnss,
                _ => s.rdnss,
            },
            rdnss_len: match (&previous, s.rdnss_present) {
                (Some(p), false) => p.rdnss_len,
                _ => s.rdnss_len,
            },
            rdnss_count: match (&previous, s.rdnss_present) {
                (Some(p), false) => p.rdnss_count,
                _ => s.rdnss_count,
            },
            rdnss_seen: s.rdnss_present || previous.is_some_and(|p| p.rdnss_seen),
            dnssl_fp: s.dnssl_fp.or(previous.and_then(|p| p.dnssl_fp)),
            captive_fp: s.captive_fp.or(previous.and_then(|p| p.captive_fp)),
            pref64: s.pref64.or(previous.and_then(|p| p.pref64)),
        };
        let target = match index {
            Some(i) => Some(i),
            None => {
                let ttl = self.config.router_ttl_ms;
                let slot = choose_slot(
                    &self.routers,
                    |r: &RouterState| elapsed_at_least(now_ms, r.last_seen_ms, ttl),
                    |r: &RouterState| r.last_seen_ms,
                );
                if let Some(Slot::Evicted(_)) = slot {
                    self.stats.router_evictions = self.stats.router_evictions.saturating_add(1);
                }
                slot.map(Slot::index)
            }
        };
        if let Some(slot) = target.and_then(|i| self.routers.get_mut(i)) {
            *slot = Some(state);
        }
    }

    fn observe_prefix<const M: usize>(
        &mut self,
        policy: &NdpPolicy<'_>,
        router: Ipv6Addr,
        router_known: bool,
        pio: &PrefixInformation,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let prefix = pio.prefix;
        if prefix.is_link_local() {
            out.push(Finding::InvalidPrefix {
                router,
                prefix,
                issue: PrefixIssue::LinkLocal,
                at_ms: now_ms,
            });
            return;
        }
        if pio.preferred_exceeds_valid() {
            out.push(Finding::InvalidPrefix {
                router,
                prefix,
                issue: PrefixIssue::PreferredExceedsValid,
                at_ms: now_ms,
            });
            return;
        }
        if let Some(expected) = policy.expected_prefixes {
            if !expected.contains(&prefix) {
                out.push(Finding::UnexpectedPrefix {
                    router,
                    prefix,
                    at_ms: now_ms,
                });
            }
        }

        let index = self.prefixes.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|e| e.router == router && e.prefix == prefix)
        });
        let stored = index.and_then(|i| self.prefixes.get(i).copied().flatten());
        let live = stored.filter(|e| !e.is_expired(now_ms));
        if stored.is_some() && live.is_none() {
            self.stats.prefix_expirations = self.stats.prefix_expirations.saturating_add(1);
        }
        let expires_at_ms = if pio.valid_lifetime_s == INFINITE_LIFETIME {
            None
        } else {
            Some(now_ms.saturating_add(u64::from(pio.valid_lifetime_s).saturating_mul(1000)))
        };

        match live {
            None => {
                if pio.valid_lifetime_s == 0 {
                    // Nothing tracked to withdraw; drop an expired leftover.
                    if let Some(slot) = index.and_then(|i| self.prefixes.get_mut(i)) {
                        *slot = None;
                    }
                    return;
                }
                if router_known {
                    out.push(Finding::PrefixAdded {
                        router,
                        prefix,
                        valid_lifetime_s: pio.valid_lifetime_s,
                        preferred_lifetime_s: pio.preferred_lifetime_s,
                        at_ms: now_ms,
                    });
                }
                let entry = PrefixEntry {
                    router,
                    prefix,
                    on_link: pio.on_link,
                    autonomous: pio.autonomous,
                    valid_lifetime_s: pio.valid_lifetime_s,
                    preferred_lifetime_s: pio.preferred_lifetime_s,
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    expires_at_ms,
                };
                let target = match index {
                    Some(i) => Some(i),
                    None => {
                        let slot = choose_slot(
                            &self.prefixes,
                            |e: &PrefixEntry| e.is_expired(now_ms),
                            |e: &PrefixEntry| e.last_seen_ms,
                        );
                        match slot {
                            Some(Slot::Evicted(_)) => {
                                self.stats.prefix_evictions =
                                    self.stats.prefix_evictions.saturating_add(1);
                            }
                            Some(Slot::Expired(_)) => {
                                self.stats.prefix_expirations =
                                    self.stats.prefix_expirations.saturating_add(1);
                            }
                            _ => {}
                        }
                        slot.map(Slot::index)
                    }
                };
                if let Some(slot) = target.and_then(|i| self.prefixes.get_mut(i)) {
                    *slot = Some(entry);
                }
            }
            Some(existing) => {
                let Some(i) = index else { return };
                if pio.valid_lifetime_s == 0 {
                    out.push(Finding::PrefixWithdrawn {
                        router,
                        prefix,
                        at_ms: now_ms,
                    });
                    if let Some(slot) = self.prefixes.get_mut(i) {
                        *slot = None;
                    }
                    return;
                }
                if pio.preferred_lifetime_s == 0 && existing.preferred_lifetime_s != 0 {
                    out.push(Finding::PrefixDeprecated {
                        router,
                        prefix,
                        at_ms: now_ms,
                    });
                }
                if let Some(Some(e)) = self.prefixes.get_mut(i) {
                    e.on_link = pio.on_link;
                    e.autonomous = pio.autonomous;
                    e.valid_lifetime_s = pio.valid_lifetime_s;
                    e.preferred_lifetime_s = pio.preferred_lifetime_s;
                    e.last_seen_ms = now_ms;
                    e.expires_at_ms = expires_at_ms;
                }
            }
        }
    }

    fn observe_redirect<const M: usize>(
        &self,
        policy: &NdpPolicy<'_>,
        source: Ipv6Addr,
        target: Ipv6Addr,
        destination: Ipv6Addr,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let known = match policy.authorized_routers {
            Some(list) => list.iter().any(|r| r.address == source),
            None => self.router_lookup(&source, now_ms).1.is_some(),
        };
        out.push(if known {
            Finding::RedirectObserved {
                router: source,
                target,
                destination,
                at_ms: now_ms,
            }
        } else {
            Finding::RedirectFromUnknownRouter {
                router: source,
                target,
                destination,
                at_ms: now_ms,
            }
        });
    }

    // ----- neighbours and DAD ---------------------------------------------

    fn neighbor_stale(&self, b: &NeighborBinding, now_ms: u64) -> bool {
        elapsed_at_least(now_ms, b.last_seen_ms, self.config.neighbor_ttl_ms)
    }

    fn observe_na<const M: usize>(
        &mut self,
        na: &NeighborAdvertisement,
        meta: &Ipv6Meta,
        s: &OptionSummary,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let window = self.config.dad_window_ms;
        let pending = self
            .dad
            .iter()
            .flatten()
            .find(|p| p.target == na.target && now_ms.saturating_sub(p.at_ms) <= window)
            .copied();
        if let Some(probe) = pending {
            let defender = s.tlla.or(meta.link_source);
            if defender.is_none() || defender != probe.prober {
                out.push(Finding::DadConflict {
                    target: na.target,
                    kind: DadConflictKind::Defended,
                    prober_mac: probe.prober,
                    other_mac: defender,
                    at_ms: now_ms,
                });
            }
        }
        if let Some(mac) = s.tlla {
            self.learn(
                na.target,
                mac,
                LearnSource::NeighborAdvertisement,
                Some(na.override_flag),
                now_ms,
                out,
            );
        }
    }

    fn observe_dad_probe<const M: usize>(
        &mut self,
        target: Ipv6Addr,
        prober: Option<MacAddr>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        if let Some(b) = self.neighbor(&target).copied() {
            if !self.neighbor_stale(&b, now_ms) && prober != Some(b.mac) {
                out.push(Finding::DadConflict {
                    target,
                    kind: DadConflictKind::AddressInUse,
                    prober_mac: prober,
                    other_mac: Some(b.mac),
                    at_ms: now_ms,
                });
            }
        }
        let window = self.config.dad_window_ms;
        let index = self
            .dad
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|p| p.target == target));
        let live = index
            .and_then(|i| self.dad.get(i).copied().flatten())
            .filter(|p| now_ms.saturating_sub(p.at_ms) <= window);
        if let Some(p) = live {
            if let (Some(earlier), Some(now_prober)) = (p.prober, prober) {
                if earlier != now_prober {
                    out.push(Finding::DadConflict {
                        target,
                        kind: DadConflictKind::SimultaneousProbe,
                        prober_mac: prober,
                        other_mac: p.prober,
                        at_ms: now_ms,
                    });
                }
            }
        }
        let probe = DadProbe {
            target,
            prober,
            at_ms: now_ms,
        };
        let slot_index = match index {
            Some(i) => Some(i),
            None => {
                let slot = choose_slot(
                    &self.dad,
                    |p: &DadProbe| now_ms.saturating_sub(p.at_ms) > window,
                    |p: &DadProbe| p.at_ms,
                );
                if let Some(Slot::Evicted(_)) = slot {
                    self.stats.dad_evictions = self.stats.dad_evictions.saturating_add(1);
                }
                slot.map(Slot::index)
            }
        };
        if let Some(slot) = slot_index.and_then(|i| self.dad.get_mut(i)) {
            *slot = Some(probe);
        }
    }

    /// Records an IPv6-to-MAC mapping and reports inconsistencies.
    fn learn<const M: usize>(
        &mut self,
        ip: Ipv6Addr,
        mac: MacAddr,
        learned_from: LearnSource,
        override_flag: Option<bool>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        if is_unspecified(&ip) || is_multicast(&ip) || !mac.is_valid_unicast() {
            return;
        }
        let index = self
            .neighbors
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|b| b.ip == ip));
        if let Some(i) = index {
            let Some(existing) = self.neighbors.get(i).copied().flatten() else {
                return;
            };
            if existing.mac == mac {
                if let Some(Some(b)) = self.neighbors.get_mut(i) {
                    if now_ms > b.last_seen_ms {
                        b.last_seen_ms = now_ms;
                    }
                    b.learned_from = learned_from;
                }
                return;
            }
            if self.neighbor_stale(&existing, now_ms) {
                if let Some(slot) = self.neighbors.get_mut(i) {
                    *slot = Some(NeighborBinding {
                        ip,
                        mac,
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        learned_from,
                        previous_mac: Some(existing.mac),
                        changed_at_ms: existing.changed_at_ms,
                        changes: existing.changes,
                    });
                }
                self.stats.stale_replacements = self.stats.stale_replacements.saturating_add(1);
                return;
            }
            if override_flag == Some(false) {
                // RFC 4861 §7.2.5: without O, an existing different entry is
                // not replaced; report the conflicting claim only.
                out.push(Finding::NeighborMappingChanged {
                    ip,
                    previous_mac: existing.mac,
                    observed_mac: mac,
                    learned_from,
                    override_flag,
                    applied: false,
                    at_ms: now_ms,
                });
                return;
            }
            let window = self.config.flip_flop_window_ms;
            let flip_flop = window != 0
                && existing.previous_mac == Some(mac)
                && existing
                    .changed_at_ms
                    .is_some_and(|t| now_ms.saturating_sub(t) <= window);
            if flip_flop {
                out.push(Finding::NeighborFlipFlop {
                    ip,
                    previous_mac: existing.mac,
                    observed_mac: mac,
                    at_ms: now_ms,
                });
            } else {
                out.push(Finding::NeighborMappingChanged {
                    ip,
                    previous_mac: existing.mac,
                    observed_mac: mac,
                    learned_from,
                    override_flag,
                    applied: true,
                    at_ms: now_ms,
                });
            }
            if let Some(slot) = self.neighbors.get_mut(i) {
                *slot = Some(NeighborBinding {
                    ip,
                    mac,
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    learned_from,
                    previous_mac: Some(existing.mac),
                    changed_at_ms: Some(now_ms),
                    changes: existing.changes.saturating_add(1),
                });
            }
            return;
        }

        let ttl = self.config.neighbor_ttl_ms;
        let slot = choose_slot(
            &self.neighbors,
            |b: &NeighborBinding| elapsed_at_least(now_ms, b.last_seen_ms, ttl),
            |b: &NeighborBinding| b.last_seen_ms,
        );
        if let Some(Slot::Evicted(_)) = slot {
            self.stats.neighbor_evictions = self.stats.neighbor_evictions.saturating_add(1);
        }
        if let Some(entry) = slot.and_then(|s| self.neighbors.get_mut(s.index())) {
            *entry = Some(NeighborBinding {
                ip,
                mac,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                learned_from,
                previous_mac: None,
                changed_at_ms: None,
                changes: 0,
            });
            self.stats.neighbors_learned = self.stats.neighbors_learned.saturating_add(1);
        }
    }
}

/// Compares a router's previous state with a new RA; absent options are not
/// treated as removals (RFC 4861 §6.2.3 allows splitting options across RAs).
fn compare_config<const M: usize>(
    p: &RouterState,
    ra: &RouterAdvertisement,
    s: &OptionSummary,
    now_ms: u64,
    out: &mut Findings<M>,
) {
    let router = p.address;
    let mut report = |change: ConfigChange| {
        out.push(Finding::RouterConfigChanged {
            router,
            change,
            at_ms: now_ms,
        });
    };
    if p.managed != ra.managed {
        report(ConfigChange::ManagedFlag {
            old: p.managed,
            new: ra.managed,
        });
    }
    if p.other != ra.other {
        report(ConfigChange::OtherFlag {
            old: p.other,
            new: ra.other,
        });
    }
    let new_pref = ra.preference.effective();
    if p.router_lifetime_s != 0 && ra.router_lifetime_s != 0 && p.preference != new_pref {
        report(ConfigChange::Preference {
            old: p.preference,
            new: new_pref,
        });
    }
    if p.cur_hop_limit != 0 && ra.cur_hop_limit != 0 && p.cur_hop_limit != ra.cur_hop_limit {
        report(ConfigChange::CurHopLimit {
            old: p.cur_hop_limit,
            new: ra.cur_hop_limit,
        });
    }
    if let (Some(old), Some(new)) = (p.mtu, s.mtu) {
        if old != new {
            report(ConfigChange::Mtu { old, new });
        }
    }
    if s.rdnss_present && p.rdnss_seen {
        let old = p.rdnss();
        let first_new = s.rdnss().iter().copied().find(|a| !old.contains(a));
        if first_new.is_some() || p.rdnss_count != s.rdnss_count {
            report(ConfigChange::Rdnss {
                old_count: p.rdnss_count,
                new_count: s.rdnss_count,
                first_new,
            });
        }
    }
    if let (Some(old), Some(new)) = (p.dnssl_fp, s.dnssl_fp) {
        if old != new {
            report(ConfigChange::Dnssl);
        }
    }
    if let (Some(old), Some(new)) = (p.captive_fp, s.captive_fp) {
        if old != new {
            report(ConfigChange::CaptivePortal);
        }
    }
    if let (Some(old), Some(new)) = (p.pref64, s.pref64) {
        if old != new {
            report(ConfigChange::Pref64 { old, new });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_case_insensitive() {
        assert_eq!(fnv1a_lower(b"\x07Example\x03org\x00"), fnv1a_lower(b"\x07example\x03ORG\x00"));
        assert_ne!(fnv1a_lower(b"a"), fnv1a_lower(b"b"));
        // FNV-1a 64 offset basis for empty input (published FNV parameters).
        assert_eq!(fnv1a_lower(b""), 0xCBF2_9CE4_8422_2325);
    }

    #[test]
    fn summary_rdnss_dedup_and_capacity() {
        let mut s = OptionSummary::EMPTY;
        for i in 0..6_u16 {
            s.add_rdnss(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, i));
            s.add_rdnss(Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, i)); // duplicate
        }
        assert_eq!(s.rdnss().len(), MAX_RDNSS_PER_ROUTER);
        // 4 stored distinct + 2 × 2 beyond capacity (duplicates there are
        // not detectable without storage, documented approximation).
        assert_eq!(s.rdnss_count, 8);
    }

    #[test]
    fn zero_capacity_monitor_never_panics() {
        let mut m: NdpMonitor<0, 0, 0, 0> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
        let mut out: Findings<4> = Findings::new();
        let mac = MacAddr([2, 0, 0, 0, 0, 1]);
        let ip = Ipv6Addr::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1);
        m.learn(ip, mac, LearnSource::NeighborAdvertisement, Some(true), 0, &mut out);
        m.observe_dad_probe(ip, Some(mac), 0, &mut out);
        assert_eq!(m.neighbors().count(), 0);
        assert_eq!(m.dad_probes(), 0);
        assert_eq!(m.expire(10), 0);
    }
}
