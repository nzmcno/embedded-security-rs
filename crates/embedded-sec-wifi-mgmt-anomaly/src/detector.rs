//! Stateful detector with const-generic bounded tables.
//!
//! - `BSS`: per-BSSID beacon state (TSF, interval, security, MFPR) used for
//!   beacon anomalies, advertised-PMF knowledge and finding suppression.
//! - `TX`: flood counters keyed by BSSID or transmitter ([`FloodKey`]).
//! - `W`: per-key history capacity of each sliding window (the last `W`
//!   teardown timestamps are kept, so thresholds up to `W` are exact).
//! - `RC`: reason-code histogram buckets.
//!
//! All tables are unsorted fixed arrays scanned linearly; eviction picks the
//! least recently seen entry (ties → smallest MAC address) and expiry is an
//! explicit [`Detector::expire`] call. The detector never reads a clock.

use core::fmt;

use crate::body::{BeaconInfo, BodyView, SecurityClass, Teardown, TeardownKind};
use crate::config::{DetectorConfig, FloodKey};
use crate::error::{ConfigError, ParseError};
use crate::finding::{Finding, FindingKind, FrameClass, ObserveReport, MAX_FINDINGS_PER_FRAME};
use crate::frame::{MgmtFrame, MgmtHeader};
use crate::mac::MacAddr;
use crate::policy::{PmfSource, Policy};
use crate::reason::ReasonCode;
use crate::stats::{bump, DetectorStats, ReasonStats};

/// Receive metadata supplied by the caller with each frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RxMeta {
    /// Caller clock in milliseconds (monotonic; extend 32-bit hardware
    /// timestamps before passing them in).
    pub timestamp_ms: u64,
    /// Channel the frame was received on (0 = unknown).
    pub channel: u8,
    /// Received signal strength (dBm).
    pub rssi_dbm: i8,
}

impl RxMeta {
    /// Builds receive metadata.
    #[must_use]
    pub const fn new(timestamp_ms: u64, channel: u8, rssi_dbm: i8) -> Self {
        Self {
            timestamp_ms,
            channel,
            rssi_dbm,
        }
    }
}

/// What the detector remembers about one BSSID (from Beacons / Probe Responses).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BssState {
    /// BSSID (redacted in `Debug`).
    pub bssid: MacAddr,
    /// Detector time of the first sighting (rebased on a clock reset).
    pub first_seen_ms: u64,
    /// Detector time of the latest sighting.
    pub last_seen_ms: u64,
    /// Latest TSF (µs).
    pub tsf: u64,
    /// Latest Beacon Interval (TU).
    pub beacon_interval: u16,
    /// Latest DS Parameter Set channel.
    pub ds_channel: Option<u8>,
    /// Latest security class.
    pub security: SecurityClass,
    /// Latest advertised MFPR bit.
    pub mfpr: bool,
    /// TSF regressions beyond tolerance seen for this BSSID (saturating).
    pub tsf_regressions: u16,
}

#[derive(Clone, Copy)]
struct BssSlot {
    state: BssState,
    /// Bit per BSS-scoped finding kind already reported in this period.
    reported: u8,
    /// Start of the current suppression period.
    reported_since_ms: u64,
}

/// Last `W` timestamps of one key.
#[derive(Clone, Copy)]
struct Ring<const W: usize> {
    times: [u64; W],
    head: usize,
    len: usize,
}

impl<const W: usize> Ring<W> {
    const EMPTY: Self = Self {
        times: [0; W],
        head: 0,
        len: 0,
    };

    fn push(&mut self, t: u64) {
        let Some(slot) = self.times.get_mut(self.head) else {
            return; // W == 0
        };
        *slot = t;
        let next = self.head.saturating_add(1);
        self.head = if next >= W { 0 } else { next };
        if self.len < W {
            self.len += 1;
        }
    }

    /// Stored timestamps `t` with `now - t < window`. While the ring is not
    /// full, entries occupy indices `0..len`; once full, all `W` are valid.
    fn count_within(&self, now: u64, window: u64) -> usize {
        self.times
            .iter()
            .take(self.len)
            .filter(|&&t| now.saturating_sub(t) < window)
            .count()
    }
}

#[derive(Clone, Copy)]
struct FloodEntry<const W: usize> {
    key: MacAddr,
    last_seen_ms: u64,
    all: Ring<W>,
    group: Ring<W>,
    last_alert_ms: Option<u64>,
    last_group_alert_ms: Option<u64>,
    last_unprotected_alert_ms: Option<u64>,
}

impl<const W: usize> FloodEntry<W> {
    const fn new(key: MacAddr, now: u64) -> Self {
        Self {
            key,
            last_seen_ms: now,
            all: Ring::EMPTY,
            group: Ring::EMPTY,
            last_alert_ms: None,
            last_group_alert_ms: None,
            last_unprotected_alert_ms: None,
        }
    }
}

/// Candidate findings for one frame before suppression.
struct Candidates {
    items: [Option<FindingKind>; MAX_FINDINGS_PER_FRAME],
    len: usize,
}

impl Candidates {
    const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS_PER_FRAME],
            len: 0,
        }
    }

    fn push(&mut self, kind: FindingKind) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(kind);
            self.len += 1;
        }
    }
}

/// `true` when no alert was raised yet or the last one is at least
/// `interval` old.
fn alert_due(last: Option<u64>, now: u64, interval: u64) -> bool {
    match last {
        None => true,
        Some(t) => now.saturating_sub(t) >= interval,
    }
}

/// Index of the occupied entry with the smallest `(last_seen, address)`.
fn lru_index(items: impl Iterator<Item = Option<(u64, MacAddr)>>) -> Option<usize> {
    let mut best: Option<(usize, (u64, MacAddr))> = None;
    for (i, item) in items.enumerate() {
        let Some(key) = item else {
            continue;
        };
        match best {
            Some((_, b)) if b <= key => {}
            _ => best = Some((i, key)),
        }
    }
    best.map(|(i, _)| i)
}

/// Bounded management-frame anomaly detector.
///
/// RAM is roughly `BSS · 64 + TX · (2 · (8 · W + 16) + 56) + RC · 12 + 200`
/// bytes (estimate, not measured). See the crate documentation for the
/// detection rules.
#[derive(Clone)]
pub struct Detector<const BSS: usize, const TX: usize, const W: usize, const RC: usize> {
    config: DetectorConfig,
    now_ms: Option<u64>,
    bss: [Option<BssSlot>; BSS],
    floods: [Option<FloodEntry<W>>; TX],
    reasons: ReasonStats<RC>,
    stats: DetectorStats,
}

/// A detector sized for a small sensor: 32 BSSIDs, 8 flood keys, 16-frame
/// windows, 16 reason-code buckets (≈ 5 KiB, estimate).
pub type DefaultDetector = Detector<32, 8, 16, 16>;

impl<const BSS: usize, const TX: usize, const W: usize, const RC: usize> Detector<BSS, TX, W, RC> {
    /// Creates a detector.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the window is 0 or a threshold is 0 or exceeds `W`.
    pub fn new(config: DetectorConfig) -> Result<Self, ConfigError> {
        config.validate(W)?;
        Ok(Self {
            config,
            now_ms: None,
            bss: [None; BSS],
            floods: [None; TX],
            reasons: ReasonStats::new(),
            stats: DetectorStats::default(),
        })
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &DetectorConfig {
        &self.config
    }

    /// Latest detector time (ms), `None` before the first analysed frame.
    #[must_use]
    pub const fn now_ms(&self) -> Option<u64> {
        self.now_ms
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> &DetectorStats {
        &self.stats
    }

    /// Reason-code histogram.
    #[must_use]
    pub const fn reason_stats(&self) -> &ReasonStats<RC> {
        &self.reasons
    }

    /// Tracked BSS entries (table order, not sorted).
    pub fn bss(&self) -> impl Iterator<Item = &BssState> + '_ {
        self.bss.iter().flatten().map(|s| &s.state)
    }

    /// State for one BSSID.
    #[must_use]
    pub fn bss_state(&self, bssid: &MacAddr) -> Option<&BssState> {
        self.bss().find(|s| s.bssid == *bssid)
    }

    /// Number of tracked BSS entries.
    #[must_use]
    pub fn bss_len(&self) -> usize {
        self.bss.iter().flatten().count()
    }

    /// Number of flood-counter entries.
    #[must_use]
    pub fn flood_len(&self) -> usize {
        self.floods.iter().flatten().count()
    }

    /// Removes all state and counters; keeps the configuration.
    pub fn clear(&mut self) {
        self.now_ms = None;
        self.bss = [None; BSS];
        self.floods = [None; TX];
        self.reasons.clear();
        self.stats = DetectorStats::default();
    }

    /// Removes entries with `now_ms - last_seen >= idle_timeout_ms` from both
    /// tables and returns how many were removed. Uses `now_ms` as given; it
    /// does not move the detector clock.
    pub fn expire(&mut self, now_ms: u64) -> usize {
        let timeout = self.config.idle_timeout_ms;
        let mut removed = 0usize;
        for slot in &mut self.bss {
            let stale = matches!(slot, Some(s) if now_ms.saturating_sub(s.state.last_seen_ms) >= timeout);
            if stale {
                *slot = None;
                removed += 1;
            }
        }
        for slot in &mut self.floods {
            let stale = matches!(slot, Some(e) if now_ms.saturating_sub(e.last_seen_ms) >= timeout);
            if stale {
                *slot = None;
                removed += 1;
            }
        }
        removed
    }

    /// Parses `bytes` (management frame without FCS) and analyses it.
    ///
    /// # Errors
    ///
    /// The [`ParseError`] of the header or of an analysed body's fixed
    /// fields. The frame is counted in [`DetectorStats`] but does not affect
    /// detector state or the clock.
    pub fn observe(
        &mut self,
        meta: RxMeta,
        bytes: &[u8],
        policy: &Policy<'_>,
    ) -> Result<ObserveReport, ParseError> {
        bump(&mut self.stats.frames);
        match MgmtFrame::parse(bytes) {
            Ok(frame) => self.analyse(meta, &frame, policy),
            Err(e) => {
                self.count_error(e);
                Err(e)
            }
        }
    }

    /// Analyses an already parsed frame (for callers that also use the
    /// parsed view, or that used [`MgmtFrame::parse_with_fcs`]).
    ///
    /// # Errors
    ///
    /// As [`Detector::observe`] for body fields.
    pub fn observe_frame(
        &mut self,
        meta: RxMeta,
        frame: &MgmtFrame<'_>,
        policy: &Policy<'_>,
    ) -> Result<ObserveReport, ParseError> {
        bump(&mut self.stats.frames);
        self.analyse(meta, frame, policy)
    }

    fn count_error(&mut self, e: ParseError) {
        match e {
            ParseError::Truncated { .. } => bump(&mut self.stats.malformed),
            ParseError::UnsupportedProtocolVersion(_) | ParseError::NotManagement { .. } => {
                bump(&mut self.stats.non_management);
            }
        }
    }

    fn analyse(
        &mut self,
        meta: RxMeta,
        frame: &MgmtFrame<'_>,
        policy: &Policy<'_>,
    ) -> Result<ObserveReport, ParseError> {
        let view = match frame.body_view() {
            Ok(v) => v,
            Err(e) => {
                self.count_error(e);
                return Err(e);
            }
        };
        let now = self.advance_clock(meta.timestamp_ms);
        let ctx = Ctx {
            now,
            channel: meta.channel,
            rssi_dbm: meta.rssi_dbm,
        };
        let report = match view {
            BodyView::Teardown(t) => {
                let mut report = ObserveReport::new(FrameClass::Teardown(t.kind));
                self.on_teardown(&ctx, frame.header(), &t, policy, &mut report);
                report
            }
            BodyView::Beacon(b) => {
                let mut report = ObserveReport::new(FrameClass::BeaconLike);
                self.on_beacon(&ctx, frame.header(), &b, policy, &mut report);
                report
            }
            BodyView::Encrypted { .. } => {
                bump(&mut self.stats.encrypted_other);
                ObserveReport::new(FrameClass::Encrypted)
            }
            BodyView::Other => {
                bump(&mut self.stats.other_subtypes);
                ObserveReport::new(FrameClass::Other)
            }
        };
        let stored = u32::try_from(report.len()).unwrap_or(u32::MAX);
        self.stats.findings = self.stats.findings.saturating_add(stored);
        self.stats.findings_dropped = self
            .stats
            .findings_dropped
            .saturating_add(u32::from(report.dropped()));
        Ok(report)
    }

    /// Applies the reorder / reset rule and returns the effective time.
    fn advance_clock(&mut self, t: u64) -> u64 {
        match self.now_ms {
            Some(last) if t < last => {
                if last - t <= self.config.reorder_tolerance_ms {
                    bump(&mut self.stats.reordered);
                    last
                } else {
                    bump(&mut self.stats.clock_resets);
                    self.reset_time_state(t);
                    self.now_ms = Some(t);
                    t
                }
            }
            _ => {
                self.now_ms = Some(t);
                t
            }
        }
    }

    /// After a clock reset: drop flood history, rebase BSS times, clear
    /// suppression. TSF/interval/security baselines are kept.
    fn reset_time_state(&mut self, t: u64) {
        self.floods = [None; TX];
        for slot in self.bss.iter_mut().flatten() {
            slot.state.first_seen_ms = t;
            slot.state.last_seen_ms = t;
            slot.reported = 0;
            slot.reported_since_ms = t;
        }
    }

    fn pmf_source(&self, bssid: &MacAddr, policy: &Policy<'_>) -> Option<PmfSource> {
        policy.configured_pmf(bssid).or_else(|| {
            self.bss
                .iter()
                .flatten()
                .find(|s| s.state.bssid == *bssid && s.state.mfpr)
                .map(|_| PmfSource::Advertised)
        })
    }

    /// Finds or allocates the flood entry for `key`.
    fn flood_slot(&mut self, key: MacAddr, now: u64) -> Option<usize> {
        if let Some(i) = self
            .floods
            .iter()
            .position(|e| matches!(e, Some(x) if x.key == key))
        {
            return Some(i);
        }
        let idx = match self.floods.iter().position(Option::is_none) {
            Some(i) => i,
            None => {
                let i = lru_index(
                    self.floods
                        .iter()
                        .map(|e| e.as_ref().map(|x| (x.last_seen_ms, x.key))),
                )?;
                bump(&mut self.stats.flood_evictions);
                i
            }
        };
        let slot = self.floods.get_mut(idx)?;
        *slot = Some(FloodEntry::new(key, now));
        Some(idx)
    }

    /// Finds or allocates the BSS entry; returns `(index, newly_created)`.
    fn bss_slot(&mut self, bssid: MacAddr, now: u64) -> Option<(usize, bool)> {
        if let Some(i) = self
            .bss
            .iter()
            .position(|e| matches!(e, Some(x) if x.state.bssid == bssid))
        {
            return Some((i, false));
        }
        let idx = match self.bss.iter().position(Option::is_none) {
            Some(i) => i,
            None => {
                let i = lru_index(
                    self.bss
                        .iter()
                        .map(|e| e.as_ref().map(|x| (x.state.last_seen_ms, x.state.bssid))),
                )?;
                bump(&mut self.stats.bss_evictions);
                i
            }
        };
        let slot = self.bss.get_mut(idx)?;
        *slot = Some(BssSlot {
            state: BssState {
                bssid,
                first_seen_ms: now,
                last_seen_ms: now,
                tsf: 0,
                beacon_interval: 0,
                ds_channel: None,
                security: SecurityClass::Open,
                mfpr: false,
                tsf_regressions: 0,
            },
            reported: 0,
            reported_since_ms: now,
        });
        Some((idx, true))
    }

    fn on_teardown(
        &mut self,
        ctx: &Ctx,
        h: &MgmtHeader,
        t: &Teardown,
        policy: &Policy<'_>,
        report: &mut ObserveReport,
    ) {
        match t.kind {
            TeardownKind::Deauthentication => bump(&mut self.stats.deauthentication),
            TeardownKind::Disassociation => bump(&mut self.stats.disassociation),
        }
        if t.protected {
            bump(&mut self.stats.protected_teardown);
        }
        self.reasons.record(t.kind, t.reason.map(ReasonCode::to_u16));

        let group = h.addr1.is_group();
        // Individually addressed: PMF uses the Protected bit (a Management MIC
        // element does not protect unicast frames). Group addressed: BIP adds
        // a Management MIC element.
        let unprotected = if group {
            !t.protected && !t.has_mmie
        } else {
            !t.protected
        };
        let pmf = if unprotected {
            self.pmf_source(&h.addr3, policy)
        } else {
            None
        };
        let unprotected_kind = pmf.map(|pmf_source| FindingKind::UnprotectedTeardown {
            bssid: h.addr3,
            transmitter: h.addr2,
            receiver: h.addr1,
            kind: t.kind,
            reason: t.reason,
            group_addressed: group,
            pmf_source,
        });

        let key_kind = self.config.flood_key;
        let key = match key_kind {
            FloodKey::Bssid => h.addr3,
            FloodKey::Transmitter => h.addr2,
        };
        let window = self.config.flood_window_ms;
        let threshold = usize::from(self.config.flood_threshold);
        let group_threshold = usize::from(self.config.group_flood_threshold);
        let realert = self.config.realert_interval_ms;
        let now = ctx.now;

        let idx = self.flood_slot(key, now);
        // Direct field access (no closure) keeps the borrow disjoint from
        // `self.stats`.
        let entry = match idx {
            Some(i) => self.floods.get_mut(i).and_then(Option::as_mut),
            None => None,
        };
        let Some(entry) = entry else {
            // TX == 0: no flood tracking and no suppression.
            if let Some(kind) = unprotected_kind {
                report.push(ctx.finding(kind));
            }
            return;
        };
        entry.last_seen_ms = now;

        entry.all.push(now);
        let n = entry.all.count_within(now, window);
        if n >= threshold {
            if alert_due(entry.last_alert_ms, now, realert) {
                entry.last_alert_ms = Some(now);
                report.push(ctx.finding(FindingKind::TeardownFlood {
                    key,
                    key_kind,
                    frames_in_window: u16::try_from(n).unwrap_or(u16::MAX),
                    window_ms: window,
                    last_kind: t.kind,
                    last_reason: t.reason,
                }));
            } else {
                bump(&mut self.stats.findings_suppressed);
            }
        }

        if group {
            entry.group.push(now);
            let n = entry.group.count_within(now, window);
            if n >= group_threshold {
                if alert_due(entry.last_group_alert_ms, now, realert) {
                    entry.last_group_alert_ms = Some(now);
                    report.push(ctx.finding(FindingKind::GroupTeardownFlood {
                        key,
                        key_kind,
                        frames_in_window: u16::try_from(n).unwrap_or(u16::MAX),
                        window_ms: window,
                        last_kind: t.kind,
                        last_reason: t.reason,
                    }));
                } else {
                    bump(&mut self.stats.findings_suppressed);
                }
            }
        }

        if let Some(kind) = unprotected_kind {
            if alert_due(entry.last_unprotected_alert_ms, now, realert) {
                entry.last_unprotected_alert_ms = Some(now);
                report.push(ctx.finding(kind));
            } else {
                bump(&mut self.stats.findings_suppressed);
            }
        }
    }

    fn on_beacon(
        &mut self,
        ctx: &Ctx,
        h: &MgmtHeader,
        b: &BeaconInfo<'_>,
        policy: &Policy<'_>,
        report: &mut ObserveReport,
    ) {
        bump(&mut self.stats.beacon_like);
        let bssid = h.addr3;
        let security = b.security_class();
        let mfpr = b.mfpr();
        let rx_channel = if ctx.channel == 0 {
            None
        } else {
            Some(ctx.channel)
        };
        let mut cands = Candidates::new();

        // Allowlist (evil twin) checks.
        let matched = match b.ssid {
            Some(ssid) => policy.network_for_ssid(ssid),
            None => None,
        };
        if let Some((index, net)) = matched {
            let network_index = u16::try_from(index).unwrap_or(u16::MAX);
            if !net.bssids.is_empty() && !net.allows_bssid(&bssid) {
                cands.push(FindingKind::RogueBssid {
                    bssid,
                    network_index,
                });
            }
            if security != net.security {
                cands.push(FindingKind::SecurityMismatch {
                    bssid,
                    network_index,
                    expected: net.security,
                    observed: security,
                });
            }
            if let Some(channel) = b.ds_channel.or(rx_channel) {
                if !net.channels.allows(channel) {
                    cands.push(FindingKind::UnexpectedChannel {
                        bssid,
                        network_index,
                        channel,
                    });
                }
            }
            if net.pmf_required && security == SecurityClass::Rsn && !mfpr {
                cands.push(FindingKind::PmfNotAdvertised {
                    bssid,
                    network_index,
                });
            }
        }

        // DS Parameter Set vs reception channel.
        if let (Some(ds_channel), Some(rx)) = (b.ds_channel, rx_channel) {
            if ds_channel.abs_diff(rx) > self.config.ds_channel_tolerance {
                cands.push(FindingKind::DsChannelMismatch {
                    bssid,
                    ds_channel,
                    rx_channel: rx,
                });
            }
        }

        // Per-BSSID history.
        let now = ctx.now;
        let slot_idx = self.bss_slot(bssid, now);
        let previous = match slot_idx {
            Some((i, false)) => self.bss.get(i).and_then(Option::as_ref).map(|s| s.state),
            _ => None,
        };
        let mut regression = false;
        if let Some(prev) = previous {
            if b.tsf.saturating_add(self.config.tsf_tolerance_us) < prev.tsf {
                regression = true;
                cands.push(FindingKind::TsfRegression {
                    bssid,
                    previous_tsf: prev.tsf,
                    current_tsf: b.tsf,
                });
            }
            if b.beacon_interval != prev.beacon_interval {
                cands.push(FindingKind::BeaconIntervalChanged {
                    bssid,
                    previous: prev.beacon_interval,
                    current: b.beacon_interval,
                });
            }
            if security != prev.security {
                cands.push(FindingKind::SecurityChanged {
                    bssid,
                    previous: prev.security,
                    current: security,
                });
            }
        }

        let realert = self.config.realert_interval_ms;
        let slot = match slot_idx {
            Some((i, _)) => self.bss.get_mut(i).and_then(Option::as_mut),
            None => None,
        };
        let Some(slot) = slot else {
            // BSS == 0: report every candidate, nothing to update.
            for kind in cands.items.iter().flatten() {
                report.push(ctx.finding(*kind));
            }
            return;
        };
        if now.saturating_sub(slot.reported_since_ms) >= realert {
            slot.reported = 0;
            slot.reported_since_ms = now;
        }
        for kind in cands.items.iter().flatten() {
            let bit = kind.bss_bit();
            if slot.reported & bit != 0 {
                bump(&mut self.stats.findings_suppressed);
            } else {
                slot.reported |= bit;
                report.push(ctx.finding(*kind));
            }
        }
        let s = &mut slot.state;
        s.last_seen_ms = now;
        s.tsf = b.tsf;
        s.beacon_interval = b.beacon_interval;
        s.ds_channel = b.ds_channel;
        s.security = security;
        s.mfpr = mfpr;
        if regression {
            s.tsf_regressions = s.tsf_regressions.saturating_add(1);
        }
    }
}

/// Effective time and receive metadata of the frame being analysed.
struct Ctx {
    now: u64,
    channel: u8,
    rssi_dbm: i8,
}

impl Ctx {
    const fn finding(&self, kind: FindingKind) -> Finding {
        Finding::new(kind, self.now, self.channel, self.rssi_dbm)
    }
}

impl<const BSS: usize, const TX: usize, const W: usize, const RC: usize> fmt::Debug
    for Detector<BSS, TX, W, RC>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Detector")
            .field("config", &self.config)
            .field("now_ms", &self.now_ms)
            .field("bss_len", &self.bss_len())
            .field("flood_len", &self.flood_len())
            .field("stats", &self.stats)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_counts_window_half_open() {
        let mut r: Ring<4> = Ring::EMPTY;
        r.push(100);
        r.push(200);
        r.push(300);
        // window 200 at now 300: ages 200, 100, 0 -> 100 is excluded (age == window).
        assert_eq!(r.count_within(300, 200), 2);
        assert_eq!(r.count_within(300, 201), 3);
        r.push(400);
        r.push(500); // overwrites 100
        assert_eq!(r.len, 4);
        assert_eq!(r.count_within(500, 1_000), 4);
        assert_eq!(r.count_within(500, 1), 1);
    }

    #[test]
    fn ring_of_zero_is_inert() {
        let mut r: Ring<0> = Ring::EMPTY;
        r.push(1);
        assert_eq!(r.count_within(1, 10), 0);
    }

    #[test]
    fn lru_picks_oldest_then_smallest() {
        let a = MacAddr::new([2, 0, 0, 0, 0, 1]);
        let b = MacAddr::new([2, 0, 0, 0, 0, 2]);
        let items = [Some((5, b)), None, Some((5, a)), Some((9, a))];
        assert_eq!(lru_index(items.into_iter()), Some(2));
        let items: [Option<(u64, MacAddr)>; 2] = [None, None];
        assert_eq!(lru_index(items.into_iter()), None);
    }

    #[test]
    fn alert_due_rules() {
        assert!(alert_due(None, 0, 10));
        assert!(!alert_due(Some(5), 14, 10));
        assert!(alert_due(Some(5), 15, 10));
        assert!(alert_due(Some(5), 5, 0));
    }
}
