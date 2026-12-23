//! Table entries, repeat suppression and topology change tracking.

use crate::bpdu::{Bpdu, BpduKind, TreeParameters};
use crate::deviation::Deviations;
use crate::finding::{Finding, Findings, TopologyChangeSignal};
use crate::frame::TreeId;
use crate::id::{BridgeId, PortId, Timer};
use crate::mac::MacAddr;
use crate::monitor::StpMonitorConfig;

/// Largest usable [`StpMonitorConfig::tc_burst_count`].
pub const MAX_TC_BURST_COUNT: u8 = 8;

/// `true` if nothing was reported yet, the window has passed, or the clock
/// went backwards.
pub(crate) const fn window_over(last_ms: Option<u64>, now_ms: u64, window_ms: u64) -> bool {
    match last_ms {
        None => true,
        Some(last) => now_ms < last || now_ms - last >= window_ms,
    }
}

/// Conditions that persist from BPDU to BPDU and are reported once per
/// repeat interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Topic {
    FormatDeviation,
    ConflictingRoot,
    RootNotInBaseline,
    UnexpectedBridge,
    BpduOnEdgePort,
    InconsistentVector,
    StaleInformation,
    TimerProblem,
    OlderProtocol,
}

/// Topics already reported in the running repeat interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reported {
    topics: u16,
    since_ms: u64,
}

impl Reported {
    pub(crate) const fn new(now_ms: u64) -> Self {
        Self {
            topics: 0,
            since_ms: now_ms,
        }
    }

    pub(crate) fn refresh(&mut self, now_ms: u64, repeat_ms: u64) {
        if window_over(Some(self.since_ms), now_ms, repeat_ms) {
            *self = Self::new(now_ms);
        }
    }
}

/// Output with repeat suppression for one sender.
pub(crate) struct Reporter<'a, const M: usize> {
    pub(crate) reported: &'a mut Reported,
    pub(crate) out: &'a mut Findings<M>,
    pub(crate) suppressed: &'a mut u64,
}

impl<const M: usize> Reporter<'_, M> {
    /// Reports `finding` unless its topic was already stored. A finding that
    /// does not fit into the buffer is not marked and will be tried again.
    pub(crate) fn once(&mut self, topic: Topic, finding: Finding) {
        let bit = 1_u16 << (topic as u16);
        if self.reported.topics & bit != 0 {
            *self.suppressed = self.suppressed.saturating_add(1);
        } else if self.out.push(finding) {
            self.reported.topics |= bit;
        }
    }
}

/// Priority vector in the comparison order of 802.1Q clause 13. The smaller
/// one is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Vector {
    pub(crate) root: BridgeId,
    pub(crate) root_path_cost: u32,
    pub(crate) regional_root: BridgeId,
    pub(crate) internal_cost: u32,
    pub(crate) sender: BridgeId,
    pub(crate) port: PortId,
}

impl Vector {
    pub(crate) fn new(bpdu: &Bpdu<'_>, parameters: &TreeParameters, sender: BridgeId) -> Self {
        Self {
            root: parameters.root,
            root_path_cost: parameters.root_path_cost,
            regional_root: parameters.designated,
            internal_cost: bpdu.mst().map_or(0, |m| m.internal_root_path_cost),
            sender,
            port: parameters.port,
        }
    }

    /// Same bridge address and port number: the sender replaces its own
    /// information, whether it became better or worse.
    pub(crate) fn same_port(&self, other: &Self) -> bool {
        self.sender.mac == other.sender.mac && self.port.number() == other.port.number()
    }
}

/// Stored root information of a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Best {
    pub(crate) vector: Vector,
    pub(crate) refreshed_ms: u64,
    pub(crate) lifetime_ms: u64,
    pub(crate) root_since_ms: u64,
}

/// Three hello times, limited to 3 to 30 s so that a forged hello time can
/// neither expire everything at once nor pin the information.
pub(crate) fn lifetime_ms(hello_time: Timer) -> u64 {
    (u64::from(hello_time.as_millis()) * 3).clamp(3_000, 30_000)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TreeState {
    pub(crate) tree: TreeId,
    pub(crate) best: Option<Best>,
    pub(crate) last_bpdu_ms: u64,
    pub(crate) silence_reported: bool,
    pub(crate) msti_reported: bool,
    pub(crate) root_changes: u32,
    pub(crate) topology: TopologyState,
    /// Suppression for BPDUs without a sender identity.
    pub(crate) reported: Reported,
    pub(crate) notifier: Option<MacAddr>,
}

impl TreeState {
    pub(crate) const fn new(tree: TreeId, now_ms: u64) -> Self {
        Self {
            tree,
            best: None,
            last_bpdu_ms: now_ms,
            silence_reported: false,
            msti_reported: false,
            root_changes: 0,
            topology: TopologyState::NEW,
            reported: Reported::new(now_ms),
            notifier: None,
        }
    }
}

/// The part of a BPDU that is constant while nothing happens. A change
/// restarts the reports about the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Content {
    pub(crate) kind: BpduKind,
    pub(crate) version: u8,
    pub(crate) root: BridgeId,
    pub(crate) max_age: Timer,
    pub(crate) hello_time: Timer,
    pub(crate) forward_delay: Timer,
    pub(crate) deviations: Deviations,
}

impl Content {
    pub(crate) const fn new(bpdu: &Bpdu<'_>, parameters: &TreeParameters) -> Self {
        Self {
            kind: bpdu.kind(),
            version: bpdu.version,
            root: parameters.root,
            max_age: parameters.max_age,
            hello_time: parameters.hello_time,
            forward_delay: parameters.forward_delay,
            deviations: bpdu.deviations,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BridgeRecord {
    pub(crate) tree: TreeId,
    pub(crate) id: BridgeId,
    pub(crate) source: Option<MacAddr>,
    pub(crate) first_seen_ms: u64,
    pub(crate) last_seen_ms: u64,
    pub(crate) content: Content,
    pub(crate) reported: Reported,
}

/// Topology change episodes. An episode is a run of announcements whose gaps
/// do not exceed the configured gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TopologyState {
    pub(crate) episodes: u32,
    pub(crate) last_ms: Option<u64>,
    start_ms: u64,
    /// Start times of the latest episodes; the newest is last.
    starts: [u64; MAX_TC_BURST_COUNT as usize],
    stored: u8,
    burst_reported_ms: Option<u64>,
    persistent_reported_ms: Option<u64>,
}

impl TopologyState {
    const NEW: Self = Self {
        episodes: 0,
        last_ms: None,
        start_ms: 0,
        starts: [0; MAX_TC_BURST_COUNT as usize],
        stored: 0,
        burst_reported_ms: None,
        persistent_reported_ms: None,
    };

    /// Records one announcement.
    pub(crate) fn announce<const M: usize>(
        &mut self,
        tree: TreeId,
        signal: TopologyChangeSignal,
        sender: Option<BridgeId>,
        config: &StpMonitorConfig,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let continues = self
            .last_ms
            .is_some_and(|last| now_ms >= last && now_ms - last <= config.tc_gap_ms);
        self.last_ms = Some(now_ms);
        if continues {
            self.check_persistent(tree, config, now_ms, out);
            return;
        }
        self.episodes = self.episodes.saturating_add(1);
        self.start_ms = now_ms;
        self.persistent_reported_ms = None;
        self.starts.rotate_left(1);
        if let Some(newest) = self.starts.last_mut() {
            *newest = now_ms;
        }
        self.stored = self.stored.saturating_add(1).min(MAX_TC_BURST_COUNT);
        out.push(Finding::TopologyChange {
            tree,
            signal,
            sender,
            at_ms: now_ms,
        });
        self.check_burst(tree, config, now_ms, out);
    }

    fn check_persistent<const M: usize>(
        &mut self,
        tree: TreeId,
        config: &StpMonitorConfig,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let duration_ms = now_ms.saturating_sub(self.start_ms);
        if config.tc_persistent_ms != 0
            && duration_ms >= config.tc_persistent_ms
            && window_over(self.persistent_reported_ms, now_ms, config.repeat_ms)
            && out.push(Finding::TopologyChangePersistent {
                tree,
                duration_ms,
                at_ms: now_ms,
            })
        {
            self.persistent_reported_ms = Some(now_ms);
        }
    }

    fn check_burst<const M: usize>(
        &mut self,
        tree: TreeId,
        config: &StpMonitorConfig,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let window_ms = config.tc_burst_window_ms;
        let mut count = 0_u8;
        for &start in self.starts.iter().rev().take(usize::from(self.stored)) {
            if start <= now_ms && now_ms - start < window_ms {
                count = count.saturating_add(1);
            }
        }
        if count >= config.tc_burst_count.clamp(1, MAX_TC_BURST_COUNT)
            && window_over(self.burst_reported_ms, now_ms, window_ms)
            && out.push(Finding::TopologyChangeBurst {
                tree,
                count,
                window_ms,
                at_ms: now_ms,
            })
        {
            self.burst_reported_ms = Some(now_ms);
        }
    }
}

/// Result of a table lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slot {
    /// The entry exists.
    Found(usize),
    /// Empty slot for a new entry.
    Free(usize),
    /// Slot of an entry that was silent for the configured time.
    Stale(usize),
    /// Only live entries.
    Full,
}

/// Finds an entry, or the slot for a new one. One pass.
pub(crate) fn find_slot<E>(
    slots: &[Option<E>],
    is_match: impl Fn(&E) -> bool,
    last_seen_ms: impl Fn(&E) -> u64,
    now_ms: u64,
    stale_ms: u64,
) -> Slot {
    let mut free = None;
    let mut oldest_stale: Option<(usize, u64)> = None;
    for (index, slot) in slots.iter().enumerate() {
        let Some(entry) = slot else {
            free = free.or(Some(index));
            continue;
        };
        if is_match(entry) {
            return Slot::Found(index);
        }
        let seen = last_seen_ms(entry);
        if stale_ms != 0
            && now_ms.saturating_sub(seen) >= stale_ms
            && oldest_stale.map_or(true, |(_, oldest)| seen < oldest)
        {
            oldest_stale = Some((index, seen));
        }
    }
    match (free, oldest_stale) {
        (Some(index), _) => Slot::Free(index),
        (None, Some((index, _))) => Slot::Stale(index),
        (None, None) => Slot::Full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_boundaries() {
        assert!(window_over(None, 0, 10));
        assert!(!window_over(Some(5), 14, 10));
        assert!(window_over(Some(5), 15, 10));
        assert!(window_over(Some(5), 4, 10)); // clock went backwards
        assert!(window_over(Some(5), 5, 0)); // 0: no suppression
    }

    #[test]
    fn slot_choice() {
        let find = |slots: &[Option<(u8, u64)>], key: u8, stale: u64| {
            find_slot(slots, |e| e.0 == key, |e| e.1, 100, stale)
        };
        assert_eq!(find(&[], 1, 0), Slot::Full);
        assert_eq!(find(&[None, Some((1, 0))], 1, 0), Slot::Found(1));
        assert_eq!(find(&[Some((2, 0)), None], 1, 10), Slot::Free(1));
        let full = [Some((2, 90)), Some((3, 50)), Some((4, 40))];
        assert_eq!(find(&full, 1, 0), Slot::Full);
        assert_eq!(find(&full, 1, 61), Slot::Full);
        assert_eq!(find(&full, 1, 60), Slot::Stale(2));
        assert_eq!(find(&full, 1, 10), Slot::Stale(2));
    }

    #[test]
    fn lifetimes_are_clamped() {
        assert_eq!(lifetime_ms(Timer::from_secs(2)), 6_000);
        assert_eq!(lifetime_ms(Timer(0)), 3_000);
        assert_eq!(lifetime_ms(Timer(u16::MAX)), 30_000);
    }
}
