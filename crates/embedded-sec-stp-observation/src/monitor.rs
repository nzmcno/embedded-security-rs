//! Observation of one segment over time.

use crate::bpdu::{parse_bpdu, Bpdu, BpduKind, TreeParameters};
use crate::check::{TimerIssues, VectorIssue};
use crate::error::Error;
use crate::finding::{Finding, Findings, RootChangeReason, Table, TopologyChangeSignal};
use crate::frame::{parse_frame, TreeId};
use crate::id::BridgeId;
use crate::mac::MacAddr;
use crate::policy::{is_listed, SegmentKind, StpPolicy};
use crate::state::{
    find_slot, lifetime_ms, window_over, Best, BridgeRecord, Content, Reported, Reporter, Slot,
    Topic, TreeState, Vector,
};

/// Most findings that one frame can cause: a buffer of this size, emptied
/// after every frame, never drops one.
pub const MAX_FINDINGS_PER_FRAME: usize = 12;

/// Time limits and thresholds. All defaults are this crate's own choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StpMonitorConfig {
    /// A persisting condition is reported again after this time. 0 reports it
    /// with every BPDU.
    pub repeat_ms: u64,
    /// [`StpMonitor::poll`] reports a tree without BPDUs after this time. 0
    /// disables the check.
    pub silence_ms: u64,
    /// A full table may reuse entries that were silent for this time. 0 never
    /// reuses entries.
    pub stale_ms: u64,
    /// Topology change announcements with gaps up to this belong together.
    /// Must be longer than the hello time of the network: with a hello time of
    /// 10 s the default would count every BPDU of one change as a new change.
    pub tc_gap_ms: u64,
    /// Number of topology changes that make a burst, 1 to
    /// [`MAX_TC_BURST_COUNT`](crate::MAX_TC_BURST_COUNT). Other values are
    /// moved to the nearer limit.
    pub tc_burst_count: u8,
    /// Window for the burst count.
    pub tc_burst_window_ms: u64,
    /// A single topology change longer than this is reported. 0 disables the
    /// check. The protocol needs at most max age + forward delay, 70 s with
    /// the largest permitted timers.
    pub tc_persistent_ms: u64,
}

impl StpMonitorConfig {
    /// Repeat after 1 h, silence 30 s, reuse after 24 h, gap 5 s, burst of 5
    /// within 10 min, persistent after 75 s.
    pub const DEFAULT: Self = Self {
        repeat_ms: 3_600_000,
        silence_ms: 30_000,
        stale_ms: 86_400_000,
        tc_gap_ms: 5_000,
        tc_burst_count: 5,
        tc_burst_window_ms: 600_000,
        tc_persistent_ms: 75_000,
    };
}

impl Default for StpMonitorConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Counters (saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct StpStats {
    /// Inputs that are not BPDUs.
    pub ignored: u64,
    /// Inputs that a bridge would not accept as a BPDU.
    pub malformed: u64,
    /// Decoded BPDUs.
    pub bpdus: u64,
    /// Repeated findings that were held back.
    pub suppressed: u64,
    /// BPDUs whose tree or bridge was not tracked because a table was full.
    pub untracked: u64,
    /// Table entries that were reused after a long silence.
    pub reused: u32,
}

impl StpStats {
    const ZERO: Self = Self {
        ignored: 0,
        malformed: 0,
        bpdus: 0,
        suppressed: 0,
        untracked: 0,
        reused: 0,
    };
}

/// Result of one observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Other traffic; no finding.
    NotBpdu,
    /// Not acceptable as a BPDU.
    Malformed(Error),
    /// A BPDU was decoded and evaluated.
    Observed {
        /// Tree.
        tree: TreeId,
        /// Kind of BPDU.
        kind: BpduKind,
    },
}

/// State of a tree, for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TreeSummary {
    /// Tree.
    pub tree: TreeId,
    /// Current root, if a usable BPDU was seen.
    pub root: Option<BridgeId>,
    /// Designated bridge of the segment.
    pub designated: Option<BridgeId>,
    /// Since when the root is current.
    pub root_since_ms: Option<u64>,
    /// Number of root changes (saturating).
    pub root_changes: u32,
    /// Number of topology changes (saturating).
    pub topology_changes: u32,
    /// Last topology change announcement.
    pub last_topology_change_ms: Option<u64>,
    /// Last BPDU.
    pub last_bpdu_ms: u64,
}

/// A bridge that sent BPDUs, for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BridgeSummary {
    /// Tree.
    pub tree: TreeId,
    /// Latest identifier.
    pub id: BridgeId,
    /// Latest known source address.
    pub source: Option<MacAddr>,
    /// First BPDU.
    pub first_seen_ms: u64,
    /// Last BPDU.
    pub last_seen_ms: u64,
}

/// Facts about the BPDU at hand.
#[derive(Clone, Copy)]
struct Seen {
    tree: TreeId,
    sender: BridgeId,
    source: Option<MacAddr>,
    now_ms: u64,
}

/// Passive monitor for one Ethernet segment with room for `T` trees and `B`
/// bridge entries (one entry per bridge and tree).
///
/// Use one monitor per segment. Two segments in one monitor would look like
/// constant root and bridge changes.
#[derive(Debug, Clone)]
pub struct StpMonitor<const T: usize, const B: usize> {
    config: StpMonitorConfig,
    stats: StpStats,
    trees: [Option<TreeState>; T],
    bridges: [Option<BridgeRecord>; B],
    last_malformed: Option<(Error, Option<MacAddr>, u64)>,
    trees_full_reported_ms: Option<u64>,
    bridges_full_reported_ms: Option<u64>,
}

impl<const T: usize, const B: usize> StpMonitor<T, B> {
    /// Creates an empty monitor.
    #[must_use]
    pub const fn new(config: StpMonitorConfig) -> Self {
        Self {
            config,
            stats: StpStats::ZERO,
            trees: [None; T],
            bridges: [None; B],
            last_malformed: None,
            trees_full_reported_ms: None,
            bridges_full_reported_ms: None,
        }
    }

    /// Evaluates an Ethernet frame that starts at the destination address.
    pub fn observe_frame<const M: usize>(
        &mut self,
        policy: &StpPolicy<'_>,
        frame: &[u8],
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Outcome {
        match parse_frame(frame) {
            Ok(f) => self.observe(policy, &f.bpdu, f.tree, Some(f.source), now_ms, out),
            Err(Error::NotBpdu) => {
                self.stats.ignored = self.stats.ignored.saturating_add(1);
                Outcome::NotBpdu
            }
            Err(error) => {
                let source = frame
                    .get(6..)
                    .and_then(|rest| rest.first_chunk::<6>())
                    .map(|mac| MacAddr(*mac));
                self.reject(error, source, now_ms, out)
            }
        }
    }

    /// Evaluates a BPDU that starts at the protocol identifier. The caller
    /// names the tree, and the source address if known.
    pub fn observe_bpdu<const M: usize>(
        &mut self,
        policy: &StpPolicy<'_>,
        bpdu: &[u8],
        tree: TreeId,
        source: Option<MacAddr>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Outcome {
        match parse_bpdu(bpdu) {
            Ok(b) => self.observe(policy, &b, tree, source, now_ms, out),
            Err(error) => self.reject(error, source, now_ms, out),
        }
    }

    /// Reports trees from which no BPDU arrived for
    /// [`StpMonitorConfig::silence_ms`], once per silence. Call it every few
    /// seconds; it is the only place that notices missing BPDUs.
    pub fn poll<const M: usize>(&mut self, now_ms: u64, out: &mut Findings<M>) {
        let silence_ms = self.config.silence_ms;
        if silence_ms == 0 {
            return;
        }
        for state in self.trees.iter_mut().flatten() {
            // If the clock went backwards, the wait starts again.
            state.last_bpdu_ms = state.last_bpdu_ms.min(now_ms);
            if !state.silence_reported
                && now_ms.saturating_sub(state.last_bpdu_ms) >= silence_ms
                && out.push(Finding::BpduSilence {
                    tree: state.tree,
                    last_bpdu_ms: state.last_bpdu_ms,
                    at_ms: now_ms,
                })
            {
                state.silence_reported = true;
            }
        }
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> StpStats {
        self.stats
    }

    /// Tracked trees.
    pub fn trees(&self) -> impl Iterator<Item = TreeSummary> + '_ {
        self.trees.iter().flatten().map(|t| TreeSummary {
            tree: t.tree,
            root: t.best.map(|b| b.vector.root),
            designated: t.best.map(|b| b.vector.sender),
            root_since_ms: t.best.map(|b| b.root_since_ms),
            root_changes: t.root_changes,
            topology_changes: t.topology.episodes,
            last_topology_change_ms: t.topology.last_ms,
            last_bpdu_ms: t.last_bpdu_ms,
        })
    }

    /// Tracked bridges.
    pub fn bridges(&self) -> impl Iterator<Item = BridgeSummary> + '_ {
        self.bridges.iter().flatten().map(|b| BridgeSummary {
            tree: b.tree,
            id: b.id,
            source: b.source,
            first_seen_ms: b.first_seen_ms,
            last_seen_ms: b.last_seen_ms,
        })
    }

    fn reject<const M: usize>(
        &mut self,
        error: Error,
        source: Option<MacAddr>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Outcome {
        self.stats.malformed = self.stats.malformed.saturating_add(1);
        let is_repeat = self.last_malformed.is_some_and(|(e, s, at_ms)| {
            e == error && s == source && !window_over(Some(at_ms), now_ms, self.config.repeat_ms)
        });
        if is_repeat {
            self.stats.suppressed = self.stats.suppressed.saturating_add(1);
        } else if out.push(Finding::Malformed {
            error,
            source,
            at_ms: now_ms,
        }) {
            self.last_malformed = Some((error, source, now_ms));
        }
        Outcome::Malformed(error)
    }

    fn observe<const M: usize>(
        &mut self,
        policy: &StpPolicy<'_>,
        bpdu: &Bpdu<'_>,
        tree: TreeId,
        source: Option<MacAddr>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Outcome {
        self.stats.bpdus = self.stats.bpdus.saturating_add(1);
        let tree_index = self.claim_tree(tree, now_ms, out);
        let tracked = match (bpdu.parameters(), bpdu.sender()) {
            (Some(parameters), Some(sender)) => {
                let seen = Seen {
                    tree,
                    sender,
                    source,
                    now_ms,
                };
                let bridge_index = self.claim_bridge(bpdu, &parameters, seen, out);
                self.evaluate(policy, bpdu, &parameters, seen, (tree_index, bridge_index), out);
                tree_index.is_some() && bridge_index.is_some()
            }
            _ => {
                self.evaluate_notification(policy, bpdu, tree, source, tree_index, now_ms, out);
                tree_index.is_some()
            }
        };
        if !tracked {
            self.stats.untracked = self.stats.untracked.saturating_add(1);
        }
        Outcome::Observed {
            tree,
            kind: bpdu.kind(),
        }
    }

    /// Index of the tree's entry, created if necessary.
    fn claim_tree<const M: usize>(
        &mut self,
        tree: TreeId,
        now_ms: u64,
        out: &mut Findings<M>,
    ) -> Option<usize> {
        let slot = find_slot(
            &self.trees,
            |t| t.tree == tree,
            |t| t.last_bpdu_ms,
            now_ms,
            self.config.stale_ms,
        );
        let index = match slot {
            Slot::Found(index) => {
                if let Some(Some(state)) = self.trees.get_mut(index) {
                    state.last_bpdu_ms = now_ms;
                    state.silence_reported = false;
                }
                return Some(index);
            }
            Slot::Free(index) => index,
            Slot::Stale(index) => {
                self.stats.reused = self.stats.reused.saturating_add(1);
                index
            }
            Slot::Full => {
                if window_over(self.trees_full_reported_ms, now_ms, self.config.repeat_ms)
                    && out.push(Finding::CapacityExceeded {
                        table: Table::Trees,
                        tree,
                        bridge: None,
                        at_ms: now_ms,
                    })
                {
                    self.trees_full_reported_ms = Some(now_ms);
                }
                return None;
            }
        };
        if let Some(entry) = self.trees.get_mut(index) {
            *entry = Some(TreeState::new(tree, now_ms));
        }
        Some(index)
    }

    /// Index of the sender's entry, created or updated.
    fn claim_bridge<const M: usize>(
        &mut self,
        bpdu: &Bpdu<'_>,
        parameters: &TreeParameters,
        seen: Seen,
        out: &mut Findings<M>,
    ) -> Option<usize> {
        let Seen {
            tree,
            sender,
            source,
            now_ms,
        } = seen;
        let content = Content::new(bpdu, parameters);
        let slot = find_slot(
            &self.bridges,
            |b| b.tree == tree && b.id.mac == sender.mac,
            |b| b.last_seen_ms,
            now_ms,
            self.config.stale_ms,
        );
        let index = match slot {
            Slot::Found(index) => {
                if let Some(Some(record)) = self.bridges.get_mut(index) {
                    if record.id != sender {
                        out.push(Finding::BridgeIdChanged {
                            tree,
                            old: record.id,
                            new: sender,
                            at_ms: now_ms,
                        });
                        record.id = sender;
                    }
                    if record.content == content {
                        record.reported.refresh(now_ms, self.config.repeat_ms);
                    } else {
                        record.content = content;
                        record.reported = Reported::new(now_ms);
                    }
                    record.source = source.or(record.source);
                    record.last_seen_ms = now_ms;
                }
                return Some(index);
            }
            Slot::Free(index) => index,
            Slot::Stale(index) => {
                self.stats.reused = self.stats.reused.saturating_add(1);
                index
            }
            Slot::Full => {
                if window_over(self.bridges_full_reported_ms, now_ms, self.config.repeat_ms)
                    && out.push(Finding::CapacityExceeded {
                        table: Table::Bridges,
                        tree,
                        bridge: Some(sender),
                        at_ms: now_ms,
                    })
                {
                    self.bridges_full_reported_ms = Some(now_ms);
                }
                return None;
            }
        };
        if let Some(entry) = self.bridges.get_mut(index) {
            *entry = Some(BridgeRecord {
                tree,
                id: sender,
                source,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                content,
                reported: Reported::new(now_ms),
            });
        }
        out.push(Finding::NewBridge {
            tree,
            bridge: sender,
            source,
            at_ms: now_ms,
        });
        Some(index)
    }

    /// Checks of a BPDU that names its sender. Without a table entry the
    /// stateless checks still run, then without suppression.
    fn evaluate<const M: usize>(
        &mut self,
        policy: &StpPolicy<'_>,
        bpdu: &Bpdu<'_>,
        parameters: &TreeParameters,
        seen: Seen,
        (tree_index, bridge_index): (Option<usize>, Option<usize>),
        out: &mut Findings<M>,
    ) {
        let mut untracked = Reported::new(seen.now_ms);
        let record = match bridge_index {
            Some(index) => self.bridges.get_mut(index).and_then(Option::as_mut),
            None => None,
        };
        let mut reporter = Reporter {
            reported: match record {
                Some(record) => &mut record.reported,
                None => &mut untracked,
            },
            out,
            suppressed: &mut self.stats.suppressed,
        };
        check_baseline(policy, parameters, seen, &mut reporter);
        check_format(policy, bpdu, seen.tree, Some(seen.sender), seen.now_ms, &mut reporter);
        check_parameters(parameters, seen, &mut reporter);

        let state = match tree_index {
            Some(index) => self.trees.get_mut(index).and_then(Option::as_mut),
            None => None,
        };
        let Some(state) = state else {
            return;
        };
        if !parameters.is_stale() {
            track_root(state, policy, bpdu, parameters, seen, &mut reporter);
        }

        let mst = bpdu.mst();
        let msti_change = mst.is_some_and(|m| m.mstis().any(|r| r.flags.topology_change()));
        let signal = if parameters.flags.topology_change() {
            Some(TopologyChangeSignal::Flag)
        } else if msti_change {
            Some(TopologyChangeSignal::MstiFlag)
        } else {
            None
        };
        if let Some(signal) = signal {
            state.topology.announce(
                seen.tree,
                signal,
                Some(seen.sender),
                &self.config,
                seen.now_ms,
                reporter.out,
            );
        }
        let count = mst.map_or(0, |m| m.declared_mstis);
        if count != 0
            && !state.msti_reported
            && reporter.out.push(Finding::MstiNotTracked {
                tree: seen.tree,
                count,
                at_ms: seen.now_ms,
            })
        {
            state.msti_reported = true;
        }
    }

    /// Checks of a topology change notification, which names no sender.
    #[allow(clippy::too_many_arguments)]
    fn evaluate_notification<const M: usize>(
        &mut self,
        policy: &StpPolicy<'_>,
        bpdu: &Bpdu<'_>,
        tree: TreeId,
        source: Option<MacAddr>,
        tree_index: Option<usize>,
        now_ms: u64,
        out: &mut Findings<M>,
    ) {
        let mut untracked = Reported::new(now_ms);
        let mut state = match tree_index {
            Some(index) => self.trees.get_mut(index).and_then(Option::as_mut),
            None => None,
        };
        let reported = match state.as_deref_mut() {
            Some(state) => {
                if state.notifier == source {
                    state.reported.refresh(now_ms, self.config.repeat_ms);
                } else {
                    state.notifier = source;
                    state.reported = Reported::new(now_ms);
                }
                &mut state.reported
            }
            None => &mut untracked,
        };
        let mut reporter = Reporter {
            reported,
            out: &mut *out,
            suppressed: &mut self.stats.suppressed,
        };
        // A switch sends notifications towards the root, never out of an edge
        // port, so its own address is no excuse here.
        if matches!(policy.segment, SegmentKind::Edge { .. }) {
            reporter.once(
                Topic::BpduOnEdgePort,
                Finding::BpduOnEdgePort {
                    tree,
                    sender: None,
                    source,
                    at_ms: now_ms,
                },
            );
        }
        check_format(policy, bpdu, tree, None, now_ms, &mut reporter);
        if let Some(state) = state {
            state.topology.announce(
                tree,
                TopologyChangeSignal::Notification,
                None,
                &self.config,
                now_ms,
                out,
            );
        }
    }
}

fn check_baseline<const M: usize>(
    policy: &StpPolicy<'_>,
    parameters: &TreeParameters,
    seen: Seen,
    reporter: &mut Reporter<'_, M>,
) {
    let Seen {
        tree,
        sender,
        source,
        now_ms,
    } = seen;
    if policy
        .expected_roots
        .is_some_and(|list| !is_listed(list, tree, parameters.root))
    {
        reporter.once(
            Topic::RootNotInBaseline,
            Finding::RootNotInBaseline {
                tree,
                root: parameters.root,
                sender,
                at_ms: now_ms,
            },
        );
    }
    if policy
        .expected_bridges
        .is_some_and(|list| !is_listed(list, tree, sender))
    {
        reporter.once(
            Topic::UnexpectedBridge,
            Finding::UnexpectedBridge {
                tree,
                bridge: sender,
                source,
                at_ms: now_ms,
            },
        );
    }
    if let SegmentKind::Edge { switch } = policy.segment {
        if switch != Some(sender.mac) {
            reporter.once(
                Topic::BpduOnEdgePort,
                Finding::BpduOnEdgePort {
                    tree,
                    sender: Some(sender),
                    source,
                    at_ms: now_ms,
                },
            );
        }
    }
}

fn check_format<const M: usize>(
    policy: &StpPolicy<'_>,
    bpdu: &Bpdu<'_>,
    tree: TreeId,
    sender: Option<BridgeId>,
    now_ms: u64,
    reporter: &mut Reporter<'_, M>,
) {
    if !bpdu.deviations.is_empty() {
        reporter.once(
            Topic::FormatDeviation,
            Finding::FormatDeviation {
                tree,
                sender,
                version: bpdu.version,
                deviations: bpdu.deviations,
                at_ms: now_ms,
            },
        );
    }
    let observed = bpdu.kind().variant();
    if let Some(expected) = policy.expected_variant {
        if observed < expected {
            reporter.once(
                Topic::OlderProtocol,
                Finding::OlderProtocol {
                    tree,
                    sender,
                    expected,
                    observed,
                    at_ms: now_ms,
                },
            );
        }
    }
}

fn check_parameters<const M: usize>(
    parameters: &TreeParameters,
    seen: Seen,
    reporter: &mut Reporter<'_, M>,
) {
    let Seen {
        tree,
        sender,
        now_ms,
        ..
    } = seen;
    if let Some(issue) = VectorIssue::check(parameters, sender) {
        reporter.once(
            Topic::InconsistentVector,
            Finding::InconsistentVector {
                tree,
                sender,
                root: parameters.root,
                root_path_cost: parameters.root_path_cost,
                issue,
                at_ms: now_ms,
            },
        );
    }
    if parameters.is_stale() {
        reporter.once(
            Topic::StaleInformation,
            Finding::StaleInformation {
                tree,
                sender,
                message_age: parameters.message_age,
                max_age: parameters.max_age,
                at_ms: now_ms,
            },
        );
    }
    let issues = TimerIssues::check(parameters);
    if issues.any() {
        reporter.once(
            Topic::TimerProblem,
            Finding::TimerProblem {
                tree,
                sender,
                max_age: parameters.max_age,
                hello_time: parameters.hello_time,
                forward_delay: parameters.forward_delay,
                issues,
                at_ms: now_ms,
            },
        );
    }
}

/// Keeps the best information the way a bridge port does and reports changes.
fn track_root<const M: usize>(
    state: &mut TreeState,
    policy: &StpPolicy<'_>,
    bpdu: &Bpdu<'_>,
    parameters: &TreeParameters,
    seen: Seen,
    reporter: &mut Reporter<'_, M>,
) {
    let Seen {
        tree,
        sender,
        now_ms,
        ..
    } = seen;
    let is_designated = bpdu.is_designated();
    let vector = Vector::new(bpdu, parameters, sender);
    let root = vector.root;
    let mut fresh = Best {
        vector,
        refreshed_ms: now_ms,
        lifetime_ms: lifetime_ms(parameters.hello_time),
        root_since_ms: now_ms,
    };
    // If the clock went backwards, the lifetime starts again. Otherwise the
    // information would stay fresh until the clock has caught up.
    if let Some(best) = &mut state.best {
        best.refreshed_ms = best.refreshed_ms.min(now_ms);
    }
    let Some(best) = state.best else {
        if !is_designated {
            return;
        }
        reporter.out.push(Finding::RootLearned {
            tree,
            root,
            root_path_cost: vector.root_path_cost,
            sender,
            at_ms: now_ms,
        });
        report_priority_zero(policy, vector, None, seen, reporter.out);
        state.best = Some(fresh);
        return;
    };

    let reason = if !is_designated {
        None
    } else if vector < best.vector {
        Some(RootChangeReason::Superior)
    } else if vector.same_port(&best.vector) {
        Some(RootChangeReason::SameSender)
    } else if now_ms.saturating_sub(best.refreshed_ms) >= best.lifetime_ms {
        Some(RootChangeReason::Expired)
    } else {
        None
    };
    let Some(reason) = reason else {
        if root != best.vector.root {
            reporter.once(
                Topic::ConflictingRoot,
                Finding::ConflictingRoot {
                    tree,
                    current: best.vector.root,
                    claimed: root,
                    sender,
                    at_ms: now_ms,
                },
            );
        }
        return;
    };

    let old = best.vector;
    if root != old.root {
        state.root_changes = state.root_changes.saturating_add(1);
        reporter.out.push(Finding::RootChanged {
            tree,
            old: old.root,
            new: root,
            root_path_cost: vector.root_path_cost,
            sender,
            reason,
            at_ms: now_ms,
        });
        report_priority_zero(policy, vector, Some(old.root), seen, reporter.out);
    } else {
        fresh.root_since_ms = best.root_since_ms;
        if sender.mac != old.sender.mac {
            reporter.out.push(Finding::DesignatedBridgeChanged {
                tree,
                root,
                old: old.sender,
                new: sender,
                at_ms: now_ms,
            });
        }
    }
    state.best = Some(fresh);
}

/// Priority 0 is a normal setting for a planned root, so a listed root is not
/// reported.
fn report_priority_zero<const M: usize>(
    policy: &StpPolicy<'_>,
    vector: Vector,
    displaced: Option<BridgeId>,
    seen: Seen,
    out: &mut Findings<M>,
) {
    let is_expected = policy
        .expected_roots
        .is_some_and(|list| is_listed(list, seen.tree, vector.root));
    if vector.root.priority() == 0 && !is_expected {
        out.push(Finding::PriorityZeroRoot {
            tree: seen.tree,
            root: vector.root,
            displaced,
            sender: seen.sender,
            at_ms: seen.now_ms,
        });
    }
}
