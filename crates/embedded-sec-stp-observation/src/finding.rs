//! Typed findings and the bounded output buffer.

use core::fmt;

use crate::bpdu::ProtocolVariant;
use crate::check::{TimerIssues, VectorIssue};
use crate::deviation::Deviations;
use crate::error::Error;
use crate::frame::TreeId;
use crate::id::{BridgeId, Timer};
use crate::mac::MacAddr;

/// Finding severity, from least to most severe. The ratings are this crate's
/// own judgement, not a standard's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Inventory and normal events.
    Info,
    /// Unusual but often legitimate.
    Low,
    /// Worth a look.
    Medium,
    /// Contradicts the baseline or displaces the root in a suspicious way.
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

/// Why a new root was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootChangeReason {
    /// The BPDU is better than the stored information.
    Superior,
    /// The designated bridge itself now names a worse root.
    SameSender,
    /// The stored information had expired.
    Expired,
}

/// What announced a topology change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopologyChangeSignal {
    /// Topology change notification BPDU.
    Notification,
    /// Topology change flag of the tree.
    Flag,
    /// Topology change flag of an MSTI record only.
    MstiFlag,
}

/// Fixed-capacity table of the monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Table {
    /// Trees (`T`).
    Trees,
    /// Bridges (`B`).
    Bridges,
}

macro_rules! findings {
    ($(
        $(#[$doc:meta])*
        $name:ident { $( $(#[$fdoc:meta])* $field:ident: $ty:ty, )* }
    )*) => {
        /// An observation worth reporting. A finding is a hint, not proof of
        /// an attack: failover, reboots and planned changes cause most of them.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Finding {
            $(
                $(#[$doc])*
                $name {
                    $( $(#[$fdoc])* $field: $ty, )*
                    /// Observation time supplied by the caller.
                    at_ms: u64,
                },
            )*
        }

        /// Kind of a [`Finding`], without its evidence.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum FindingKind {
            $( $(#[$doc])* $name, )*
        }

        impl Finding {
            /// Kind of the finding.
            #[must_use]
            pub const fn kind(&self) -> FindingKind {
                match self {
                    $( Self::$name { .. } => FindingKind::$name, )*
                }
            }

            /// Observation time.
            #[must_use]
            pub const fn at_ms(&self) -> u64 {
                match self {
                    $( Self::$name { at_ms, .. } => *at_ms, )*
                }
            }
        }
    };
}

findings! {
    /// A BPDU or BPDU-like frame that a bridge would not accept.
    Malformed {
        /// Reason.
        error: Error,
        /// Source address of the frame, if known.
        source: Option<MacAddr>,
    }
    /// An accepted BPDU departs from the format.
    FormatDeviation {
        /// Tree.
        tree: TreeId,
        /// Sending bridge; `None` for a topology change notification.
        sender: Option<BridgeId>,
        /// Protocol version octet.
        version: u8,
        /// All departures of this BPDU.
        deviations: Deviations,
    }
    /// A table is full, so this tree or bridge is not tracked.
    CapacityExceeded {
        /// The full table.
        table: Table,
        /// Tree of the BPDU.
        tree: TreeId,
        /// Bridge that did not fit, for [`Table::Bridges`].
        bridge: Option<BridgeId>,
    }
    /// First root information of a tree since the start.
    RootLearned {
        /// Tree.
        tree: TreeId,
        /// Root bridge.
        root: BridgeId,
        /// Announced cost to the root.
        root_path_cost: u32,
        /// Sending bridge.
        sender: BridgeId,
    }
    /// The root bridge changed.
    RootChanged {
        /// Tree.
        tree: TreeId,
        /// Previous root.
        old: BridgeId,
        /// New root.
        new: BridgeId,
        /// Announced cost to the new root.
        root_path_cost: u32,
        /// Sending bridge.
        sender: BridgeId,
        /// Why the information was accepted.
        reason: RootChangeReason,
    }
    /// A bridge names another root, but a bridge port would not accept it: it
    /// is worse than fresh information, or the BPDU does not come from a
    /// designated port.
    ConflictingRoot {
        /// Tree.
        tree: TreeId,
        /// Current root.
        current: BridgeId,
        /// Root named by the sender.
        claimed: BridgeId,
        /// Sending bridge.
        sender: BridgeId,
    }
    /// The root stayed, but another bridge now offers the best path to it on
    /// this segment.
    DesignatedBridgeChanged {
        /// Tree.
        tree: TreeId,
        /// Root bridge.
        root: BridgeId,
        /// Previous designated bridge.
        old: BridgeId,
        /// New designated bridge.
        new: BridgeId,
    }
    /// A root with priority 0 was accepted that `expected_roots` does not
    /// list. No other bridge can win by priority any more.
    PriorityZeroRoot {
        /// Tree.
        tree: TreeId,
        /// The root.
        root: BridgeId,
        /// Root that it replaced; `None` at the first BPDU of the tree.
        displaced: Option<BridgeId>,
        /// Sending bridge.
        sender: BridgeId,
    }
    /// A BPDU names a root that is not in `expected_roots`.
    RootNotInBaseline {
        /// Tree.
        tree: TreeId,
        /// Named root.
        root: BridgeId,
        /// Sending bridge.
        sender: BridgeId,
    }
    /// First BPDU of this bridge in this tree.
    NewBridge {
        /// Tree.
        tree: TreeId,
        /// Sending bridge.
        bridge: BridgeId,
        /// Source address of the frame, if known.
        source: Option<MacAddr>,
    }
    /// A known bridge address now uses another priority or extension.
    BridgeIdChanged {
        /// Tree.
        tree: TreeId,
        /// Previous identifier.
        old: BridgeId,
        /// New identifier.
        new: BridgeId,
    }
    /// The sender is not in `expected_bridges`.
    UnexpectedBridge {
        /// Tree.
        tree: TreeId,
        /// Sending bridge.
        bridge: BridgeId,
        /// Source address of the frame, if known.
        source: Option<MacAddr>,
    }
    /// A BPDU on a declared edge port that did not come from its switch.
    BpduOnEdgePort {
        /// Tree.
        tree: TreeId,
        /// Sending bridge; `None` for a topology change notification.
        sender: Option<BridgeId>,
        /// Source address of the frame, if known.
        source: Option<MacAddr>,
    }
    /// Root, sender and cost contradict each other.
    InconsistentVector {
        /// Tree.
        tree: TreeId,
        /// Sending bridge.
        sender: BridgeId,
        /// Named root.
        root: BridgeId,
        /// Announced cost.
        root_path_cost: u32,
        /// The contradiction.
        issue: VectorIssue,
    }
    /// Message age at or above max age. The BPDU is not used for the root.
    StaleInformation {
        /// Tree.
        tree: TreeId,
        /// Sending bridge.
        sender: BridgeId,
        /// Message age.
        message_age: Timer,
        /// Max age.
        max_age: Timer,
    }
    /// Timers outside their range or inconsistent with each other.
    TimerProblem {
        /// Tree.
        tree: TreeId,
        /// Sending bridge.
        sender: BridgeId,
        /// Max age.
        max_age: Timer,
        /// Hello time.
        hello_time: Timer,
        /// Forward delay.
        forward_delay: Timer,
        /// Failed checks.
        issues: TimerIssues,
    }
    /// The BPDU belongs to an older protocol variant than expected.
    OlderProtocol {
        /// Tree.
        tree: TreeId,
        /// Sending bridge; `None` for a topology change notification.
        sender: Option<BridgeId>,
        /// Oldest acceptable variant.
        expected: ProtocolVariant,
        /// Observed variant.
        observed: ProtocolVariant,
    }
    /// A topology change started.
    TopologyChange {
        /// Tree.
        tree: TreeId,
        /// What announced it.
        signal: TopologyChangeSignal,
        /// Sending bridge; `None` for a topology change notification.
        sender: Option<BridgeId>,
    }
    /// Many topology changes in a short time.
    TopologyChangeBurst {
        /// Tree.
        tree: TreeId,
        /// Changes inside the window, at most
        /// [`MAX_TC_BURST_COUNT`](crate::MAX_TC_BURST_COUNT).
        count: u8,
        /// Length of the window.
        window_ms: u64,
    }
    /// A topology change is announced for longer than the protocol does.
    TopologyChangePersistent {
        /// Tree.
        tree: TreeId,
        /// Time since the first announcement.
        duration_ms: u64,
    }
    /// The tree carries MSTI records. Roots of these instances are not
    /// tracked; read them with [`MstParameters::mstis`](crate::MstParameters::mstis).
    MstiNotTracked {
        /// Tree.
        tree: TreeId,
        /// Announced number of records.
        count: u8,
    }
    /// No BPDU of the tree arrived for the configured time.
    BpduSilence {
        /// Tree.
        tree: TreeId,
        /// Time of the last BPDU.
        last_bpdu_ms: u64,
    }
}

impl Finding {
    /// Severity (own judgement of this crate).
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::RootLearned { .. }
            | Self::NewBridge { .. }
            | Self::TopologyChange { .. }
            | Self::MstiNotTracked { .. } => Severity::Info,
            Self::FormatDeviation { .. }
            | Self::ConflictingRoot { .. }
            | Self::DesignatedBridgeChanged { .. }
            | Self::StaleInformation { .. }
            | Self::TimerProblem { .. }
            | Self::OlderProtocol { .. }
            | Self::BpduSilence { .. }
            | Self::PriorityZeroRoot {
                displaced: None, ..
            } => Severity::Low,
            Self::Malformed { .. }
            | Self::CapacityExceeded { .. }
            | Self::RootChanged { .. }
            | Self::BridgeIdChanged { .. }
            | Self::InconsistentVector { .. }
            | Self::TopologyChangeBurst { .. }
            | Self::TopologyChangePersistent { .. } => Severity::Medium,
            Self::PriorityZeroRoot { .. }
            | Self::RootNotInBaseline { .. }
            | Self::UnexpectedBridge { .. }
            | Self::BpduOnEdgePort { .. } => Severity::High,
        }
    }
}

/// Fixed-capacity output buffer for up to `M` findings.
///
/// Findings that do not fit are counted in [`dropped`](Self::dropped). Call
/// [`clear`](Self::clear) after reading the contents.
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

    /// Stores a finding; `false` if it did not fit.
    pub(crate) fn push(&mut self, finding: Finding) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit since the last [`clear`](Self::clear).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Iterates over the stored findings in report order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).flatten()
    }

    /// Number of stored findings of one kind.
    #[must_use]
    pub fn count_kind(&self, kind: FindingKind) -> usize {
        self.iter().filter(|f| f.kind() == kind).count()
    }

    /// Highest severity among the stored findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }

    /// Removes all findings and resets the drop counter.
    pub fn clear(&mut self) {
        *self = Self::new();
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

    const ROOT: BridgeId = BridgeId::new(0, MacAddr([2, 0, 0, 0, 0, 1]));

    fn silence(at_ms: u64) -> Finding {
        Finding::BpduSilence {
            tree: TreeId::Common,
            last_bpdu_ms: 0,
            at_ms,
        }
    }

    #[test]
    fn buffer_bounds_and_drops() {
        let mut out: Findings<1> = Findings::new();
        assert!(out.is_empty());
        assert!(out.push(silence(1)));
        assert!(!out.push(silence(2)));
        assert_eq!((out.len(), out.dropped()), (1, 1));
        assert_eq!(out.iter().next().map(Finding::at_ms), Some(1));
        assert_eq!(out.count_kind(FindingKind::BpduSilence), 1);
        assert_eq!(out.max_severity(), Some(Severity::Low));
        out.clear();
        assert_eq!((out.len(), out.dropped()), (0, 0));
        assert_eq!(out.max_severity(), None);
        let mut none: Findings<0> = Findings::new();
        assert!(!none.push(silence(1)));
        assert_eq!(none.dropped(), 1);
    }

    #[test]
    fn priority_zero_severity_depends_on_displacement() {
        let first = Finding::PriorityZeroRoot {
            tree: TreeId::Common,
            root: ROOT,
            displaced: None,
            sender: ROOT,
            at_ms: 0,
        };
        assert_eq!(first.severity(), Severity::Low);
        let change = Finding::PriorityZeroRoot {
            tree: TreeId::Common,
            root: ROOT,
            displaced: Some(ROOT),
            sender: ROOT,
            at_ms: 0,
        };
        assert_eq!(change.severity(), Severity::High);
        assert!(Severity::High > Severity::Medium && Severity::Low > Severity::Info);
        assert_eq!(Severity::Medium.to_string(), "medium");
    }
}
