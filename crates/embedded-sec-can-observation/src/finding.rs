//! Typed findings and the bounded per-call container.

use core::fmt;

use crate::bus_error::ErrorState;
use crate::id::CanId;

/// Advisory severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// Evidence class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingClass {
    /// Traffic outside the caller's declared expectations.
    PolicyViolation,
    /// Statistical or heuristic anomaly; may be benign.
    Anomaly,
    /// Controller error state / error-frame health.
    BusHealth,
    /// A bounded table ran out of capacity.
    Capacity,
}

/// One finding. Findings never contain payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CanFinding {
    /// Identifier not in the policy's rules.
    UnknownId {
        /// The identifier.
        id: CanId,
    },
    /// DLC differs from the rule's expected DLC.
    UnexpectedDlc {
        /// The identifier.
        id: CanId,
        /// Observed DLC.
        dlc: u8,
        /// Expected DLC.
        expected: u8,
    },
    /// DLC differs from the previous frame with the same identifier.
    DlcChanged {
        /// The identifier.
        id: CanId,
        /// Previous DLC.
        previous: u8,
        /// Current DLC.
        current: u8,
    },
    /// Interval since the previous frame deviates from the expected period by more than the
    /// tolerance.
    PeriodDeviation {
        /// The identifier.
        id: CanId,
        /// Observed interval, µs.
        interval_us: u64,
        /// Expected period, µs.
        expected_us: u32,
    },
    /// Timestamp earlier than the previous frame with the same identifier. The interval is
    /// not recorded.
    NonMonotonicTimestamp {
        /// The identifier.
        id: CanId,
    },
    /// The per-ID table is full; this and later new identifiers are not tracked. Reported once.
    IdTableFull {
        /// The first identifier that could not be tracked.
        id: CanId,
        /// Table capacity.
        capacity: u16,
    },
    /// Error frames within the window reached the policy threshold. Reported once per window.
    ErrorBurst {
        /// Errors counted in the window.
        count: u16,
    },
    /// Controller entered the warning state.
    ErrorWarning {
        /// Transmit error counter.
        tec: u16,
        /// Receive error counter.
        rec: u16,
    },
    /// Controller entered error passive.
    ErrorPassive {
        /// Transmit error counter.
        tec: u16,
        /// Receive error counter.
        rec: u16,
    },
    /// Controller entered bus-off.
    BusOff {
        /// Transmit error counter.
        tec: u16,
        /// Receive error counter.
        rec: u16,
    },
    /// Controller returned to error active.
    Recovered {
        /// State before recovery.
        from: ErrorState,
    },
}

impl CanFinding {
    /// Stable identifier for this finding kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnknownId { .. } => "CAN-UNKNOWN-ID",
            Self::UnexpectedDlc { .. } => "CAN-UNEXPECTED-DLC",
            Self::DlcChanged { .. } => "CAN-DLC-CHANGED",
            Self::PeriodDeviation { .. } => "CAN-PERIOD-DEVIATION",
            Self::NonMonotonicTimestamp { .. } => "CAN-NON-MONOTONIC-TIMESTAMP",
            Self::IdTableFull { .. } => "CAN-ID-TABLE-FULL",
            Self::ErrorBurst { .. } => "CAN-ERROR-BURST",
            Self::ErrorWarning { .. } => "CAN-ERROR-WARNING",
            Self::ErrorPassive { .. } => "CAN-ERROR-PASSIVE",
            Self::BusOff { .. } => "CAN-BUS-OFF",
            Self::Recovered { .. } => "CAN-RECOVERED",
        }
    }

    /// Advisory severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::BusOff { .. } => Severity::High,
            Self::UnknownId { .. }
            | Self::UnexpectedDlc { .. }
            | Self::IdTableFull { .. }
            | Self::ErrorBurst { .. }
            | Self::ErrorPassive { .. } => Severity::Medium,
            Self::DlcChanged { .. }
            | Self::PeriodDeviation { .. }
            | Self::NonMonotonicTimestamp { .. }
            | Self::ErrorWarning { .. } => Severity::Low,
            Self::Recovered { .. } => Severity::Info,
        }
    }

    /// Evidence class.
    #[must_use]
    pub const fn class(&self) -> FindingClass {
        match self {
            Self::UnknownId { .. } | Self::UnexpectedDlc { .. } => FindingClass::PolicyViolation,
            Self::DlcChanged { .. }
            | Self::PeriodDeviation { .. }
            | Self::NonMonotonicTimestamp { .. } => FindingClass::Anomaly,
            Self::IdTableFull { .. } => FindingClass::Capacity,
            Self::ErrorBurst { .. }
            | Self::ErrorWarning { .. }
            | Self::ErrorPassive { .. }
            | Self::BusOff { .. }
            | Self::Recovered { .. } => FindingClass::BusHealth,
        }
    }
}

impl fmt::Display for CanFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())?;
        match self {
            Self::UnknownId { id } | Self::NonMonotonicTimestamp { id } => write!(f, ": id {id}"),
            Self::UnexpectedDlc { id, dlc, expected } => {
                write!(f, ": id {id} dlc {dlc} expected {expected}")
            }
            Self::DlcChanged { id, previous, current } => {
                write!(f, ": id {id} dlc {previous} -> {current}")
            }
            Self::PeriodDeviation { id, interval_us, expected_us } => {
                write!(f, ": id {id} interval {interval_us} us expected {expected_us} us")
            }
            Self::IdTableFull { id, capacity } => write!(f, ": id {id} capacity {capacity}"),
            Self::ErrorBurst { count } => write!(f, ": {count} errors"),
            Self::ErrorWarning { tec, rec }
            | Self::ErrorPassive { tec, rec }
            | Self::BusOff { tec, rec } => write!(f, ": tec {tec} rec {rec}"),
            Self::Recovered { from } => write!(f, ": from {from:?}"),
        }
    }
}

/// Maximum findings returned per call.
pub const MAX_FINDINGS: usize = 8;

/// Findings from one call (fixed capacity [`MAX_FINDINGS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Findings {
    items: [Option<CanFinding>; MAX_FINDINGS],
    len: usize,
    dropped: u8,
}

impl Findings {
    /// An empty container.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    /// Append a finding; returns `false` (and counts a drop) when full.
    pub(crate) fn push(&mut self, finding: CanFinding) -> bool {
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

    /// Number of recorded findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u8 {
        self.dropped
    }

    /// Iterate recorded findings in detection order.
    pub fn iter(&self) -> impl Iterator<Item = &CanFinding> + '_ {
        self.items.iter().filter_map(Option::as_ref)
    }

    /// `true` if any recorded finding has the given stable code.
    #[must_use]
    pub fn contains_code(&self, code: &str) -> bool {
        self.iter().any(|f| f.code() == code)
    }

    /// Highest severity among recorded findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(CanFinding::severity).max()
    }
}

impl Default for Findings {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn capacity() {
        let mut f = Findings::new();
        for _ in 0..MAX_FINDINGS {
            assert!(f.push(CanFinding::ErrorBurst { count: 1 }));
        }
        assert!(!f.push(CanFinding::ErrorBurst { count: 1 }));
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.len(), MAX_FINDINGS);
    }

    #[test]
    fn display_and_severity() {
        let id = CanId::standard(0x123).unwrap();
        let x = CanFinding::UnknownId { id };
        assert_eq!(x.to_string(), "CAN-UNKNOWN-ID: id 0x123");
        assert_eq!(x.severity(), Severity::Medium);
        assert_eq!(CanFinding::BusOff { tec: 256, rec: 0 }.severity(), Severity::High);
        assert_eq!(
            CanFinding::Recovered { from: ErrorState::BusOff }.class(),
            FindingClass::BusHealth
        );
    }
}
