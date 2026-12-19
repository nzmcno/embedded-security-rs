//! Stateful, bounded CAN observer.

use crate::bus_error::{BusErrorKind, ControllerStatus, ErrorCounters, ErrorState};
use crate::finding::{CanFinding, Findings};
use crate::frame::FrameMeta;
use crate::id::CanId;
use crate::policy::CanPolicy;
use crate::stats::IdStats;
use crate::timing::frame_duration_ns;

/// Passive CAN observer that tracks up to `N` identifiers.
///
/// RAM estimate (not measured): about `N × 96 + 128` bytes (policy included).
/// `CanObserver<64>` is about 6.3 KiB. Per-frame work is O(N + rules) (linear lookups).
#[derive(Debug, Clone)]
pub struct CanObserver<'p, const N: usize> {
    policy: CanPolicy<'p>,
    table: [Option<IdStats>; N],
    frames: u32,
    untracked_frames: u32,
    table_full_reported: bool,
    busy_ns: u64,
    load_window_start_us: Option<u64>,
    errors: ErrorCounters,
    error_window_start_us: u64,
    error_window_count: u16,
    state: ErrorState,
    findings_dropped: u32,
}

impl<'p, const N: usize> CanObserver<'p, N> {
    /// Create an observer.
    #[must_use]
    pub const fn new(policy: CanPolicy<'p>) -> Self {
        Self {
            policy,
            table: [None; N],
            frames: 0,
            untracked_frames: 0,
            table_full_reported: false,
            busy_ns: 0,
            load_window_start_us: None,
            errors: ErrorCounters::new(),
            error_window_start_us: 0,
            error_window_count: 0,
            state: ErrorState::Active,
            findings_dropped: 0,
        }
    }

    /// The active policy.
    #[must_use]
    pub const fn policy(&self) -> &CanPolicy<'p> {
        &self.policy
    }

    /// Observe one received frame.
    pub fn observe_frame(&mut self, frame: &FrameMeta) -> Findings {
        let mut out = Findings::new();
        self.frames = self.frames.saturating_add(1);

        if let Some(timing) = self.policy.timing {
            let ns = frame_duration_ns(frame, timing, self.policy.stuffing);
            self.busy_ns = self.busy_ns.saturating_add(ns);
            if self.load_window_start_us.is_none() {
                self.load_window_start_us = Some(frame.timestamp_us());
            }
        }

        let id = frame.id();
        let rule = self.policy.rule_for(id);
        let unknown = rule.is_none() && self.policy.flag_unknown_ids;
        if let Some(r) = rule {
            if let Some(expected) = r.dlc() {
                if expected != frame.dlc() {
                    out.push(CanFinding::UnexpectedDlc {
                        id,
                        dlc: frame.dlc(),
                        expected,
                    });
                }
            }
        }
        let period = rule.and_then(|r| r.period());

        let existing = self
            .table
            .iter()
            .position(|s| matches!(s, Some(st) if st.id() == id));
        let free = self.table.iter().position(Option::is_none);
        if let Some(Some(stats)) = existing.and_then(|i| self.table.get_mut(i)) {
            stats.update(frame, period, &mut out);
        } else if let Some(slot) = free.and_then(|i| self.table.get_mut(i)) {
            *slot = Some(IdStats::first(frame));
            if unknown {
                out.push(CanFinding::UnknownId { id });
            }
        } else {
            // Table full: count, report capacity once, and keep reporting unknown IDs on
            // every frame because they cannot be remembered.
            self.untracked_frames = self.untracked_frames.saturating_add(1);
            if !self.table_full_reported {
                self.table_full_reported = true;
                out.push(CanFinding::IdTableFull {
                    id,
                    capacity: u16::try_from(N).unwrap_or(u16::MAX),
                });
            }
            if unknown {
                out.push(CanFinding::UnknownId { id });
            }
        }
        self.finish(out)
    }

    /// Observe one error frame / bus error reported by the controller at `now_us`.
    pub fn observe_error_frame(&mut self, kind: BusErrorKind, now_us: u64) -> Findings {
        let mut out = Findings::new();
        self.errors.record(kind);
        // A clock that goes backwards gives 0 elapsed time and keeps the window.
        if now_us.saturating_sub(self.error_window_start_us) > self.policy.error_window_us
            || self.error_window_count == 0
        {
            self.error_window_start_us = now_us;
            self.error_window_count = 0;
        }
        self.error_window_count = self.error_window_count.saturating_add(1);
        let threshold = self.policy.error_burst_threshold;
        if threshold != 0 && self.error_window_count == threshold {
            out.push(CanFinding::ErrorBurst {
                count: self.error_window_count,
            });
        }
        self.finish(out)
    }

    /// Observe a controller status snapshot. A finding is produced on each state change.
    pub fn observe_status(&mut self, status: ControllerStatus) -> Findings {
        let mut out = Findings::new();
        let previous = self.state;
        if status.state != previous {
            let (tec, rec) = (status.tec, status.rec);
            match status.state {
                ErrorState::Active => {
                    out.push(CanFinding::Recovered { from: previous });
                }
                ErrorState::Warning => {
                    self.errors.warning_entries = self.errors.warning_entries.saturating_add(1);
                    out.push(CanFinding::ErrorWarning { tec, rec });
                }
                ErrorState::Passive => {
                    self.errors.passive_entries = self.errors.passive_entries.saturating_add(1);
                    out.push(CanFinding::ErrorPassive { tec, rec });
                }
                ErrorState::BusOff => {
                    self.errors.bus_off_entries = self.errors.bus_off_entries.saturating_add(1);
                    out.push(CanFinding::BusOff { tec, rec });
                }
            }
            self.state = status.state;
        }
        self.finish(out)
    }

    fn finish(&mut self, out: Findings) -> Findings {
        self.findings_dropped = self
            .findings_dropped
            .saturating_add(u32::from(out.dropped()));
        out
    }

    /// Statistics for `id`, if tracked.
    #[must_use]
    pub fn stats_for(&self, id: CanId) -> Option<&IdStats> {
        self.table.iter().flatten().find(|s| s.id() == id)
    }

    /// Iterate statistics of all tracked identifiers (in insertion order).
    pub fn iter_stats(&self) -> impl Iterator<Item = &IdStats> + '_ {
        self.table.iter().flatten()
    }

    /// Number of tracked identifiers.
    #[must_use]
    pub fn tracked_ids(&self) -> usize {
        self.table.iter().filter(|s| s.is_some()).count()
    }

    /// Frames observed (saturating).
    #[must_use]
    pub const fn frames(&self) -> u32 {
        self.frames
    }

    /// Frames whose identifier did not fit in the table (saturating).
    #[must_use]
    pub const fn untracked_frames(&self) -> u32 {
        self.untracked_frames
    }

    /// Findings that did not fit in a [`Findings`] value (saturating).
    #[must_use]
    pub const fn findings_dropped(&self) -> u32 {
        self.findings_dropped
    }

    /// Cumulative error counters.
    #[must_use]
    pub const fn error_counters(&self) -> &ErrorCounters {
        &self.errors
    }

    /// Last reported controller state.
    #[must_use]
    pub const fn error_state(&self) -> ErrorState {
        self.state
    }

    /// Estimated bus load in per mille (‰) between the start of the load window and `now_us`.
    ///
    /// The window starts at the first frame observed with timing configured, or at the last
    /// [`reset_bus_load`](Self::reset_bus_load). `‰ = Σ estimated frame ns / elapsed µs`.
    /// The value is an approximation (see [`frame_bits`](crate::frame_bits)) and can exceed
    /// 1000 with coarse timestamps. Returns `None` without timing, before any frame, or when
    /// no time has elapsed.
    #[must_use]
    pub fn bus_load_permille(&self, now_us: u64) -> Option<u64> {
        if self.policy.timing.is_none() {
            return None;
        }
        let start = self.load_window_start_us?;
        let elapsed = now_us.checked_sub(start).filter(|&e| e > 0)?;
        Some(self.busy_ns / elapsed)
    }

    /// Start a new bus-load window at `now_us`.
    pub fn reset_bus_load(&mut self, now_us: u64) {
        self.busy_ns = 0;
        self.load_window_start_us = Some(now_us);
    }

    /// Forget all per-ID statistics (error counters and state are kept).
    pub fn clear_ids(&mut self) {
        self.table = [None; N];
        self.untracked_frames = 0;
        self.table_full_reported = false;
    }
}

impl<const N: usize> Default for CanObserver<'_, N> {
    fn default() -> Self {
        Self::new(CanPolicy::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::IdRule;
    use crate::timing::BusTiming;

    fn sid(raw: u16) -> CanId {
        CanId::standard(raw).unwrap()
    }

    fn f(raw: u16, t: u64) -> FrameMeta {
        FrameMeta::classic(sid(raw), 2, &[0x01, 0x02], t).unwrap()
    }

    #[test]
    fn tracks_new_ids() {
        let mut o: CanObserver<'_, 4> = CanObserver::default();
        assert!(o.observe_frame(&f(0x100, 0)).is_empty());
        assert!(o.observe_frame(&f(0x100, 10)).is_empty());
        assert!(o.observe_frame(&f(0x200, 20)).is_empty());
        assert_eq!(o.tracked_ids(), 2);
        assert_eq!(o.stats_for(sid(0x100)).map(IdStats::count), Some(2));
        assert_eq!(o.frames(), 3);
    }

    #[test]
    fn zero_capacity_table() {
        let mut o: CanObserver<'_, 0> = CanObserver::default();
        let out = o.observe_frame(&f(0x100, 0));
        assert!(out.contains_code("CAN-ID-TABLE-FULL"));
        let out = o.observe_frame(&f(0x101, 1));
        assert!(out.is_empty(), "table-full is reported once");
        assert_eq!(o.untracked_frames(), 2);
    }

    #[test]
    fn unexpected_dlc_rule() {
        let rules = [IdRule::new(sid(0x100)).with_dlc(8)];
        let mut o: CanObserver<'_, 4> = CanObserver::new(CanPolicy::new(&rules));
        let out = o.observe_frame(&f(0x100, 0));
        assert!(out.iter().any(|x| *x
            == CanFinding::UnexpectedDlc {
                id: sid(0x100),
                dlc: 2,
                expected: 8
            }));
    }

    #[test]
    fn bus_load_requires_timing_and_elapsed_time() {
        let mut o: CanObserver<'_, 4> = CanObserver::default();
        o.observe_frame(&f(0x100, 0));
        assert_eq!(o.bus_load_permille(1_000), None); // no timing configured
        let mut p = CanPolicy::default();
        p.timing = Some(BusTiming::classic(500_000).unwrap());
        let mut o: CanObserver<'_, 4> = CanObserver::new(p);
        assert_eq!(o.bus_load_permille(1_000), None); // no frame yet
        o.observe_frame(&f(0x100, 0));
        assert_eq!(o.bus_load_permille(0), None); // no elapsed time
        assert!(o.bus_load_permille(1_000).is_some());
    }

    #[test]
    fn error_state_transitions() {
        let mut o: CanObserver<'_, 1> = CanObserver::default();
        assert!(o.observe_status(ControllerStatus::from_counters(10, 0)).is_empty());
        let out = o.observe_status(ControllerStatus::from_counters(128, 0));
        assert!(out.contains_code("CAN-ERROR-PASSIVE"));
        let out = o.observe_status(ControllerStatus::from_counters(256, 0));
        assert!(out.contains_code("CAN-BUS-OFF"));
        let out = o.observe_status(ControllerStatus::from_counters(0, 0));
        assert!(out
            .iter()
            .any(|x| *x == CanFinding::Recovered { from: ErrorState::BusOff }));
        assert_eq!(o.error_counters().passive_entries, 1);
        assert_eq!(o.error_counters().bus_off_entries, 1);
        assert_eq!(o.error_state(), ErrorState::Active);
    }
}
