//! Per-identifier statistics.

use core::fmt;

use crate::finding::{CanFinding, Findings};
use crate::frame::FrameMeta;
use crate::id::CanId;
use crate::policy::PeriodRule;

/// Bounded statistics for one identifier. No payload bytes are stored; the last payload
/// digest is kept privately for change counting and omitted from `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdStats {
    id: CanId,
    count: u32,
    remote_frames: u32,
    first_seen_us: u64,
    last_seen_us: u64,
    min_interval_us: u64,
    max_interval_us: u64,
    interval_sum_us: u64,
    interval_count: u32,
    last_dlc: u8,
    dlc_changes: u32,
    last_digest: Option<u32>,
    payload_changes: u32,
    period_deviations: u32,
    non_monotonic: u32,
}

impl IdStats {
    pub(crate) fn first(frame: &FrameMeta) -> Self {
        Self {
            id: frame.id(),
            count: 1,
            remote_frames: u32::from(frame.is_remote()),
            first_seen_us: frame.timestamp_us(),
            last_seen_us: frame.timestamp_us(),
            min_interval_us: u64::MAX,
            max_interval_us: 0,
            interval_sum_us: 0,
            interval_count: 0,
            last_dlc: frame.dlc(),
            dlc_changes: 0,
            last_digest: frame.payload_digest(),
            payload_changes: 0,
            period_deviations: 0,
            non_monotonic: 0,
        }
    }

    /// Update with a later frame of the same identifier and append anomaly findings.
    pub(crate) fn update(
        &mut self,
        frame: &FrameMeta,
        period: Option<PeriodRule>,
        out: &mut Findings,
    ) {
        self.count = self.count.saturating_add(1);
        if frame.is_remote() {
            self.remote_frames = self.remote_frames.saturating_add(1);
        }
        match frame.timestamp_us().checked_sub(self.last_seen_us) {
            Some(interval) => {
                self.min_interval_us = self.min_interval_us.min(interval);
                self.max_interval_us = self.max_interval_us.max(interval);
                self.interval_sum_us = self.interval_sum_us.saturating_add(interval);
                self.interval_count = self.interval_count.saturating_add(1);
                self.last_seen_us = frame.timestamp_us();
                if let Some(rule) = period {
                    let deviation = interval.abs_diff(u64::from(rule.expected_us));
                    if deviation > u64::from(rule.tolerance_us) {
                        self.period_deviations = self.period_deviations.saturating_add(1);
                        out.push(CanFinding::PeriodDeviation {
                            id: self.id,
                            interval_us: interval,
                            expected_us: rule.expected_us,
                        });
                    }
                }
            }
            None => {
                self.non_monotonic = self.non_monotonic.saturating_add(1);
                out.push(CanFinding::NonMonotonicTimestamp { id: self.id });
            }
        }
        if frame.dlc() != self.last_dlc {
            self.dlc_changes = self.dlc_changes.saturating_add(1);
            out.push(CanFinding::DlcChanged {
                id: self.id,
                previous: self.last_dlc,
                current: frame.dlc(),
            });
            self.last_dlc = frame.dlc();
        }
        if let Some(digest) = frame.payload_digest() {
            if self.last_digest.is_some_and(|last| last != digest) {
                self.payload_changes = self.payload_changes.saturating_add(1);
            }
            self.last_digest = Some(digest);
        }
    }

    /// Identifier.
    #[must_use]
    pub const fn id(&self) -> CanId {
        self.id
    }

    /// Frames seen (saturating).
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Remote frames seen (saturating).
    #[must_use]
    pub const fn remote_frames(&self) -> u32 {
        self.remote_frames
    }

    /// Timestamp of the first frame, µs.
    #[must_use]
    pub const fn first_seen_us(&self) -> u64 {
        self.first_seen_us
    }

    /// Timestamp of the latest frame in time order, µs. Out-of-order frames do not move it back.
    #[must_use]
    pub const fn last_seen_us(&self) -> u64 {
        self.last_seen_us
    }

    /// Smallest inter-arrival interval, µs (`None` before the second frame).
    #[must_use]
    pub const fn min_interval_us(&self) -> Option<u64> {
        if self.interval_count == 0 {
            None
        } else {
            Some(self.min_interval_us)
        }
    }

    /// Largest inter-arrival interval, µs (`None` before the second frame).
    #[must_use]
    pub const fn max_interval_us(&self) -> Option<u64> {
        if self.interval_count == 0 {
            None
        } else {
            Some(self.max_interval_us)
        }
    }

    /// Mean inter-arrival interval, µs, rounded down (`None` before the second frame). The sum
    /// saturates at `u64::MAX`.
    #[must_use]
    pub const fn mean_interval_us(&self) -> Option<u64> {
        if self.interval_count == 0 {
            None
        } else {
            Some(self.interval_sum_us / self.interval_count as u64)
        }
    }

    /// Number of recorded intervals.
    #[must_use]
    pub const fn interval_count(&self) -> u32 {
        self.interval_count
    }

    /// Most recent DLC.
    #[must_use]
    pub const fn last_dlc(&self) -> u8 {
        self.last_dlc
    }

    /// DLC changes between consecutive frames.
    #[must_use]
    pub const fn dlc_changes(&self) -> u32 {
        self.dlc_changes
    }

    /// Payload changes between consecutive data frames (digest-based, so collisions can hide a
    /// change).
    #[must_use]
    pub const fn payload_changes(&self) -> u32 {
        self.payload_changes
    }

    /// Intervals outside the expected period tolerance.
    #[must_use]
    pub const fn period_deviations(&self) -> u32 {
        self.period_deviations
    }

    /// Frames whose timestamp was earlier than the latest seen.
    #[must_use]
    pub const fn non_monotonic(&self) -> u32 {
        self.non_monotonic
    }
}

impl fmt::Debug for IdStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdStats")
            .field("id", &self.id)
            .field("count", &self.count)
            .field("remote_frames", &self.remote_frames)
            .field("first_seen_us", &self.first_seen_us)
            .field("last_seen_us", &self.last_seen_us)
            .field("min_interval_us", &self.min_interval_us())
            .field("max_interval_us", &self.max_interval_us())
            .field("mean_interval_us", &self.mean_interval_us())
            .field("last_dlc", &self.last_dlc)
            .field("dlc_changes", &self.dlc_changes)
            .field("payload_changes", &self.payload_changes)
            .field("period_deviations", &self.period_deviations)
            .field("non_monotonic", &self.non_monotonic)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn frame(dlc: u8, data: &[u8], t: u64) -> FrameMeta {
        FrameMeta::classic(CanId::standard(0x10).unwrap(), dlc, data, t).unwrap()
    }

    #[test]
    fn intervals() {
        let mut s = IdStats::first(&frame(1, &[0], 100));
        let mut out = Findings::new();
        assert_eq!(s.min_interval_us(), None);
        assert_eq!(s.mean_interval_us(), None);
        s.update(&frame(1, &[0], 1_100), None, &mut out); // interval 1000
        s.update(&frame(1, &[0], 4_100), None, &mut out); // interval 3000
        assert_eq!(s.min_interval_us(), Some(1_000));
        assert_eq!(s.max_interval_us(), Some(3_000));
        assert_eq!(s.mean_interval_us(), Some(2_000));
        assert_eq!(s.count(), 3);
        assert!(out.is_empty());
    }

    #[test]
    fn period_tolerance_is_strict() {
        let rule = Some(PeriodRule {
            expected_us: 10_000,
            tolerance_us: 500,
        });
        let mut s = IdStats::first(&frame(1, &[0], 0));
        let mut out = Findings::new();
        s.update(&frame(1, &[0], 10_500), rule, &mut out); // deviation 500: allowed
        assert!(out.is_empty());
        s.update(&frame(1, &[0], 20_999), rule, &mut out); // interval 10 499: allowed
        assert!(out.is_empty());
        s.update(&frame(1, &[0], 30_498), rule, &mut out); // interval 9 499: deviation 501
        assert_eq!(out.len(), 1);
        assert_eq!(s.period_deviations(), 1);
    }

    #[test]
    fn dlc_and_payload_changes() {
        let mut s = IdStats::first(&frame(2, &[1, 2], 0));
        let mut out = Findings::new();
        s.update(&frame(2, &[1, 2], 1), None, &mut out);
        assert_eq!(s.payload_changes(), 0);
        s.update(&frame(2, &[1, 3], 2), None, &mut out);
        assert_eq!(s.payload_changes(), 1);
        s.update(&frame(1, &[1], 3), None, &mut out);
        assert_eq!(s.dlc_changes(), 1);
        assert!(out.iter().any(|f| matches!(
            f,
            CanFinding::DlcChanged {
                previous: 2,
                current: 1,
                ..
            }
        )));
    }

    #[test]
    fn non_monotonic_does_not_record_interval() {
        let mut s = IdStats::first(&frame(1, &[0], 1_000));
        let mut out = Findings::new();
        s.update(&frame(1, &[0], 500), None, &mut out);
        assert_eq!(s.non_monotonic(), 1);
        assert_eq!(s.interval_count(), 0);
        assert_eq!(s.last_seen_us(), 1_000);
        assert!(out.contains_code("CAN-NON-MONOTONIC-TIMESTAMP"));
    }

    #[test]
    fn debug_has_no_digest() {
        let s = IdStats::first(&frame(1, &[0x42], 0));
        let d = format!("{s:?}");
        assert!(!d.contains("digest"), "{d}");
    }
}
