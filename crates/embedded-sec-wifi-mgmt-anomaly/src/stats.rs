//! Saturating counters and the bounded reason-code histogram.

use crate::body::TeardownKind;

/// Detector counters. All counters saturate at `u32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct DetectorStats {
    /// Frames passed to `observe` / `observe_frame`.
    pub frames: u32,
    /// Frames rejected as truncated (including bodies of analysed subtypes).
    pub malformed: u32,
    /// Frames rejected for an unsupported protocol version or non-management type.
    pub non_management: u32,
    /// Deauthentication frames.
    pub deauthentication: u32,
    /// Disassociation frames.
    pub disassociation: u32,
    /// Teardown frames with the Protected bit set.
    pub protected_teardown: u32,
    /// Beacons and Probe Responses.
    pub beacon_like: u32,
    /// Protected bodies of other subtypes (not interpreted).
    pub encrypted_other: u32,
    /// Other management subtypes, including reserved ones.
    pub other_subtypes: u32,
    /// Timestamps clamped because they were slightly older than the newest.
    pub reordered: u32,
    /// Backward clock jumps beyond the reorder tolerance (state reset).
    pub clock_resets: u32,
    /// BSS entries evicted to make room.
    pub bss_evictions: u32,
    /// Flood entries evicted to make room.
    pub flood_evictions: u32,
    /// Findings stored in reports.
    pub findings: u32,
    /// Findings that did not fit into a report.
    pub findings_dropped: u32,
    /// Findings suppressed by `realert_interval_ms`.
    pub findings_suppressed: u32,
}

pub(crate) fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

/// Count for one reason code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ReasonCount {
    /// Wire value of the reason code.
    pub code: u16,
    /// Deauthentication frames with this code.
    pub deauthentication: u32,
    /// Disassociation frames with this code.
    pub disassociation: u32,
}

impl ReasonCount {
    const EMPTY: Self = Self {
        code: 0,
        deauthentication: 0,
        disassociation: 0,
    };

    /// Total frames with this code.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.deauthentication.saturating_add(self.disassociation)
    }
}

/// Bounded histogram of reason codes, sorted by code.
///
/// The first `R` distinct codes get their own bucket; later distinct codes
/// are counted in [`ReasonStats::overflow`]. Counters saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReasonStats<const R: usize> {
    entries: [ReasonCount; R],
    len: usize,
    overflow: u32,
    encrypted: u32,
}

impl<const R: usize> ReasonStats<R> {
    /// An empty histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [ReasonCount::EMPTY; R],
            len: 0,
            overflow: 0,
            encrypted: 0,
        }
    }

    /// Records one teardown frame; `None` means the reason was encrypted.
    pub fn record(&mut self, kind: TeardownKind, code: Option<u16>) {
        let Some(code) = code else {
            bump(&mut self.encrypted);
            return;
        };
        let pos = match self.as_slice().binary_search_by_key(&code, |e| e.code) {
            Ok(pos) => pos,
            Err(pos) => {
                if self.len >= R {
                    bump(&mut self.overflow);
                    return;
                }
                // Shift [pos, len) right by one; len < R so len + 1 <= R.
                let Some(window) = self.entries.get_mut(pos..=self.len) else {
                    bump(&mut self.overflow);
                    return;
                };
                window.rotate_right(1);
                if let Some(first) = window.first_mut() {
                    *first = ReasonCount {
                        code,
                        ..ReasonCount::EMPTY
                    };
                }
                self.len += 1;
                pos
            }
        };
        if let Some(entry) = self.entries.get_mut(pos) {
            match kind {
                TeardownKind::Deauthentication => bump(&mut entry.deauthentication),
                TeardownKind::Disassociation => bump(&mut entry.disassociation),
            }
        }
    }

    /// Buckets in ascending code order.
    #[must_use]
    pub fn as_slice(&self) -> &[ReasonCount] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Count for `code`, if it has a bucket.
    #[must_use]
    pub fn get(&self, code: u16) -> Option<&ReasonCount> {
        let s = self.as_slice();
        s.binary_search_by_key(&code, |e| e.code)
            .ok()
            .and_then(|i| s.get(i))
    }

    /// Frames whose code did not fit into a bucket.
    #[must_use]
    pub const fn overflow(&self) -> u32 {
        self.overflow
    }

    /// Protected teardown frames (reason not readable).
    #[must_use]
    pub const fn encrypted(&self) -> u32 {
        self.encrypted
    }

    /// Clears all buckets and counters.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

impl<const R: usize> Default for ReasonStats<R> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_buckets_and_overflow() {
        let mut s: ReasonStats<3> = ReasonStats::new();
        s.record(TeardownKind::Deauthentication, Some(7));
        s.record(TeardownKind::Deauthentication, Some(1));
        s.record(TeardownKind::Disassociation, Some(7));
        s.record(TeardownKind::Disassociation, Some(4));
        s.record(TeardownKind::Deauthentication, Some(9)); // fourth distinct code
        s.record(TeardownKind::Deauthentication, Some(9));
        s.record(TeardownKind::Deauthentication, None);
        let codes: std::vec::Vec<u16> = s.as_slice().iter().map(|e| e.code).collect();
        assert_eq!(codes, [1, 4, 7]);
        let seven = s.get(7).unwrap();
        assert_eq!((seven.deauthentication, seven.disassociation), (1, 1));
        assert_eq!(seven.total(), 2);
        assert_eq!(s.get(4).unwrap().disassociation, 1);
        assert!(s.get(9).is_none());
        assert_eq!(s.overflow(), 2);
        assert_eq!(s.encrypted(), 1);
        s.clear();
        assert!(s.as_slice().is_empty());
        assert_eq!(s.overflow(), 0);
    }

    #[test]
    fn zero_capacity_counts_overflow_only() {
        let mut s: ReasonStats<0> = ReasonStats::new();
        s.record(TeardownKind::Deauthentication, Some(1));
        assert!(s.as_slice().is_empty());
        assert_eq!(s.overflow(), 1);
    }

    #[test]
    fn insert_at_front_middle_and_end() {
        let mut s: ReasonStats<4> = ReasonStats::default();
        for code in [5u16, 1, 3, 9] {
            s.record(TeardownKind::Deauthentication, Some(code));
        }
        let codes: std::vec::Vec<u16> = s.as_slice().iter().map(|e| e.code).collect();
        assert_eq!(codes, [1, 3, 5, 9]);
        for e in s.as_slice() {
            assert_eq!(e.deauthentication, 1);
            assert_eq!(e.disassociation, 0);
        }
    }

    #[test]
    fn counters_saturate() {
        let mut c = u32::MAX - 1;
        bump(&mut c);
        bump(&mut c);
        assert_eq!(c, u32::MAX);
        let e = ReasonCount {
            code: 1,
            deauthentication: u32::MAX,
            disassociation: 5,
        };
        assert_eq!(e.total(), u32::MAX);
    }
}
