//! Stateful comparison of observations against a [`Baseline`].

use crate::baseline::Baseline;
use crate::deviation::{Deviation, DeviationKey, Deviations};
use crate::error::Error;
use crate::types::{HostId, Observation, Protocol, Service};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DedupEntry {
    key: DeviationKey,
    last_reported_ms: u64,
}

/// Outcome of a report attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Report {
    /// The key was not tracked before.
    NewKey,
    /// The key was tracked and its suppression window had elapsed.
    Repeated,
    /// The key was reported within the suppression window.
    Suppressed,
}

/// Monitor counters (saturating).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MonitorStats {
    /// Observations passed to [`BaselineMonitor::observe`].
    pub observations: u64,
    /// Deviations handed to an output buffer (including ones the buffer had
    /// to count as dropped).
    pub reported: u64,
    /// Deviations suppressed by the suppression window.
    pub suppressed: u64,
    /// Dedup entries replaced because the dedup table was full. Each
    /// eviction may cause a later duplicate report (fail-open).
    pub dedup_evictions: u32,
}

/// Compares observations with a [`Baseline`] and reports deduplicated
/// [`Deviation`]s.
///
/// * `H` – maximum number of baseline hosts (presence tracking).
/// * `D` – capacity of the deduplication table.
///
/// RAM ≈ `16 × H + 48 × D + ~120` bytes plus the borrowed baseline
/// (estimate, not measured). Every call is bounded by the baseline sizes and
/// `D`; nothing allocates.
#[derive(Debug, Clone)]
pub struct BaselineMonitor<'a, const H: usize, const D: usize> {
    baseline: Baseline<'a>,
    started_ms: u64,
    last_seen: [Option<u64>; H],
    dedup: [Option<DedupEntry>; D],
    rate_window_start_ms: u64,
    rate_count: u32,
    stats: MonitorStats,
}

impl<'a, const H: usize, const D: usize> BaselineMonitor<'a, H, D> {
    /// Creates a monitor. `now_ms` is the reference time for missing-host
    /// detection of hosts that are never seen and for the first rate window.
    ///
    /// # Errors
    ///
    /// * [`Error::TooManyBaselineHosts`] if `baseline.hosts.len() > H`.
    /// * [`Error::InvalidRateWindow`] if a rate limit has `window_ms == 0`.
    pub fn new(baseline: Baseline<'a>, now_ms: u64) -> Result<Self, Error> {
        if baseline.hosts.len() > H {
            return Err(Error::TooManyBaselineHosts {
                capacity: H,
                configured: baseline.hosts.len(),
            });
        }
        if let Some(rate) = baseline.new_host_rate {
            if rate.window_ms == 0 {
                return Err(Error::InvalidRateWindow);
            }
        }
        Ok(Self {
            baseline,
            started_ms: now_ms,
            last_seen: [None; H],
            dedup: [None; D],
            rate_window_start_ms: now_ms,
            rate_count: 0,
            stats: MonitorStats::default(),
        })
    }

    /// Compares one observation with the baseline and appends any deviation
    /// to `out`.
    pub fn observe<const M: usize>(
        &mut self,
        observation: Observation,
        now_ms: u64,
        out: &mut Deviations<M>,
    ) {
        self.stats.observations = self.stats.observations.saturating_add(1);
        match observation {
            Observation::Host(host) => self.observe_host(host, now_ms, out),
            Observation::Service(service) => self.observe_service(service, now_ms, out),
            Observation::Protocol(protocol) => self.observe_protocol(protocol, now_ms, out),
        }
    }

    /// Reports [`Deviation::HostMissing`] for every required host that has
    /// not been observed for at least `host_missing_timeout_ms` (measured
    /// from its last observation, or from monitor creation if never seen).
    /// Does nothing when the timeout is `0`. Call periodically.
    pub fn check_missing<const M: usize>(&mut self, now_ms: u64, out: &mut Deviations<M>) {
        let timeout = self.baseline.host_missing_timeout_ms;
        if timeout == 0 {
            return;
        }
        let hosts = self.baseline.hosts;
        for (index, expected) in hosts.iter().enumerate() {
            if !expected.required {
                continue;
            }
            let last = self.last_seen.get(index).copied().flatten();
            let reference = last.unwrap_or(self.started_ms);
            if now_ms.saturating_sub(reference) >= timeout {
                let deviation = Deviation::HostMissing {
                    baseline_index: index,
                    host: expected.id,
                    last_seen_ms: last,
                    at_ms: now_ms,
                };
                let _ = self.report(deviation, now_ms, out);
            }
        }
    }

    /// Last time the baseline host at `baseline_index` was observed.
    #[must_use]
    pub fn last_seen_ms(&self, baseline_index: usize) -> Option<u64> {
        self.last_seen.get(baseline_index).copied().flatten()
    }

    /// The baseline in use.
    #[must_use]
    pub const fn baseline(&self) -> &Baseline<'a> {
        &self.baseline
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> MonitorStats {
        self.stats
    }

    fn observe_host<const M: usize>(&mut self, host: HostId, now_ms: u64, out: &mut Deviations<M>) {
        let hosts = self.baseline.hosts;
        let mut known = false;
        for (state, expected) in self.last_seen.iter_mut().zip(hosts.iter()) {
            if expected.id.matches(&host) {
                known = true;
                // Keep the newest timestamp if the caller's clock goes back.
                let newest = match *state {
                    Some(previous) if previous > now_ms => previous,
                    _ => now_ms,
                };
                *state = Some(newest);
            }
        }
        if known {
            return;
        }
        let report = self.report(Deviation::UnknownHost { host, at_ms: now_ms }, now_ms, out);
        if report == Report::NewKey {
            self.count_new_host(now_ms, out);
        }
    }

    fn observe_service<const M: usize>(
        &mut self,
        service: Service,
        now_ms: u64,
        out: &mut Deviations<M>,
    ) {
        if !self.baseline.is_known_service(&service) {
            let _ = self.report(Deviation::UnknownService { service, at_ms: now_ms }, now_ms, out);
        }
    }

    fn observe_protocol<const M: usize>(
        &mut self,
        protocol: Protocol,
        now_ms: u64,
        out: &mut Deviations<M>,
    ) {
        if !self.baseline.is_expected_protocol(protocol) {
            let _ = self.report(
                Deviation::UnexpectedProtocol {
                    protocol,
                    at_ms: now_ms,
                },
                now_ms,
                out,
            );
        }
    }

    /// Fixed-window counting of new unknown hosts.
    fn count_new_host<const M: usize>(&mut self, now_ms: u64, out: &mut Deviations<M>) {
        let Some(rate) = self.baseline.new_host_rate else {
            return;
        };
        if now_ms.saturating_sub(self.rate_window_start_ms) >= rate.window_ms {
            self.rate_window_start_ms = now_ms;
            self.rate_count = 0;
        }
        self.rate_count = self.rate_count.saturating_add(1);
        if self.rate_count > rate.max_new_hosts {
            let deviation = Deviation::RateExceeded {
                new_hosts: self.rate_count,
                limit: rate.max_new_hosts,
                window_start_ms: self.rate_window_start_ms,
                at_ms: now_ms,
            };
            let _ = self.report(deviation, now_ms, out);
        }
    }

    /// Emits `deviation` unless suppressed and updates the dedup table.
    fn report<const M: usize>(
        &mut self,
        deviation: Deviation,
        now_ms: u64,
        out: &mut Deviations<M>,
    ) -> Report {
        let key = deviation.key();
        let window = self.baseline.suppression_window_ms;
        let mut outcome = Report::NewKey;
        if let Some(entry) = self.dedup.iter_mut().flatten().find(|e| e.key == key) {
            if window != 0 && now_ms.saturating_sub(entry.last_reported_ms) < window {
                self.stats.suppressed = self.stats.suppressed.saturating_add(1);
                return Report::Suppressed;
            }
            entry.last_reported_ms = now_ms;
            outcome = Report::Repeated;
        }
        if outcome == Report::NewKey {
            self.remember(key, now_ms);
        }
        out.push(deviation);
        self.stats.reported = self.stats.reported.saturating_add(1);
        outcome
    }

    /// Stores a new dedup key, evicting the least recently reported entry
    /// when the table is full. With `D == 0` nothing is stored.
    fn remember(&mut self, key: DeviationKey, now_ms: u64) {
        let entry = DedupEntry {
            key,
            last_reported_ms: now_ms,
        };
        if let Some(slot) = self.dedup.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(entry);
            return;
        }
        let mut victim: Option<(usize, u64)> = None;
        for (index, slot) in self.dedup.iter().enumerate() {
            if let Some(existing) = slot {
                match victim {
                    Some((_, oldest)) if oldest <= existing.last_reported_ms => {}
                    _ => victim = Some((index, existing.last_reported_ms)),
                }
            }
        }
        if let Some((index, _)) = victim {
            if let Some(slot) = self.dedup.get_mut(index) {
                *slot = Some(entry);
                self.stats.dedup_evictions = self.stats.dedup_evictions.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MacAddr;

    #[test]
    fn dedup_eviction_replaces_oldest() {
        let baseline = Baseline::new(&[], &[], &[]).with_suppression_window(1_000);
        let mut m: BaselineMonitor<'_, 0, 2> = BaselineMonitor::new(baseline, 0).unwrap();
        let mut out: Deviations<8> = Deviations::new();
        for (t, n) in [(0u64, 1u8), (10, 2), (20, 3)] {
            m.observe(Observation::Protocol(Protocol::Ip(n)), t, &mut out);
        }
        assert_eq!(out.len(), 3);
        assert_eq!(m.stats().dedup_evictions, 1);
        // Protocol 1 (oldest) was evicted, so it is reported again (fail-open);
        // protocol 3 is still suppressed.
        m.observe(Observation::Protocol(Protocol::Ip(3)), 30, &mut out);
        assert_eq!(out.len(), 3);
        m.observe(Observation::Protocol(Protocol::Ip(1)), 40, &mut out);
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn zero_dedup_capacity_reports_everything() {
        let baseline = Baseline::new(&[], &[], &[]);
        let mut m: BaselineMonitor<'_, 0, 0> = BaselineMonitor::new(baseline, 0).unwrap();
        let mut out: Deviations<4> = Deviations::new();
        let host = Observation::Host(HostId::Mac(MacAddr([2, 0, 0, 0, 0, 9])));
        m.observe(host, 0, &mut out);
        m.observe(host, 1, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(m.stats().suppressed, 0);
    }
}
