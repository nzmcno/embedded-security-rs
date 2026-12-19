//! Fixed-capacity bidirectional flow table.

use crate::key::{Direction, FlowKey, TcpFlags};
use crate::record::{Counter, FlowRecord, ProtocolCounters};
use crate::top::TopFlows;

/// What to do with a packet of a new flow when every slot is occupied and no
/// slot is idle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FullTablePolicy {
    /// Evict the least recently seen flow (its counters are merged into the
    /// [`OverflowBucket`]) and track the new flow.
    EvictLeastRecentlySeen,
    /// Keep existing flows; account the new packet in the
    /// [`OverflowBucket`] as untracked traffic.
    AggregateNewFlows,
}

/// Configuration of a [`FlowTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowTableConfig {
    /// A flow silent for at least this long is idle: it may be returned by
    /// [`FlowTable::poll_expired`] or reclaimed when the table is full.
    /// `0` disables idle expiry.
    pub idle_timeout_ms: u64,
    /// Behaviour when the table is full and no flow is idle.
    pub when_full: FullTablePolicy,
}

impl FlowTableConfig {
    /// Builds a configuration.
    #[must_use]
    pub const fn new(idle_timeout_ms: u64, when_full: FullTablePolicy) -> Self {
        Self {
            idle_timeout_ms,
            when_full,
        }
    }
}

impl Default for FlowTableConfig {
    /// 60 s idle timeout, evict least recently seen when full.
    fn default() -> Self {
        Self::new(60_000, FullTablePolicy::EvictLeastRecentlySeen)
    }
}

/// Result of [`FlowTable::record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordOutcome {
    /// The packet updated an existing flow in the given direction.
    Updated(Direction),
    /// A new flow was created in a free slot.
    Created,
    /// A new flow was created after an idle flow was reclaimed into the
    /// overflow bucket.
    CreatedAfterReclaim,
    /// A new flow was created after the least recently seen active flow was
    /// evicted into the overflow bucket.
    CreatedAfterEviction,
    /// The table was full; the packet was accounted in the overflow bucket
    /// only.
    Untracked,
}

/// Aggregate of traffic that is no longer (or never was) attributed to an
/// individual flow. Nothing recorded is ever dropped silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OverflowBucket {
    /// Traffic of evicted flows, reclaimed idle flows and untracked packets.
    pub traffic: Counter,
    /// Flows evicted while still active ([`FullTablePolicy::EvictLeastRecentlySeen`]).
    pub evicted_flows: u32,
    /// Idle flows reclaimed to make room for a new flow.
    pub reclaimed_idle_flows: u32,
    /// Packets that were never attributed to a flow
    /// ([`FullTablePolicy::AggregateNewFlows`] or zero capacity).
    pub untracked_packets: u64,
}

/// Fixed-capacity table of up to `N` bidirectional flows.
///
/// Lookup is a linear scan: every operation is O(N) with no allocation. RAM
/// is roughly `size_of::<Option<FlowRecord>>() * N` plus a fixed ~150 bytes
/// (estimate, see the README).
///
/// Accounting invariant (saturating): [`totals`](Self::totals) equals the sum
/// of all active records, plus [`overflow`](Self::overflow)`.traffic`, plus
/// every record handed to the caller by [`poll_expired`](Self::poll_expired),
/// [`remove`](Self::remove) or [`pop`](Self::pop).
#[derive(Debug, Clone)]
pub struct FlowTable<const N: usize> {
    slots: [Option<FlowRecord>; N],
    len: usize,
    config: FlowTableConfig,
    overflow: OverflowBucket,
    protocols: ProtocolCounters,
    totals: Counter,
}

impl<const N: usize> FlowTable<N> {
    /// Creates an empty table.
    #[must_use]
    pub fn new(config: FlowTableConfig) -> Self {
        Self {
            slots: [None; N],
            len: 0,
            config,
            overflow: OverflowBucket::default(),
            protocols: ProtocolCounters::default(),
            totals: Counter::ZERO,
        }
    }

    /// Accounts one packet.
    ///
    /// * `key` – the packet's five-tuple in its own orientation.
    /// * `length` – caller-defined length (frame, IP or payload length; be
    ///   consistent).
    /// * `tcp_flags` – the raw TCP flags octet, if the caller has it. Ignored
    ///   for non-TCP keys.
    /// * `now_ms` – caller clock in milliseconds (any epoch). Timestamps out
    ///   of order are tolerated.
    pub fn record(
        &mut self,
        key: FlowKey,
        length: u32,
        tcp_flags: Option<TcpFlags>,
        now_ms: u64,
    ) -> RecordOutcome {
        self.totals.add_packet(length);
        self.protocols.add(&key, length);

        for record in self.slots.iter_mut().flatten() {
            if let Some(direction) = record.key().matches(&key) {
                record.update(direction, length, tcp_flags, now_ms);
                return RecordOutcome::Updated(direction);
            }
        }

        let (index, outcome) = if let Some(free) = self.free_slot() {
            (free, RecordOutcome::Created)
        } else if let Some(idle) = self.oldest_idle(now_ms) {
            self.retire(idle);
            self.overflow.reclaimed_idle_flows = self.overflow.reclaimed_idle_flows.saturating_add(1);
            (idle, RecordOutcome::CreatedAfterReclaim)
        } else {
            match (self.config.when_full, self.least_recently_seen()) {
                (FullTablePolicy::EvictLeastRecentlySeen, Some(victim)) => {
                    self.retire(victim);
                    self.overflow.evicted_flows = self.overflow.evicted_flows.saturating_add(1);
                    (victim, RecordOutcome::CreatedAfterEviction)
                }
                // AggregateNewFlows, or N == 0 (nothing to evict).
                _ => {
                    self.overflow.traffic.add_packet(length);
                    self.overflow.untracked_packets = self.overflow.untracked_packets.saturating_add(1);
                    return RecordOutcome::Untracked;
                }
            }
        };

        let mut record = FlowRecord::new(key, now_ms);
        record.update(Direction::Forward, length, tcp_flags, now_ms);
        if let Some(slot) = self.slots.get_mut(index) {
            *slot = Some(record);
            self.len += 1;
            outcome
        } else {
            // Unreachable: `index` always comes from a scan of `slots`.
            // Keep accounting intact anyway.
            self.overflow.traffic.add_packet(length);
            self.overflow.untracked_packets = self.overflow.untracked_packets.saturating_add(1);
            RecordOutcome::Untracked
        }
    }

    /// Looks up the flow a packet with `key` (either orientation) belongs to.
    #[must_use]
    pub fn get(&self, key: &FlowKey) -> Option<&FlowRecord> {
        self.slots
            .iter()
            .flatten()
            .find(|record| record.key().matches(key).is_some())
    }

    /// Iterates over active flows in slot order.
    pub fn iter(&self) -> impl Iterator<Item = &FlowRecord> + '_ {
        self.slots.iter().flatten()
    }

    /// Removes and returns the idle flow with the oldest `last_seen_ms`, if
    /// any flow has been silent for at least the configured idle timeout.
    ///
    /// Call repeatedly (e.g. once per tick) to drain expired flows; each call
    /// is O(N). Returned records leave the table's accounting.
    pub fn poll_expired(&mut self, now_ms: u64) -> Option<FlowRecord> {
        let index = self.oldest_idle(now_ms)?;
        self.take(index)
    }

    /// Removes and returns the flow matching `key` in either orientation.
    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowRecord> {
        let index = self.slots.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|record| record.key().matches(key).is_some())
        })?;
        self.take(index)
    }

    /// Removes and returns any active flow (lowest slot first). Useful to
    /// flush the table at the end of an observation period.
    pub fn pop(&mut self) -> Option<FlowRecord> {
        let index = self.slots.iter().position(Option::is_some)?;
        self.take(index)
    }

    /// Up to `K` active flows ordered by total bytes, largest first.
    #[must_use]
    pub fn top_by_bytes<const K: usize>(&self) -> TopFlows<'_, K> {
        TopFlows::from_records(self.slots.iter().flatten())
    }

    /// Number of active flows.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no flow is active.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of active flows (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Configuration in use.
    #[must_use]
    pub const fn config(&self) -> &FlowTableConfig {
        &self.config
    }

    /// Traffic not attributed to an active flow, plus eviction counters.
    #[must_use]
    pub const fn overflow(&self) -> &OverflowBucket {
        &self.overflow
    }

    /// Per-IP-version and per-protocol totals of every recorded packet.
    #[must_use]
    pub const fn protocols(&self) -> &ProtocolCounters {
        &self.protocols
    }

    /// Every packet ever passed to [`record`](Self::record) (saturating).
    #[must_use]
    pub const fn totals(&self) -> Counter {
        self.totals
    }

    fn free_slot(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_none)
    }

    fn oldest_idle(&self, now_ms: u64) -> Option<usize> {
        let timeout = self.config.idle_timeout_ms;
        let mut best: Option<(usize, u64)> = None;
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(record) = slot else { continue };
            if !record.is_idle(now_ms, timeout) {
                continue;
            }
            let seen = record.last_seen_ms();
            match best {
                Some((_, best_seen)) if best_seen <= seen => {}
                _ => best = Some((index, seen)),
            }
        }
        best.map(|(index, _)| index)
    }

    fn least_recently_seen(&self) -> Option<usize> {
        let mut best: Option<(usize, u64)> = None;
        for (index, slot) in self.slots.iter().enumerate() {
            let Some(record) = slot else { continue };
            let seen = record.last_seen_ms();
            match best {
                Some((_, best_seen)) if best_seen <= seen => {}
                _ => best = Some((index, seen)),
            }
        }
        best.map(|(index, _)| index)
    }

    /// Removes a record from the table and hands it to the caller.
    fn take(&mut self, index: usize) -> Option<FlowRecord> {
        let record = self.slots.get_mut(index)?.take()?;
        self.len = self.len.saturating_sub(1);
        Some(record)
    }

    /// Removes a record and merges its traffic into the overflow bucket.
    fn retire(&mut self, index: usize) {
        if let Some(record) = self.take(index) {
            self.overflow.traffic.merge(record.total());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::ip_protocol;
    use core::net::Ipv4Addr;

    fn key(n: u8) -> FlowKey {
        FlowKey::ipv4(
            Ipv4Addr::new(192, 0, 2, n),
            Ipv4Addr::new(198, 51, 100, 1),
            40_000 + u16::from(n),
            53,
            ip_protocol::UDP,
        )
    }

    #[test]
    fn new_table_is_empty() {
        let t: FlowTable<4> = FlowTable::new(FlowTableConfig::default());
        assert!(t.is_empty());
        assert_eq!(t.len(), 0);
        assert_eq!(t.capacity(), 4);
        assert_eq!(t.totals(), Counter::ZERO);
        assert_eq!(t.iter().count(), 0);
    }

    #[test]
    fn reverse_packet_updates_same_record() {
        let mut t: FlowTable<4> = FlowTable::new(FlowTableConfig::default());
        assert_eq!(t.record(key(1), 80, None, 0), RecordOutcome::Created);
        assert_eq!(
            t.record(key(1).reversed(), 120, None, 5),
            RecordOutcome::Updated(Direction::Reverse)
        );
        assert_eq!(t.len(), 1);
        let r = t.get(&key(1).reversed()).copied();
        let r = r.unwrap();
        assert_eq!(r.key(), key(1));
        assert_eq!(r.forward(), Counter { packets: 1, bytes: 80 });
        assert_eq!(r.reverse(), Counter { packets: 1, bytes: 120 });
    }

    #[test]
    fn zero_capacity_counts_everything_as_untracked() {
        let mut t: FlowTable<0> = FlowTable::new(FlowTableConfig::default());
        assert_eq!(t.record(key(1), 10, None, 0), RecordOutcome::Untracked);
        assert_eq!(t.overflow().untracked_packets, 1);
        assert_eq!(t.overflow().traffic, Counter { packets: 1, bytes: 10 });
        assert_eq!(t.totals(), Counter { packets: 1, bytes: 10 });
        assert!(t.pop().is_none());
        assert_eq!(t.top_by_bytes::<3>().len(), 0);
    }

    #[test]
    fn take_on_empty_slot_is_none() {
        let mut t: FlowTable<2> = FlowTable::new(FlowTableConfig::default());
        assert!(t.take(0).is_none());
        assert!(t.take(5).is_none());
        assert_eq!(t.len(), 0);
    }
}
