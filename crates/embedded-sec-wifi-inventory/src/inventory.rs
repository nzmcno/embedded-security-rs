//! Fixed-capacity access-point table keyed by BSSID.

use core::cmp::Ordering;

use crate::bssid::Bssid;
use crate::export::{ExportPolicy, ExportedAp};
use crate::ssid::Ssid;
use crate::Error;

/// One access-point sighting supplied by the caller (for example extracted
/// from a beacon or probe response by a frame parser).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ApObservation {
    /// BSSID of the access point.
    pub bssid: Bssid,
    /// SSID as received (may be empty or zero-filled when hidden).
    pub ssid: Ssid,
    /// Channel number as reported by the caller (opaque; not validated).
    pub channel: u8,
    /// Received signal strength in dBm.
    pub rssi_dbm: i8,
    /// Opaque security summary flags defined by the caller.
    pub security_flags: u8,
    /// Caller-supplied timestamp in milliseconds.
    pub timestamp_ms: u64,
}

impl ApObservation {
    /// Creates an observation with `security_flags = 0`.
    #[must_use]
    pub fn new(bssid: Bssid, ssid: Ssid, channel: u8, rssi_dbm: i8, timestamp_ms: u64) -> Self {
        Self {
            bssid,
            ssid,
            channel,
            rssi_dbm,
            security_flags: 0,
            timestamp_ms,
        }
    }

    /// Sets the opaque security summary flags.
    #[must_use]
    pub fn with_security_flags(mut self, flags: u8) -> Self {
        self.security_flags = flags;
        self
    }
}

/// Inventory record for one BSSID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApEntry {
    bssid: Bssid,
    ssid: Ssid,
    channel: u8,
    last_rssi_dbm: i8,
    security_flags: u8,
    first_seen_ms: u64,
    last_seen_ms: u64,
    seen_count: u32,
}

impl ApEntry {
    fn from_observation(obs: &ApObservation) -> Self {
        Self {
            bssid: obs.bssid,
            ssid: obs.ssid,
            channel: obs.channel,
            last_rssi_dbm: obs.rssi_dbm,
            security_flags: obs.security_flags,
            first_seen_ms: obs.timestamp_ms,
            last_seen_ms: obs.timestamp_ms,
            seen_count: 1,
        }
    }

    /// Applies a later (or out-of-order) sighting of the same BSSID.
    fn update(&mut self, obs: &ApObservation) {
        self.seen_count = self.seen_count.saturating_add(1);
        if obs.timestamp_ms < self.first_seen_ms {
            self.first_seen_ms = obs.timestamp_ms;
        }
        if obs.timestamp_ms >= self.last_seen_ms {
            self.last_seen_ms = obs.timestamp_ms;
            self.ssid = obs.ssid;
            self.channel = obs.channel;
            self.last_rssi_dbm = obs.rssi_dbm;
            self.security_flags = obs.security_flags;
        }
    }

    /// BSSID (key).
    #[must_use]
    pub const fn bssid(&self) -> Bssid {
        self.bssid
    }

    /// SSID from the most recent sighting.
    #[must_use]
    pub const fn ssid(&self) -> &Ssid {
        &self.ssid
    }

    /// `true` when the most recent SSID is hidden (empty or all zero).
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.ssid.is_hidden()
    }

    /// Channel from the most recent sighting.
    #[must_use]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// RSSI (dBm) from the most recent sighting.
    #[must_use]
    pub const fn last_rssi_dbm(&self) -> i8 {
        self.last_rssi_dbm
    }

    /// Opaque security flags from the most recent sighting.
    #[must_use]
    pub const fn security_flags(&self) -> u8 {
        self.security_flags
    }

    /// Smallest timestamp seen.
    #[must_use]
    pub const fn first_seen_ms(&self) -> u64 {
        self.first_seen_ms
    }

    /// Largest timestamp seen.
    #[must_use]
    pub const fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms
    }

    /// Number of sightings (saturates at `u32::MAX`).
    #[must_use]
    pub const fn seen_count(&self) -> u32 {
        self.seen_count
    }

    /// Privacy-filtered view of this entry.
    #[must_use]
    pub fn export(&self, policy: &ExportPolicy) -> ExportedAp {
        ExportedAp::from_entry(self, policy)
    }
}

/// What to do when a new BSSID arrives and the inventory is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum EvictionPolicy {
    /// Keep existing entries and return [`Error::InventoryFull`].
    #[default]
    RejectNew,
    /// Remove the entry with the oldest `last_seen` (ties: smallest BSSID),
    /// provided it is not newer than the incoming observation.
    EvictLeastRecentlySeen,
}

/// Result of [`Inventory::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObserveOutcome {
    /// A new BSSID was added.
    Inserted,
    /// An existing BSSID was updated.
    Updated,
    /// A new BSSID was added after evicting the contained BSSID.
    Evicted(Bssid),
}

/// Fixed-capacity access-point inventory holding at most `N` BSSIDs.
///
/// Entries are kept sorted by BSSID, so lookups are binary searches and
/// iteration order does not depend on arrival order.
#[derive(Debug, Clone)]
pub struct Inventory<const N: usize> {
    entries: [Option<ApEntry>; N],
    len: usize,
    policy: EvictionPolicy,
}

impl<const N: usize> Default for Inventory<N> {
    fn default() -> Self {
        Self::new(EvictionPolicy::default())
    }
}

impl<const N: usize> Inventory<N> {
    /// Creates an empty inventory.
    #[must_use]
    pub fn new(policy: EvictionPolicy) -> Self {
        Self {
            entries: [None; N],
            len: 0,
            policy,
        }
    }

    /// Records a sighting.
    ///
    /// # Errors
    ///
    /// [`Error::InventoryFull`] if the BSSID is new, the inventory holds `N`
    /// entries and the policy is [`EvictionPolicy::RejectNew`], or no entry is
    /// old enough to evict. The inventory is unchanged in that case.
    pub fn observe(&mut self, obs: &ApObservation) -> Result<ObserveOutcome, Error> {
        let index = match self.search(&obs.bssid) {
            Ok(index) => {
                if let Some(Some(entry)) = self.entries.get_mut(index) {
                    entry.update(obs);
                }
                return Ok(ObserveOutcome::Updated);
            }
            Err(index) => index,
        };
        if self.len < N {
            self.insert_at(index, ApEntry::from_observation(obs))?;
            return Ok(ObserveOutcome::Inserted);
        }
        match self.policy {
            EvictionPolicy::RejectNew => Err(Error::InventoryFull),
            EvictionPolicy::EvictLeastRecentlySeen => {
                let victim_index = self
                    .least_recently_seen()
                    .filter(|&(_, last_seen)| last_seen <= obs.timestamp_ms)
                    .map(|(i, _)| i)
                    .ok_or(Error::InventoryFull)?;
                let victim = self.remove_at(victim_index).ok_or(Error::InventoryFull)?;
                let index = match self.search(&obs.bssid) {
                    Ok(i) | Err(i) => i,
                };
                self.insert_at(index, ApEntry::from_observation(obs))?;
                Ok(ObserveOutcome::Evicted(victim.bssid))
            }
        }
    }

    /// Entry for `bssid`, if present.
    #[must_use]
    pub fn get(&self, bssid: &Bssid) -> Option<&ApEntry> {
        let index = self.search(bssid).ok()?;
        self.entries.get(index)?.as_ref()
    }

    /// Removes and returns the entry for `bssid`.
    pub fn remove(&mut self, bssid: &Bssid) -> Option<ApEntry> {
        let index = self.search(bssid).ok()?;
        self.remove_at(index)
    }

    /// Removes every entry whose age `now_ms - last_seen` exceeds
    /// `max_age_ms`. Entries with `last_seen > now_ms` are kept. Returns the
    /// number of removed entries.
    pub fn expire(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let len = self.len.min(N);
        let mut write = 0usize;
        for read in 0..len {
            let keep = matches!(
                self.entries.get(read),
                Some(Some(e)) if now_ms.saturating_sub(e.last_seen_ms) <= max_age_ms
            );
            if keep {
                // write <= read < len <= N: both indices are in bounds.
                if write != read {
                    self.entries.swap(write, read);
                }
                write += 1;
            } else if let Some(slot) = self.entries.get_mut(read) {
                *slot = None;
            }
        }
        self.len = write;
        len - write
    }

    /// Entries in ascending BSSID order.
    pub fn iter(&self) -> impl Iterator<Item = &ApEntry> + '_ {
        self.live().iter().filter_map(Option::as_ref)
    }

    /// Privacy-filtered views of all entries, ascending BSSID order.
    pub fn export_iter(&self, policy: ExportPolicy) -> impl Iterator<Item = ExportedAp> + '_ {
        self.iter().map(move |entry| entry.export(&policy))
    }

    /// Number of entries whose BSSID has the locally administered bit set
    /// (a hint of randomized or administratively assigned addresses).
    #[must_use]
    pub fn count_locally_administered(&self) -> usize {
        self.iter()
            .filter(|e| e.bssid.is_locally_administered())
            .count()
    }

    /// Number of entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of entries (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Configured eviction policy.
    #[must_use]
    pub const fn eviction_policy(&self) -> EvictionPolicy {
        self.policy
    }

    /// Removes all entries.
    pub fn clear(&mut self) {
        self.entries = [None; N];
        self.len = 0;
    }

    fn live(&self) -> &[Option<ApEntry>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    fn search(&self, bssid: &Bssid) -> Result<usize, usize> {
        self.live().binary_search_by(|slot| match slot {
            Some(entry) => entry.bssid.cmp(bssid),
            None => Ordering::Greater,
        })
    }

    /// Index and `last_seen` of the least recently seen entry; ties resolve
    /// to the smallest BSSID (the first in sorted order).
    fn least_recently_seen(&self) -> Option<(usize, u64)> {
        let mut best: Option<(usize, u64)> = None;
        for (i, entry) in self.live().iter().enumerate() {
            let Some(entry) = entry else { continue };
            match best {
                Some((_, seen)) if seen <= entry.last_seen_ms => {}
                _ => best = Some((i, entry.last_seen_ms)),
            }
        }
        best
    }

    /// Inserts at `index` (`index <= len < N`), shifting later entries right.
    fn insert_at(&mut self, index: usize, entry: ApEntry) -> Result<(), Error> {
        if self.len >= N {
            return Err(Error::InventoryFull);
        }
        let Some(span) = self.entries.get_mut(index..=self.len) else {
            return Err(Error::InventoryFull);
        };
        if let Some(last) = span.last_mut() {
            *last = Some(entry);
        }
        span.rotate_right(1);
        self.len += 1;
        Ok(())
    }

    /// Removes the entry at `index` (`index < len`), shifting later entries
    /// left.
    fn remove_at(&mut self, index: usize) -> Option<ApEntry> {
        if index >= self.len {
            return None;
        }
        let span = self.entries.get_mut(index..self.len)?;
        // span is non-empty because index < len.
        span.rotate_left(1);
        let removed = span.last_mut()?.take();
        self.len -= 1;
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bssid(last: u8) -> Bssid {
        Bssid::new([0x02, 0, 0, 0, 0, last])
    }

    fn obs(last: u8, t: u64) -> ApObservation {
        ApObservation::new(bssid(last), Ssid::new(b"lab-ap").unwrap(), 6, -60, t)
    }

    fn keys<const N: usize>(inv: &Inventory<N>) -> std::vec::Vec<u8> {
        inv.iter().map(|e| e.bssid().octets()[5]).collect()
    }

    #[test]
    fn insert_and_update() {
        let mut inv: Inventory<4> = Inventory::new(EvictionPolicy::RejectNew);
        assert_eq!(inv.observe(&obs(1, 100)), Ok(ObserveOutcome::Inserted));
        let later = ApObservation::new(bssid(1), Ssid::empty(), 11, -40, 200)
            .with_security_flags(0x5a);
        assert_eq!(inv.observe(&later), Ok(ObserveOutcome::Updated));
        let e = inv.get(&bssid(1)).unwrap();
        assert_eq!(e.seen_count(), 2);
        assert_eq!(e.first_seen_ms(), 100);
        assert_eq!(e.last_seen_ms(), 200);
        assert_eq!(e.channel(), 11);
        assert_eq!(e.last_rssi_dbm(), -40);
        assert_eq!(e.security_flags(), 0x5a);
        assert!(e.is_hidden());
        assert_eq!(inv.len(), 1);
    }

    #[test]
    fn out_of_order_update_keeps_latest_fields() {
        let mut inv: Inventory<2> = Inventory::default();
        inv.observe(&obs(1, 500)).unwrap();
        let stale = ApObservation::new(bssid(1), Ssid::new(b"old").unwrap(), 1, -90, 100);
        assert_eq!(inv.observe(&stale), Ok(ObserveOutcome::Updated));
        let e = inv.get(&bssid(1)).unwrap();
        assert_eq!(e.first_seen_ms(), 100);
        assert_eq!(e.last_seen_ms(), 500);
        assert_eq!(e.channel(), 6);
        assert_eq!(e.ssid().as_bytes(), b"lab-ap");
        assert_eq!(e.seen_count(), 2);
    }

    #[test]
    fn iteration_sorted_regardless_of_arrival() {
        let mut inv: Inventory<5> = Inventory::default();
        for k in [9u8, 3, 7, 1, 5] {
            inv.observe(&obs(k, 0)).unwrap();
        }
        assert_eq!(keys(&inv), [1, 3, 5, 7, 9]);
    }

    #[test]
    fn reject_new_when_full() {
        let mut inv: Inventory<2> = Inventory::new(EvictionPolicy::RejectNew);
        inv.observe(&obs(1, 0)).unwrap();
        inv.observe(&obs(2, 0)).unwrap();
        assert_eq!(inv.observe(&obs(3, 10)), Err(Error::InventoryFull));
        assert_eq!(keys(&inv), [1, 2]);
        // Known BSSIDs still update when full.
        assert_eq!(inv.observe(&obs(2, 20)), Ok(ObserveOutcome::Updated));
    }

    #[test]
    fn evict_least_recently_seen_with_tie_break() {
        let mut inv: Inventory<3> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);
        inv.observe(&obs(5, 10)).unwrap();
        inv.observe(&obs(4, 10)).unwrap();
        inv.observe(&obs(6, 30)).unwrap();
        // 4 and 5 tie at last_seen 10 -> smaller BSSID (4) is evicted.
        assert_eq!(
            inv.observe(&obs(1, 40)),
            Ok(ObserveOutcome::Evicted(bssid(4)))
        );
        assert_eq!(keys(&inv), [1, 5, 6]);
        // Next oldest is 5 (10).
        assert_eq!(
            inv.observe(&obs(9, 50)),
            Ok(ObserveOutcome::Evicted(bssid(5)))
        );
        assert_eq!(keys(&inv), [1, 6, 9]);
    }

    #[test]
    fn stale_observation_cannot_evict() {
        let mut inv: Inventory<1> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);
        inv.observe(&obs(1, 100)).unwrap();
        assert_eq!(inv.observe(&obs(2, 99)), Err(Error::InventoryFull));
        assert_eq!(keys(&inv), [1]);
        // Equal timestamp may evict.
        assert_eq!(
            inv.observe(&obs(2, 100)),
            Ok(ObserveOutcome::Evicted(bssid(1)))
        );
    }

    #[test]
    fn zero_capacity() {
        let mut inv: Inventory<0> = Inventory::new(EvictionPolicy::EvictLeastRecentlySeen);
        assert_eq!(inv.observe(&obs(1, 0)), Err(Error::InventoryFull));
        assert!(inv.is_empty());
        assert_eq!(inv.expire(10, 0), 0);
    }

    #[test]
    fn expire_boundaries() {
        let mut inv: Inventory<4> = Inventory::default();
        inv.observe(&obs(1, 100)).unwrap(); // age 100 at now=200
        inv.observe(&obs(2, 99)).unwrap(); // age 101
        inv.observe(&obs(3, 300)).unwrap(); // future: kept
        inv.observe(&obs(4, 150)).unwrap(); // age 50
        assert_eq!(inv.expire(200, 100), 1);
        assert_eq!(keys(&inv), [1, 3, 4]);
        assert_eq!(inv.len(), 3);
        // Table still consistent: lookups and inserts work.
        assert!(inv.get(&bssid(3)).is_some());
        assert!(inv.get(&bssid(2)).is_none());
        assert_eq!(inv.observe(&obs(2, 400)), Ok(ObserveOutcome::Inserted));
        assert_eq!(keys(&inv), [1, 2, 3, 4]);
        // Everything older than now is removed with max_age 0 except t == now.
        assert_eq!(inv.expire(400, 0), 3);
        assert_eq!(keys(&inv), [2]);
    }

    #[test]
    fn remove_and_clear() {
        let mut inv: Inventory<3> = Inventory::default();
        for k in [1u8, 2, 3] {
            inv.observe(&obs(k, 0)).unwrap();
        }
        assert_eq!(inv.remove(&bssid(2)).map(|e| e.bssid()), Some(bssid(2)));
        assert_eq!(inv.remove(&bssid(2)), None);
        assert_eq!(keys(&inv), [1, 3]);
        inv.clear();
        assert!(inv.is_empty());
        assert_eq!(inv.iter().count(), 0);
    }

    #[test]
    fn locally_administered_count() {
        let mut inv: Inventory<3> = Inventory::default();
        inv.observe(&obs(1, 0)).unwrap();
        let universal = ApObservation::new(
            Bssid::new([0x00, 0, 0, 0, 0, 1]),
            Ssid::empty(),
            1,
            -70,
            0,
        );
        inv.observe(&universal).unwrap();
        assert_eq!(inv.count_locally_administered(), 1);
    }

    #[test]
    fn seen_count_saturates() {
        let mut inv: Inventory<1> = Inventory::default();
        inv.observe(&obs(1, 0)).unwrap();
        if let Some(Some(e)) = inv.entries.get_mut(0) {
            e.seen_count = u32::MAX;
        }
        inv.observe(&obs(1, 1)).unwrap();
        assert_eq!(inv.get(&bssid(1)).map(ApEntry::seen_count), Some(u32::MAX));
    }
}
