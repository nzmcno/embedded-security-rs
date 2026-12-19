//! Fixed-capacity device observation table.

use core::fmt;

use crate::{AddressKind, AddressType, BdAddr, InventoryError};

/// Maximum stored name length in octets. Longer names are truncated and
/// flagged.
pub const MAX_NAME_LEN: usize = 32;

/// HCI RSSI value meaning "RSSI not available" (LE Advertising Report).
pub const RSSI_NOT_AVAILABLE: i8 = 127;

/// Deduplication key: address plus address type. The same 48-bit value with a
/// different type is a different device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceKey {
    /// Address.
    pub address: BdAddr,
    /// Address type.
    pub address_type: AddressType,
}

impl DeviceKey {
    /// Creates a key.
    #[must_use]
    pub const fn new(address: BdAddr, address_type: AddressType) -> Self {
        Self {
            address,
            address_type,
        }
    }

    /// Derived address kind.
    #[must_use]
    pub const fn kind(&self) -> AddressKind {
        self.address.kind(self.address_type)
    }
}

/// Bounded copy of an advertised name. Octets are stored as received (not
/// validated); `Debug` prints only the length.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name {
    bytes: [u8; MAX_NAME_LEN],
    len: u8,
    complete: bool,
    truncated: bool,
}

impl Name {
    fn from_slice(src: &[u8], complete: bool) -> Self {
        let mut bytes = [0u8; MAX_NAME_LEN];
        let n = src.len().min(MAX_NAME_LEN);
        if let (Some(dst), Some(s)) = (bytes.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(s);
        }
        Self {
            bytes,
            // n <= MAX_NAME_LEN (32) fits in u8.
            len: u8::try_from(n).unwrap_or(u8::MAX),
            complete,
            truncated: src.len() > MAX_NAME_LEN,
        }
    }

    /// Stored octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Stored octets as UTF-8. If the name was truncated in the middle of a
    /// multi-octet character, the valid prefix is returned. Returns `None`
    /// for otherwise invalid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        let b = self.as_bytes();
        match core::str::from_utf8(b) {
            Ok(s) => Some(s),
            Err(e) if self.truncated && e.error_len().is_none() => b
                .get(..e.valid_up_to())
                .and_then(|p| core::str::from_utf8(p).ok()),
            Err(_) => None,
        }
    }

    /// `true` if it came from a Complete Local Name.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// `true` if the advertised name was longer than [`MAX_NAME_LEN`].
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Name")
            .field("len", &self.len)
            .field("complete", &self.complete)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// RSSI statistics in dBm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RssiStats {
    /// Minimum observed.
    pub min: i8,
    /// Maximum observed.
    pub max: i8,
    /// Most recent.
    pub last: i8,
    /// Number of samples (saturating).
    pub samples: u32,
}

impl RssiStats {
    const fn first(v: i8) -> Self {
        Self {
            min: v,
            max: v,
            last: v,
            samples: 1,
        }
    }

    fn add(&mut self, v: i8) {
        self.min = self.min.min(v);
        self.max = self.max.max(v);
        self.last = v;
        self.samples = self.samples.saturating_add(1);
    }
}

/// One supplied observation (for example from an advertising report).
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct Observation<'a> {
    /// Device key.
    pub key: DeviceKey,
    /// Caller-supplied time in milliseconds (any monotonic epoch).
    pub now_ms: u64,
    /// RSSI in dBm; `None` or [`RSSI_NOT_AVAILABLE`] means unavailable.
    pub rssi: Option<i8>,
    /// Advertised name octets, if any.
    pub name: Option<&'a [u8]>,
    /// `true` if `name` is a Complete Local Name.
    pub name_complete: bool,
}

impl<'a> Observation<'a> {
    /// Observation with no RSSI and no name.
    #[must_use]
    pub const fn new(address: BdAddr, address_type: AddressType, now_ms: u64) -> Self {
        Self {
            key: DeviceKey::new(address, address_type),
            now_ms,
            rssi: None,
            name: None,
            name_complete: false,
        }
    }

    /// Sets the RSSI.
    #[must_use]
    pub const fn with_rssi(mut self, rssi: i8) -> Self {
        self.rssi = Some(rssi);
        self
    }

    /// Sets the advertised name and whether it is complete.
    #[must_use]
    pub const fn with_name(mut self, name: &'a [u8], complete: bool) -> Self {
        self.name = Some(name);
        self.name_complete = complete;
        self
    }
}

impl fmt::Debug for Observation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Observation")
            .field("key", &self.key)
            .field("now_ms", &self.now_ms)
            .field("rssi", &self.rssi)
            .field("name_len", &self.name.map(<[u8]>::len))
            .field("name_complete", &self.name_complete)
            .finish()
    }
}

fn usable_rssi(v: Option<i8>) -> Option<i8> {
    match v {
        Some(RSSI_NOT_AVAILABLE) | None => None,
        Some(x) => Some(x),
    }
}

/// One device in the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    key: DeviceKey,
    kind: AddressKind,
    first_seen_ms: u64,
    last_seen_ms: u64,
    count: u32,
    rssi: Option<RssiStats>,
    name: Option<Name>,
}

impl Entry {
    fn from_observation(obs: &Observation<'_>) -> Self {
        Self {
            key: obs.key,
            kind: obs.key.kind(),
            first_seen_ms: obs.now_ms,
            last_seen_ms: obs.now_ms,
            count: 1,
            rssi: usable_rssi(obs.rssi).map(RssiStats::first),
            name: obs.name.map(|n| Name::from_slice(n, obs.name_complete)),
        }
    }

    /// Applies a further observation. Returns `true` if its time is earlier
    /// than the last seen time (clock regression or out-of-order input).
    fn update(&mut self, obs: &Observation<'_>) -> bool {
        let regressed = obs.now_ms < self.last_seen_ms;
        self.first_seen_ms = self.first_seen_ms.min(obs.now_ms);
        self.last_seen_ms = self.last_seen_ms.max(obs.now_ms);
        self.count = self.count.saturating_add(1);
        if let Some(v) = usable_rssi(obs.rssi) {
            match self.rssi.as_mut() {
                Some(stats) => stats.add(v),
                None => self.rssi = Some(RssiStats::first(v)),
            }
        }
        if let Some(n) = obs.name {
            let keep_existing = matches!(self.name, Some(existing) if existing.is_complete())
                && !obs.name_complete;
            if !keep_existing {
                self.name = Some(Name::from_slice(n, obs.name_complete));
            }
        }
        regressed
    }

    /// Deduplication key.
    #[must_use]
    pub const fn key(&self) -> DeviceKey {
        self.key
    }

    /// Derived address kind.
    #[must_use]
    pub const fn kind(&self) -> AddressKind {
        self.kind
    }

    /// Earliest observation time.
    #[must_use]
    pub const fn first_seen_ms(&self) -> u64 {
        self.first_seen_ms
    }

    /// Latest observation time.
    #[must_use]
    pub const fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms
    }

    /// Number of observations (saturating at `u32::MAX`).
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// RSSI statistics, if any usable RSSI was supplied.
    #[must_use]
    pub const fn rssi(&self) -> Option<RssiStats> {
        self.rssi
    }

    /// Stored name, if any.
    #[must_use]
    pub const fn name(&self) -> Option<&Name> {
        self.name.as_ref()
    }
}

/// What to do when an observation for a new device arrives and the table is
/// full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EvictionPolicy {
    /// Keep existing entries; return [`InventoryError::Full`].
    RejectNew,
    /// Replace the entry with the oldest `last_seen_ms` (lowest slot on ties).
    EvictLeastRecentlySeen,
    /// Replace the least recently seen private (rotating) entry; if there is
    /// none, fall back to [`EvictionPolicy::EvictLeastRecentlySeen`]. Keeps
    /// stable identities when RPA rotation churns the table.
    EvictPrivateFirst,
}

/// Result of a successful [`Inventory::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObserveOutcome {
    /// Existing entry updated.
    Updated,
    /// New entry stored in a free slot.
    Inserted,
    /// New entry stored after evicting another.
    Replaced {
        /// Key of the evicted entry.
        evicted: DeviceKey,
    },
}

/// Saturating table counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Stats {
    /// Observations offered to [`Inventory::observe`].
    pub observations: u32,
    /// New entries stored.
    pub inserted: u32,
    /// Existing entries updated.
    pub updated: u32,
    /// Entries evicted to make room.
    pub evicted: u32,
    /// New devices rejected because the table was full (or `N == 0`).
    pub rejected: u32,
    /// Entries removed by [`Inventory::expire`].
    pub expired: u32,
    /// Observations older than the entry's last seen time.
    pub clock_regressions: u32,
}

/// Counts of stored entries per [`AddressKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct KindCounts {
    /// Public addresses.
    pub public: usize,
    /// Random static addresses.
    pub random_static: usize,
    /// Resolvable private addresses (may over-count physical devices).
    pub resolvable_private: usize,
    /// Non-resolvable private addresses (may over-count physical devices).
    pub non_resolvable_private: usize,
    /// Random addresses with reserved top bits.
    pub random_reserved: usize,
}

/// Fixed-capacity observation table with `N` slots.
///
/// All operations are O(N). RAM ≈ `N × size_of::<Option<Entry>>()` + ~40
/// octets (estimate; `Entry` is roughly 72-80 octets).
///
/// Privacy note: resolvable private addresses rotate (typically every few
/// minutes), so one physical device may occupy several entries over time.
/// Resolving RPAs requires the peer's IRK and is out of scope.
pub struct Inventory<const N: usize> {
    slots: [Option<Entry>; N],
    len: usize,
    policy: EvictionPolicy,
    stats: Stats,
}

impl<const N: usize> Inventory<N> {
    /// Creates an empty table.
    #[must_use]
    pub const fn new(policy: EvictionPolicy) -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            policy,
            stats: Stats {
                observations: 0,
                inserted: 0,
                updated: 0,
                evicted: 0,
                rejected: 0,
                expired: 0,
                clock_regressions: 0,
            },
        }
    }

    /// Records an observation, deduplicating by [`DeviceKey`].
    ///
    /// # Errors
    ///
    /// [`InventoryError::ZeroCapacity`] if `N == 0`;
    /// [`InventoryError::Full`] if the device is new, the table is full and
    /// the policy is [`EvictionPolicy::RejectNew`].
    pub fn observe(&mut self, obs: &Observation<'_>) -> Result<ObserveOutcome, InventoryError> {
        self.stats.observations = self.stats.observations.saturating_add(1);
        if N == 0 {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return Err(InventoryError::ZeroCapacity);
        }
        if let Some(i) = self.position(&obs.key) {
            if let Some(Some(entry)) = self.slots.get_mut(i) {
                if entry.update(obs) {
                    self.stats.clock_regressions = self.stats.clock_regressions.saturating_add(1);
                }
                self.stats.updated = self.stats.updated.saturating_add(1);
                return Ok(ObserveOutcome::Updated);
            }
        }
        let new_entry = Entry::from_observation(obs);
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(new_entry);
            self.len = self.len.saturating_add(1);
            self.stats.inserted = self.stats.inserted.saturating_add(1);
            return Ok(ObserveOutcome::Inserted);
        }
        let victim = match self.policy {
            EvictionPolicy::RejectNew => None,
            EvictionPolicy::EvictLeastRecentlySeen => self.least_recent(|_| true),
            EvictionPolicy::EvictPrivateFirst => self
                .least_recent(|e| e.kind.is_private())
                .or_else(|| self.least_recent(|_| true)),
        };
        // Not `victim.and_then(|i| self.slots.get_mut(i))`: a closure may not
        // return a reborrow of a mutably captured field.
        let victim_slot = match victim {
            Some(i) => self.slots.get_mut(i),
            None => None,
        };
        let Some(slot) = victim_slot else {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return Err(InventoryError::Full);
        };
        let evicted = slot.replace(new_entry).map(|e| e.key);
        self.stats.inserted = self.stats.inserted.saturating_add(1);
        match evicted {
            Some(key) => {
                self.stats.evicted = self.stats.evicted.saturating_add(1);
                Ok(ObserveOutcome::Replaced { evicted: key })
            }
            // Unreachable when full, but keep the count consistent.
            None => {
                self.len = self.len.saturating_add(1);
                Ok(ObserveOutcome::Inserted)
            }
        }
    }

    /// Removes entries whose age `now_ms - last_seen_ms` (saturating) is
    /// strictly greater than `max_age_ms`. Returns the number removed.
    pub fn expire(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            let stale = matches!(slot, Some(e) if now_ms.saturating_sub(e.last_seen_ms) > max_age_ms);
            if stale {
                *slot = None;
                removed += 1;
            }
        }
        self.len = self.len.saturating_sub(removed);
        let removed_u32 = u32::try_from(removed).unwrap_or(u32::MAX);
        self.stats.expired = self.stats.expired.saturating_add(removed_u32);
        removed
    }

    /// Looks up an entry.
    #[must_use]
    pub fn get(&self, key: &DeviceKey) -> Option<&Entry> {
        self.slots.iter().flatten().find(|e| e.key == *key)
    }

    /// Removes and returns an entry.
    pub fn remove(&mut self, key: &DeviceKey) -> Option<Entry> {
        let i = self.position(key)?;
        let removed = self.slots.get_mut(i)?.take();
        if removed.is_some() {
            self.len = self.len.saturating_sub(1);
        }
        removed
    }

    /// Iterates stored entries in slot order.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> + '_ {
        self.slots.iter().flatten()
    }

    /// Number of stored entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no entries are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slot count `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Current eviction policy.
    #[must_use]
    pub const fn policy(&self) -> EvictionPolicy {
        self.policy
    }

    /// Changes the eviction policy.
    pub fn set_policy(&mut self, policy: EvictionPolicy) {
        self.policy = policy;
    }

    /// Counters.
    #[must_use]
    pub const fn stats(&self) -> Stats {
        self.stats
    }

    /// Entry counts per address kind.
    #[must_use]
    pub fn kind_counts(&self) -> KindCounts {
        let mut c = KindCounts::default();
        for e in self.iter() {
            match e.kind {
                AddressKind::Public => c.public += 1,
                AddressKind::RandomStatic => c.random_static += 1,
                AddressKind::ResolvablePrivate => c.resolvable_private += 1,
                AddressKind::NonResolvablePrivate => c.non_resolvable_private += 1,
                AddressKind::RandomReserved => c.random_reserved += 1,
            }
        }
        c
    }

    /// Removes all entries (counters are kept).
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
    }

    fn position(&self, key: &DeviceKey) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| matches!(s, Some(e) if e.key == *key))
    }

    fn least_recent(&self, pred: impl Fn(&Entry) -> bool) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|e| (i, e)))
            .filter(|(_, e)| pred(*e))
            .min_by_key(|(_, e)| e.last_seen_ms)
            .map(|(i, _)| i)
    }
}

impl<const N: usize> Default for Inventory<N> {
    /// Empty table with [`EvictionPolicy::EvictPrivateFirst`].
    fn default() -> Self {
        Self::new(EvictionPolicy::EvictPrivateFirst)
    }
}

impl<const N: usize> fmt::Debug for Inventory<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inventory")
            .field("len", &self.len)
            .field("capacity", &N)
            .field("policy", &self.policy)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(last: u8) -> BdAddr {
        BdAddr::from_be_bytes([0x02, 0, 0, 0, 0, last])
    }

    fn rpa(last: u8) -> BdAddr {
        BdAddr::from_be_bytes([0x40, 0x12, 0x34, 0, 0, last])
    }

    #[test]
    fn insert_and_dedup() {
        let mut inv = Inventory::<4>::new(EvictionPolicy::RejectNew);
        let o = Observation::new(addr(1), AddressType::Public, 100).with_rssi(-70);
        assert_eq!(inv.observe(&o), Ok(ObserveOutcome::Inserted));
        let o2 = Observation::new(addr(1), AddressType::Public, 200).with_rssi(-50);
        assert_eq!(inv.observe(&o2), Ok(ObserveOutcome::Updated));
        assert_eq!(inv.len(), 1);
        let e = inv.get(&DeviceKey::new(addr(1), AddressType::Public)).unwrap();
        assert_eq!(e.count(), 2);
        assert_eq!(e.first_seen_ms(), 100);
        assert_eq!(e.last_seen_ms(), 200);
        assert_eq!(
            e.rssi(),
            Some(RssiStats {
                min: -70,
                max: -50,
                last: -50,
                samples: 2
            })
        );
    }

    #[test]
    fn same_address_different_type_is_distinct() {
        let mut inv = Inventory::<4>::new(EvictionPolicy::RejectNew);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 1)).unwrap();
        inv.observe(&Observation::new(addr(1), AddressType::Random, 1)).unwrap();
        assert_eq!(inv.len(), 2);
    }

    #[test]
    fn rssi_not_available_ignored() {
        let mut inv = Inventory::<2>::new(EvictionPolicy::RejectNew);
        let o = Observation::new(addr(1), AddressType::Public, 1).with_rssi(RSSI_NOT_AVAILABLE);
        inv.observe(&o).unwrap();
        let k = DeviceKey::new(addr(1), AddressType::Public);
        assert_eq!(inv.get(&k).unwrap().rssi(), None);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 2).with_rssi(-127)).unwrap();
        assert_eq!(inv.get(&k).unwrap().rssi().unwrap().min, -127);
    }

    #[test]
    fn name_truncation_and_precedence() {
        let mut inv = Inventory::<2>::new(EvictionPolicy::RejectNew);
        let long = [b'n'; MAX_NAME_LEN + 5];
        let k = DeviceKey::new(addr(1), AddressType::Public);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 1).with_name(&long, true))
            .unwrap();
        let n = *inv.get(&k).unwrap().name().unwrap();
        assert!(n.is_truncated());
        assert!(n.is_complete());
        assert_eq!(n.as_bytes().len(), MAX_NAME_LEN);
        // Shortened name does not replace a complete one.
        inv.observe(&Observation::new(addr(1), AddressType::Public, 2).with_name(b"sh", false))
            .unwrap();
        assert_eq!(inv.get(&k).unwrap().name().unwrap().as_bytes().len(), MAX_NAME_LEN);
        // Another complete name does.
        inv.observe(&Observation::new(addr(1), AddressType::Public, 3).with_name(b"new", true))
            .unwrap();
        assert_eq!(inv.get(&k).unwrap().name().unwrap().as_str(), Some("new"));
    }

    #[test]
    fn truncated_utf8_prefix() {
        // 31 ASCII octets + a 2-octet character: truncation splits it.
        let mut src = [b'a'; MAX_NAME_LEN + 1];
        src[MAX_NAME_LEN - 1] = 0xC3;
        src[MAX_NAME_LEN] = 0xA9;
        let n = Name::from_slice(&src, true);
        assert_eq!(n.as_str().map(str::len), Some(MAX_NAME_LEN - 1));
        // Invalid UTF-8 not caused by truncation.
        let bad = Name::from_slice(&[0xFF, b'a'], true);
        assert_eq!(bad.as_str(), None);
        assert!(!std::format!("{bad:?}").contains("255"));
    }

    #[test]
    fn reject_when_full() {
        let mut inv = Inventory::<1>::new(EvictionPolicy::RejectNew);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 1)).unwrap();
        assert_eq!(
            inv.observe(&Observation::new(addr(2), AddressType::Public, 2)),
            Err(InventoryError::Full)
        );
        assert_eq!(inv.stats().rejected, 1);
        // Updates still work when full.
        assert_eq!(
            inv.observe(&Observation::new(addr(1), AddressType::Public, 3)),
            Ok(ObserveOutcome::Updated)
        );
    }

    #[test]
    fn evict_lru() {
        let mut inv = Inventory::<2>::new(EvictionPolicy::EvictLeastRecentlySeen);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 10)).unwrap();
        inv.observe(&Observation::new(addr(2), AddressType::Public, 20)).unwrap();
        inv.observe(&Observation::new(addr(1), AddressType::Public, 30)).unwrap();
        let out = inv.observe(&Observation::new(addr(3), AddressType::Public, 40));
        assert_eq!(
            out,
            Ok(ObserveOutcome::Replaced {
                evicted: DeviceKey::new(addr(2), AddressType::Public)
            })
        );
        assert_eq!(inv.len(), 2);
        assert_eq!(inv.stats().evicted, 1);
    }

    #[test]
    fn evict_private_first() {
        let mut inv = Inventory::<2>::new(EvictionPolicy::EvictPrivateFirst);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 10)).unwrap();
        inv.observe(&Observation::new(rpa(1), AddressType::Random, 50)).unwrap();
        // Public entry is older, but the RPA is evicted first.
        let out = inv.observe(&Observation::new(addr(3), AddressType::Public, 60));
        assert_eq!(
            out,
            Ok(ObserveOutcome::Replaced {
                evicted: DeviceKey::new(rpa(1), AddressType::Random)
            })
        );
        // No private entries left: falls back to LRU (addr(1) at t=10).
        let out = inv.observe(&Observation::new(addr(4), AddressType::Public, 70));
        assert_eq!(
            out,
            Ok(ObserveOutcome::Replaced {
                evicted: DeviceKey::new(addr(1), AddressType::Public)
            })
        );
    }

    #[test]
    fn expiry_boundary() {
        let mut inv = Inventory::<4>::new(EvictionPolicy::RejectNew);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 1000)).unwrap();
        inv.observe(&Observation::new(addr(2), AddressType::Public, 1500)).unwrap();
        // Age of addr(1) at 2000 is exactly 1000: kept.
        assert_eq!(inv.expire(2000, 1000), 0);
        // At 2001 it is 1001: removed.
        assert_eq!(inv.expire(2001, 1000), 1);
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.stats().expired, 1);
        // now earlier than last seen: saturating age 0, kept.
        assert_eq!(inv.expire(0, 0), 0);
    }

    #[test]
    fn zero_capacity() {
        let mut inv = Inventory::<0>::new(EvictionPolicy::EvictLeastRecentlySeen);
        assert_eq!(
            inv.observe(&Observation::new(addr(1), AddressType::Public, 1)),
            Err(InventoryError::ZeroCapacity)
        );
        assert!(inv.is_empty());
        assert_eq!(inv.expire(10, 0), 0);
    }

    #[test]
    fn clock_regression_counted() {
        let mut inv = Inventory::<1>::new(EvictionPolicy::RejectNew);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 100)).unwrap();
        inv.observe(&Observation::new(addr(1), AddressType::Public, 50)).unwrap();
        let e = inv.get(&DeviceKey::new(addr(1), AddressType::Public)).unwrap();
        assert_eq!(e.first_seen_ms(), 50);
        assert_eq!(e.last_seen_ms(), 100);
        assert_eq!(inv.stats().clock_regressions, 1);
    }

    #[test]
    fn remove_and_clear() {
        let mut inv = Inventory::<3>::new(EvictionPolicy::RejectNew);
        inv.observe(&Observation::new(addr(1), AddressType::Public, 1)).unwrap();
        inv.observe(&Observation::new(rpa(2), AddressType::Random, 1)).unwrap();
        let k = DeviceKey::new(addr(1), AddressType::Public);
        assert!(inv.remove(&k).is_some());
        assert!(inv.remove(&k).is_none());
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.kind_counts().resolvable_private, 1);
        inv.clear();
        assert!(inv.is_empty());
        assert_eq!(inv.iter().count(), 0);
    }

    #[test]
    fn debug_redacts() {
        let o = Observation::new(addr(0xAB), AddressType::Public, 1).with_name(b"secretname", true);
        let text = std::format!("{o:?}");
        assert!(!text.contains("secretname"));
        assert!(!text.contains("AB"));
    }
}
