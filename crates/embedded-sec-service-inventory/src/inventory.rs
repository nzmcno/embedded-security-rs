//! Fixed-capacity, sorted service inventory.

use core::cmp::Ordering;
use core::net::IpAddr;

use crate::record::{ChangeSet, Observation, PortState, ServiceKey, ServiceRecord, Transport};
use crate::text::AuthorizationRef;
use crate::Error;

/// Result of merging one observation into an inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ObserveOutcome {
    /// A new record was created.
    Inserted,
    /// An existing record was updated and these fields changed.
    Updated(ChangeSet),
    /// An existing record was confirmed: `last_seen` / source updated, no field changed.
    Refreshed,
    /// The observation is older than the record's `last_seen`; fields were not
    /// modified (only `first_seen` may have moved earlier).
    Stale,
}

/// Filter for [`Inventory::query`]. Every `None` field matches everything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Query<'a> {
    /// Exact host address.
    pub host: Option<IpAddr>,
    /// Transport protocol.
    pub transport: Option<Transport>,
    /// Port number.
    pub port: Option<u16>,
    /// Protocol label, compared ASCII case-insensitively.
    pub protocol: Option<&'a str>,
    /// Reported port state.
    pub state: Option<PortState>,
}

impl Query<'_> {
    /// `true` when `rec` satisfies every set criterion.
    #[must_use]
    pub fn matches(&self, rec: &ServiceRecord) -> bool {
        let key = rec.key();
        if let Some(h) = self.host {
            if key.addr() != h {
                return false;
            }
        }
        if let Some(t) = self.transport {
            if key.transport() != t {
                return false;
            }
        }
        if let Some(p) = self.port {
            if key.port() != p {
                return false;
            }
        }
        if let Some(s) = self.state {
            if rec.state() != s {
                return false;
            }
        }
        if let Some(label) = self.protocol {
            match rec.protocol() {
                Some(l) if l.eq_ignore_ascii_case(label) => {}
                _ => return false,
            }
        }
        true
    }
}

/// Bounded inventory of at most `N` service records, kept sorted by
/// [`ServiceKey`].
///
/// RAM: roughly `N` × 220–240 bytes plus a scope reference (estimate, not
/// measured). Large inventories belong in a `static`, not on a small stack.
#[derive(Debug, Clone)]
pub struct Inventory<const N: usize> {
    slots: [Option<ServiceRecord>; N],
    len: usize,
    scope: Option<AuthorizationRef>,
}

impl<const N: usize> Default for Inventory<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Inventory<N> {
    /// An empty inventory that accepts any (non-empty) authorization reference.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            scope: None,
        }
    }

    /// An empty inventory pinned to one engagement: observations carrying any
    /// other authorization reference are rejected with
    /// [`Error::AuthorizationMismatch`].
    #[must_use]
    pub fn with_scope(scope: AuthorizationRef) -> Self {
        let mut inv = Self::new();
        inv.scope = Some(scope);
        inv
    }

    /// The pinned scope, if any.
    #[must_use]
    pub fn scope(&self) -> Option<&AuthorizationRef> {
        self.scope.as_ref()
    }

    /// Number of records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` when there are no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of records (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    fn occupied(&self) -> &[Option<ServiceRecord>] {
        self.slots.get(..self.len).unwrap_or(&[])
    }

    fn search(&self, key: &ServiceKey) -> Result<usize, usize> {
        self.occupied().binary_search_by(|slot| match slot {
            Some(r) => r.key().cmp(key),
            // Unreachable by invariant (occupied slots are `Some`); order
            // `None` last so the search stays well defined.
            None => Ordering::Greater,
        })
    }

    /// Merges an observation.
    ///
    /// - New key: inserted in sorted position ([`ObserveOutcome::Inserted`]).
    /// - Existing key, `observed_at >= last_seen`: changed fields are applied
    ///   ([`ObserveOutcome::Updated`] or [`ObserveOutcome::Refreshed`]).
    /// - Existing key, older observation: [`ObserveOutcome::Stale`]; only
    ///   `first_seen` may be lowered.
    ///
    /// # Errors
    ///
    /// [`Error::AuthorizationMismatch`] if the inventory is scoped to another
    /// reference; [`Error::CapacityExhausted`] if a new key does not fit (the
    /// inventory is unchanged).
    pub fn observe(&mut self, obs: &Observation) -> Result<ObserveOutcome, Error> {
        if let Some(scope) = &self.scope {
            if *scope != obs.authorization {
                return Err(Error::AuthorizationMismatch);
            }
        }
        match self.search(&obs.key) {
            Ok(idx) => {
                let Some(Some(rec)) = self.slots.get_mut(idx) else {
                    // Invariant violation; refuse rather than panic.
                    return Err(Error::CapacityExhausted);
                };
                if obs.observed_at < rec.first_seen {
                    rec.first_seen = obs.observed_at;
                }
                if obs.observed_at < rec.last_seen {
                    return Ok(ObserveOutcome::Stale);
                }
                let changes = rec.apply(obs);
                if changes.is_empty() {
                    Ok(ObserveOutcome::Refreshed)
                } else {
                    Ok(ObserveOutcome::Updated(changes))
                }
            }
            Err(idx) => {
                if self.len >= N {
                    return Err(Error::CapacityExhausted);
                }
                // Shift [idx, len] right by one; slot `len` is `None` and
                // rotates into position `idx`.
                let window = self
                    .slots
                    .get_mut(idx..=self.len)
                    .ok_or(Error::CapacityExhausted)?;
                window.rotate_right(1);
                let slot = window.first_mut().ok_or(Error::CapacityExhausted)?;
                *slot = Some(ServiceRecord::from_observation(obs));
                self.len += 1;
                Ok(ObserveOutcome::Inserted)
            }
        }
    }

    /// Looks up a record by key.
    #[must_use]
    pub fn get(&self, key: &ServiceKey) -> Option<&ServiceRecord> {
        let idx = self.search(key).ok()?;
        self.slots.get(idx)?.as_ref()
    }

    /// `true` when a record exists for `key`.
    #[must_use]
    pub fn contains(&self, key: &ServiceKey) -> bool {
        self.get(key).is_some()
    }

    /// Removes and returns the record for `key`.
    pub fn remove(&mut self, key: &ServiceKey) -> Option<ServiceRecord> {
        let idx = self.search(key).ok()?;
        self.remove_at(idx)
    }

    fn remove_at(&mut self, idx: usize) -> Option<ServiceRecord> {
        if idx >= self.len {
            return None;
        }
        let window = self.slots.get_mut(idx..self.len)?;
        window.rotate_left(1);
        let last = window.last_mut()?;
        let removed = last.take();
        self.len -= 1;
        removed
    }

    /// Removes every record whose `last_seen` is strictly before `cutoff`.
    /// Returns the number of removed records. Order of the rest is preserved.
    pub fn remove_not_seen_since(&mut self, cutoff: u64) -> usize {
        let mut removed = 0usize;
        let mut idx = 0usize;
        // Each iteration either advances `idx` or shrinks `len`, so the loop
        // runs at most `2 * N` times.
        while idx < self.len {
            let stale = matches!(self.slots.get(idx), Some(Some(r)) if r.last_seen() < cutoff);
            if stale {
                if self.remove_at(idx).is_some() {
                    removed += 1;
                } else {
                    break;
                }
            } else {
                idx += 1;
            }
        }
        removed
    }

    /// Removes every record.
    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut() {
            *slot = None;
        }
        self.len = 0;
    }

    /// Iterates records in deterministic key order.
    pub fn iter(&self) -> impl Iterator<Item = &ServiceRecord> + '_ {
        self.occupied().iter().filter_map(Option::as_ref)
    }

    /// Iterates records matching `query`, in key order.
    pub fn query<'a>(&'a self, query: Query<'a>) -> impl Iterator<Item = &'a ServiceRecord> + 'a {
        self.iter().filter(move |r| query.matches(r))
    }

    /// Number of records with the given reported state.
    #[must_use]
    pub fn count_state(&self, state: PortState) -> usize {
        self.iter().filter(|r| r.state() == state).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::SourceId;
    use crate::text::ProtocolLabel;
    use core::net::{Ipv4Addr, Ipv6Addr};

    fn auth(s: &str) -> AuthorizationRef {
        AuthorizationRef::new(s).unwrap()
    }

    fn v4(last: u8, port: u16) -> ServiceKey {
        ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), Transport::Tcp, port).unwrap()
    }

    fn obs(key: ServiceKey, t: u64) -> Observation {
        Observation::new(key, PortState::Open, auth("ENG-2026-001"), t, SourceId(1))
    }

    #[test]
    fn insert_then_refresh_then_update() {
        let mut inv: Inventory<4> = Inventory::new();
        assert_eq!(inv.observe(&obs(v4(1, 22), 10)), Ok(ObserveOutcome::Inserted));
        assert_eq!(inv.observe(&obs(v4(1, 22), 10)), Ok(ObserveOutcome::Refreshed));
        let mut changed = obs(v4(1, 22), 11);
        changed.state = PortState::Closed;
        assert_eq!(inv.observe(&changed), Ok(ObserveOutcome::Updated(ChangeSet::STATE)));
        let rec = inv.get(&v4(1, 22)).unwrap();
        assert_eq!(rec.first_seen(), 10);
        assert_eq!(rec.last_seen(), 11);
        assert_eq!(rec.change_count(), 1);
        assert_eq!(rec.state(), PortState::Closed);
    }

    #[test]
    fn stale_observation_does_not_overwrite() {
        let mut inv: Inventory<2> = Inventory::new();
        inv.observe(&obs(v4(1, 80), 100)).unwrap();
        let mut old = obs(v4(1, 80), 50);
        old.state = PortState::Filtered;
        assert_eq!(inv.observe(&old), Ok(ObserveOutcome::Stale));
        let rec = inv.get(&v4(1, 80)).unwrap();
        assert_eq!(rec.state(), PortState::Open);
        assert_eq!(rec.first_seen(), 50);
        assert_eq!(rec.last_seen(), 100);
    }

    #[test]
    fn capacity_boundaries() {
        let mut inv: Inventory<2> = Inventory::new();
        inv.observe(&obs(v4(1, 1), 1)).unwrap();
        inv.observe(&obs(v4(1, 2), 1)).unwrap();
        assert_eq!(inv.observe(&obs(v4(1, 3), 1)), Err(Error::CapacityExhausted));
        assert_eq!(inv.len(), 2);
        // Updates of existing keys still work when full.
        assert_eq!(inv.observe(&obs(v4(1, 2), 2)), Ok(ObserveOutcome::Refreshed));
    }

    #[test]
    fn zero_capacity_inventory_rejects_everything() {
        let mut inv: Inventory<0> = Inventory::new();
        assert_eq!(inv.observe(&obs(v4(1, 1), 1)), Err(Error::CapacityExhausted));
        assert!(inv.is_empty());
        assert_eq!(inv.iter().count(), 0);
        assert!(inv.remove(&v4(1, 1)).is_none());
    }

    #[test]
    fn sorted_regardless_of_insert_order() {
        let mut inv: Inventory<8> = Inventory::new();
        let v6 = ServiceKey::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            Transport::Udp,
            53,
        )
        .unwrap();
        for k in [v6, v4(9, 443), v4(1, 443), v4(1, 22)] {
            inv.observe(&obs(k, 1)).unwrap();
        }
        let mut prev: Option<ServiceKey> = None;
        for r in inv.iter() {
            if let Some(p) = prev {
                assert!(p < *r.key());
            }
            prev = Some(*r.key());
        }
        assert_eq!(inv.iter().next().unwrap().key(), &v4(1, 22));
        assert_eq!(inv.iter().last().unwrap().key(), &v6);
    }

    #[test]
    fn scoped_inventory_rejects_other_engagements() {
        let mut inv: Inventory<2> = Inventory::with_scope(auth("ENG-A"));
        let foreign = Observation::new(v4(1, 22), PortState::Open, auth("ENG-B"), 1, SourceId(0));
        assert_eq!(inv.observe(&foreign), Err(Error::AuthorizationMismatch));
        let ok = Observation::new(v4(1, 22), PortState::Open, auth("ENG-A"), 1, SourceId(0));
        assert_eq!(inv.observe(&ok), Ok(ObserveOutcome::Inserted));
        assert_eq!(inv.scope().map(AuthorizationRef::as_str), Some("ENG-A"));
    }

    #[test]
    fn remove_and_expiry() {
        let mut inv: Inventory<4> = Inventory::new();
        inv.observe(&obs(v4(1, 1), 5)).unwrap();
        inv.observe(&obs(v4(1, 2), 15)).unwrap();
        inv.observe(&obs(v4(1, 3), 7)).unwrap();
        inv.observe(&obs(v4(1, 4), 20)).unwrap();
        assert_eq!(inv.remove_not_seen_since(10), 2);
        assert_eq!(inv.len(), 2);
        assert!(inv.contains(&v4(1, 2)));
        assert!(inv.contains(&v4(1, 4)));
        let removed = inv.remove(&v4(1, 2)).unwrap();
        assert_eq!(removed.key(), &v4(1, 2));
        assert_eq!(inv.len(), 1);
        assert!(inv.remove(&v4(1, 2)).is_none());
        inv.clear();
        assert!(inv.is_empty());
    }

    #[test]
    fn query_filters() {
        let mut inv: Inventory<8> = Inventory::new();
        inv.observe(&obs(v4(1, 80), 1).with_protocol(ProtocolLabel::new("HTTP").unwrap()))
            .unwrap();
        inv.observe(&obs(v4(1, 22), 1).with_protocol(ProtocolLabel::new("ssh").unwrap()))
            .unwrap();
        let mut closed = obs(v4(2, 80), 1);
        closed.state = PortState::Closed;
        inv.observe(&closed).unwrap();

        let by_host = Query {
            host: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            ..Query::default()
        };
        assert_eq!(inv.query(by_host).count(), 2);

        let by_port = Query {
            port: Some(80),
            ..Query::default()
        };
        assert_eq!(inv.query(by_port).count(), 2);

        let by_proto = Query {
            protocol: Some("http"),
            ..Query::default()
        };
        assert_eq!(inv.query(by_proto).count(), 1);

        let open_80 = Query {
            port: Some(80),
            state: Some(PortState::Open),
            transport: Some(Transport::Tcp),
            ..Query::default()
        };
        assert_eq!(inv.query(open_80).count(), 1);
        assert_eq!(inv.count_state(PortState::Closed), 1);
        assert_eq!(inv.query(Query::default()).count(), 3);
    }
}
