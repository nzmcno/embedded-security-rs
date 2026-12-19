//! Bounded table of DHCP servers observed on a segment, for the defensive
//! "unexpected / multiple DHCP servers" check.
//!
//! The table never evicts entries on its own: when full, new servers are
//! reported through [`ServerObservation::table_full`] and the caller decides
//! when to [`ServerTable::expire`] old entries. Time is supplied by the caller
//! in milliseconds from any monotonic clock.

use core::net::Ipv4Addr;

use crate::options::MessageType;

/// One observed server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServerEntry {
    /// Server identifier (option 54).
    pub server_id: Ipv4Addr,
    /// First observation time (caller clock, ms).
    pub first_seen_ms: u64,
    /// Latest observation time (caller clock, ms).
    pub last_seen_ms: u64,
    /// OFFER messages observed (saturating).
    pub offers: u32,
    /// ACK messages observed (saturating).
    pub acks: u32,
    /// NAK messages observed (saturating).
    pub naks: u32,
    /// Transaction id of the latest observed message.
    pub last_xid: u32,
}

/// Outcome of [`ServerTable::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServerObservation {
    /// The server was not in the table before and has been added.
    pub new_server: bool,
    /// Distinct servers in the table after this observation.
    pub distinct_servers: usize,
    /// Another server answered the same transaction id within the window.
    pub conflicting_server: Option<Ipv4Addr>,
    /// The server is new but the table is full; it was not recorded.
    pub table_full: bool,
}

/// Fixed-capacity server table. Memory: about `S × 48` bytes (estimate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerTable<const S: usize> {
    entries: [Option<ServerEntry>; S],
    len: usize,
}

impl<const S: usize> Default for ServerTable<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const S: usize> ServerTable<S> {
    /// Empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; S],
            len: 0,
        }
    }

    /// Number of recorded servers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no server is recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Recorded servers in insertion order.
    pub fn entries(&self) -> impl Iterator<Item = &ServerEntry> + '_ {
        self.entries.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Looks up a server.
    #[must_use]
    pub fn get(&self, server_id: Ipv4Addr) -> Option<&ServerEntry> {
        self.entries().find(|e| e.server_id == server_id)
    }

    /// Records a server-originated message (`message_type` OFFER, ACK or NAK;
    /// other types only refresh timestamps and the transaction id).
    ///
    /// A conflict is reported when a *different* server's latest message had
    /// the same `xid` and was seen at most `conflict_window_ms` before
    /// `now_ms`.
    pub fn observe(
        &mut self,
        server_id: Ipv4Addr,
        message_type: MessageType,
        xid: u32,
        now_ms: u64,
        conflict_window_ms: u64,
    ) -> ServerObservation {
        let conflicting_server = self
            .entries()
            .find(|e| {
                e.server_id != server_id
                    && e.last_xid == xid
                    && now_ms.saturating_sub(e.last_seen_ms) <= conflict_window_ms
            })
            .map(|e| e.server_id);

        let existing = self
            .entries
            .iter_mut()
            .take(self.len)
            .flatten()
            .find(|e| e.server_id == server_id);
        let (new_server, table_full) = match existing {
            Some(entry) => {
                update(entry, message_type, xid, now_ms);
                (false, false)
            }
            None => match self.entries.get_mut(self.len) {
                Some(slot) => {
                    let mut entry = ServerEntry {
                        server_id,
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        offers: 0,
                        acks: 0,
                        naks: 0,
                        last_xid: xid,
                    };
                    update(&mut entry, message_type, xid, now_ms);
                    *slot = Some(entry);
                    self.len += 1;
                    (true, false)
                }
                None => (false, true),
            },
        };
        ServerObservation {
            new_server,
            distinct_servers: self.len,
            conflicting_server,
            table_full,
        }
    }

    /// Removes servers not seen for more than `max_age_ms` before `now_ms`.
    /// Returns the number removed. Order of the remaining entries is kept.
    pub fn expire(&mut self, now_ms: u64, max_age_ms: u64) -> usize {
        let mut write = 0usize;
        for read in 0..self.len {
            let keep = self
                .entries
                .get(read)
                .copied()
                .flatten()
                .filter(|e| now_ms.saturating_sub(e.last_seen_ms) <= max_age_ms);
            if let Some(e) = keep {
                if let Some(slot) = self.entries.get_mut(write) {
                    *slot = Some(e);
                }
                write += 1;
            }
        }
        for slot in self.entries.iter_mut().skip(write) {
            *slot = None;
        }
        let removed = self.len.saturating_sub(write);
        self.len = write;
        removed
    }
}

fn update(entry: &mut ServerEntry, message_type: MessageType, xid: u32, now_ms: u64) {
    match message_type {
        MessageType::Offer => entry.offers = entry.offers.saturating_add(1),
        MessageType::Ack => entry.acks = entry.acks.saturating_add(1),
        MessageType::Nak => entry.naks = entry.naks.saturating_add(1),
        _ => {}
    }
    entry.last_xid = xid;
    if now_ms > entry.last_seen_ms {
        entry.last_seen_ms = now_ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const C: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

    #[test]
    fn records_and_counts() {
        let mut t = ServerTable::<2>::new();
        let o = t.observe(A, MessageType::Offer, 1, 100, 1000);
        assert!(o.new_server && !o.table_full);
        assert_eq!(o.distinct_servers, 1);
        let o = t.observe(A, MessageType::Ack, 1, 200, 1000);
        assert!(!o.new_server);
        assert_eq!(o.conflicting_server, None); // same server, same xid
        let e = t.get(A).unwrap();
        assert_eq!((e.offers, e.acks, e.first_seen_ms, e.last_seen_ms), (1, 1, 100, 200));
    }

    #[test]
    fn detects_conflicting_transaction_within_window() {
        let mut t = ServerTable::<4>::new();
        t.observe(A, MessageType::Offer, 7, 1_000, 500);
        let o = t.observe(B, MessageType::Offer, 7, 1_400, 500);
        assert_eq!(o.conflicting_server, Some(A));
        assert_eq!(o.distinct_servers, 2);
        // Outside the window: no conflict.
        let o = t.observe(C, MessageType::Offer, 7, 2_000, 500);
        assert_eq!(o.conflicting_server, None);
    }

    #[test]
    fn full_table_reports_and_does_not_evict() {
        let mut t = ServerTable::<1>::new();
        t.observe(A, MessageType::Offer, 1, 0, 0);
        let o = t.observe(B, MessageType::Offer, 2, 0, 0);
        assert!(o.table_full && !o.new_server);
        assert_eq!(t.len(), 1);
        assert!(t.get(A).is_some());
        assert!(t.get(B).is_none());
    }

    #[test]
    fn zero_capacity_table() {
        let mut t = ServerTable::<0>::new();
        let o = t.observe(A, MessageType::Offer, 1, 0, 0);
        assert!(o.table_full);
        assert!(t.is_empty());
        assert_eq!(t.expire(10, 0), 0);
    }

    #[test]
    fn expire_compacts_in_order() {
        let mut t = ServerTable::<3>::new();
        t.observe(A, MessageType::Offer, 1, 0, 0);
        t.observe(B, MessageType::Offer, 2, 50, 0);
        t.observe(C, MessageType::Offer, 3, 100, 0);
        // At 120 ms: A is 120 ms old (> 80, removed), B 70, C 20 (kept).
        assert_eq!(t.expire(120, 80), 1);
        let ids: std::vec::Vec<_> = t.entries().map(|e| e.server_id).collect();
        assert_eq!(ids, std::vec![B, C]);
        assert_eq!(t.expire(1_000, 0), 2);
        assert!(t.is_empty());
    }
}
