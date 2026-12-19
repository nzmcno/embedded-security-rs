//! Append-only, fixed-capacity record ring.

use core::fmt;

use crate::{Error, Record};

/// What [`RecordLog::append`] does when the log is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FullPolicy {
    /// Evict the oldest record (counted in [`RecordLog::dropped`]).
    OverwriteOldest,
    /// Refuse the new record with [`Error::LogFull`] (counted in
    /// [`RecordLog::dropped`]).
    RejectNew,
}

/// Fixed-capacity ring of up to `N` records with monotonic sequence numbers.
///
/// With the `hash-chain` feature every appended record receives
/// `chain_hash = SHA-256(previous_hash || canonical_body)`; see
/// the `chain` module (feature `hash-chain`).
///
/// RAM: roughly `N * size_of::<Option<Record>>()` (~336 bytes each) plus
/// ~100 bytes (estimate, not measured).
pub struct RecordLog<const N: usize> {
    // Invariant: len <= N; head < N when N > 0; the `len` logical slots
    // starting at `head` (wrapping) are `Some`, all others `None`.
    slots: [Option<Record>; N],
    head: usize,
    len: usize,
    next_seq: u64,
    dropped: u64,
    policy: FullPolicy,
    // Hash preceding the oldest retained record.
    anchor: [u8; 32],
    // Hash of the newest record (equals `anchor` when empty).
    last_hash: [u8; 32],
}

impl<const N: usize> RecordLog<N> {
    /// An empty log starting at sequence 0 with an all-zero chain anchor.
    #[must_use]
    pub const fn new(policy: FullPolicy) -> Self {
        Self::resume(policy, 0, [0u8; 32])
    }

    /// An empty log continuing an earlier one: the next record gets
    /// `next_seq`, and (with `hash-chain`) chains onto `last_hash`.
    #[must_use]
    pub const fn resume(policy: FullPolicy, next_seq: u64, last_hash: [u8; 32]) -> Self {
        Self {
            slots: [const { None }; N],
            head: 0,
            len: 0,
            next_seq,
            dropped: 0,
            policy,
            anchor: last_hash,
            last_hash,
        }
    }

    /// Physical slot index of logical position `i` (0 = oldest), for `i < N`.
    fn physical(&self, i: usize) -> usize {
        let to_end = N.saturating_sub(self.head);
        if i < to_end {
            self.head.saturating_add(i)
        } else {
            i.saturating_sub(to_end)
        }
    }

    /// Appends a record, assigning its sequence number (and chain hash with
    /// the `hash-chain` feature). Any sequence number or hash already present
    /// in `record` is overwritten.
    ///
    /// Returns the assigned sequence number.
    ///
    /// # Errors
    ///
    /// - [`Error::LogFull`]: the log is full under [`FullPolicy::RejectNew`],
    ///   or `N == 0`. Counted in [`RecordLog::dropped`].
    /// - [`Error::SequenceExhausted`]: the next sequence number would
    ///   overflow `u64`.
    /// - [`Error::Encoding`]: internal canonical encoding failed (unreachable
    ///   for records built through this crate's API).
    pub fn append(&mut self, mut record: Record) -> Result<u64, Error> {
        if N == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return Err(Error::LogFull);
        }
        let seq = self.next_seq;
        let next = seq.checked_add(1).ok_or(Error::SequenceExhausted)?;
        let full = self.len >= N;
        if full && self.policy == FullPolicy::RejectNew {
            self.dropped = self.dropped.saturating_add(1);
            return Err(Error::LogFull);
        }

        record.set_seq(seq);
        record.set_chain_hash(None);
        #[cfg(feature = "hash-chain")]
        let new_hash = {
            let h = crate::chain::chain_hash(&self.last_hash, &record).map_err(|_| Error::Encoding)?;
            record.set_chain_hash(Some(h));
            h
        };

        // All fallible steps are done; commit.
        if full {
            let idx = self.head;
            let slot = self.slots.get_mut(idx).ok_or(Error::LogFull)?;
            if let Some(old) = slot.as_ref() {
                if let Some(h) = old.chain_hash() {
                    self.anchor = *h;
                }
            }
            *slot = Some(record);
            self.head = if idx.saturating_add(1) >= N { 0 } else { idx + 1 };
            self.dropped = self.dropped.saturating_add(1);
        } else {
            let idx = self.physical(self.len);
            let slot = self.slots.get_mut(idx).ok_or(Error::LogFull)?;
            *slot = Some(record);
            self.len = self.len.saturating_add(1);
        }
        #[cfg(feature = "hash-chain")]
        {
            self.last_hash = new_hash;
        }
        self.next_seq = next;
        Ok(seq)
    }

    /// Records from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = &Record> + '_ {
        (0..self.len).filter_map(move |i| self.slots.get(self.physical(i)).and_then(Option::as_ref))
    }

    /// Record at logical position `index` (0 = oldest).
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Record> {
        if index >= self.len {
            return None;
        }
        self.slots.get(self.physical(index)).and_then(Option::as_ref)
    }

    /// Oldest retained record.
    #[must_use]
    pub fn oldest(&self) -> Option<&Record> {
        self.get(0)
    }

    /// Newest record.
    #[must_use]
    pub fn newest(&self) -> Option<&Record> {
        self.len.checked_sub(1).and_then(|i| self.get(i))
    }

    /// Number of retained records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when no records are retained.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Records overwritten or rejected so far (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Sequence number the next appended record will receive.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// The full-log policy.
    #[must_use]
    pub const fn policy(&self) -> FullPolicy {
        self.policy
    }

    /// Chain hash preceding the oldest retained record; pass it to
    /// `chain::verify_chain` together with [`RecordLog::iter`].
    #[must_use]
    pub const fn chain_anchor(&self) -> [u8; 32] {
        self.anchor
    }

    /// Chain hash of the newest record (the anchor when empty). Persist it
    /// with [`RecordLog::next_seq`] to [`RecordLog::resume`] later.
    #[must_use]
    pub const fn last_hash(&self) -> [u8; 32] {
        self.last_hash
    }

    /// Removes all records (e.g. after a successful export) while keeping
    /// sequence numbering and chain continuity: the new anchor is the last
    /// hash. The dropped counter is kept.
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.head = 0;
        self.len = 0;
        self.anchor = self.last_hash;
    }
}

impl<const N: usize> fmt::Debug for RecordLog<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordLog")
            .field("len", &self.len)
            .field("capacity", &N)
            .field("next_seq", &self.next_seq)
            .field("dropped", &self.dropped)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EventKind, Outcome};

    fn rec(ts: u64) -> Record {
        Record::new(ts, EventKind::OPERATION_STARTED, Outcome::Info)
    }

    fn timestamps<const N: usize>(log: &RecordLog<N>) -> std::vec::Vec<u64> {
        log.iter().map(Record::timestamp).collect()
    }

    #[test]
    fn overwrite_oldest_keeps_newest_n_in_order() {
        let mut log: RecordLog<3> = RecordLog::new(FullPolicy::OverwriteOldest);
        for ts in 0..7u64 {
            assert_eq!(log.append(rec(ts * 10)), Ok(ts));
        }
        assert_eq!(timestamps(&log), std::vec![40, 50, 60]);
        let seqs: std::vec::Vec<u64> = log.iter().map(Record::seq).collect();
        assert_eq!(seqs, std::vec![4, 5, 6]);
        assert_eq!(log.dropped(), 4);
        assert_eq!(log.len(), 3);
        assert_eq!(log.next_seq(), 7);
        assert_eq!(log.oldest().unwrap().seq(), 4);
        assert_eq!(log.newest().unwrap().seq(), 6);
        assert!(log.get(3).is_none());
    }

    #[test]
    fn reject_new_keeps_first_n() {
        let mut log: RecordLog<2> = RecordLog::new(FullPolicy::RejectNew);
        assert_eq!(log.append(rec(1)), Ok(0));
        assert_eq!(log.append(rec(2)), Ok(1));
        assert_eq!(log.append(rec(3)), Err(Error::LogFull));
        assert_eq!(log.append(rec(4)), Err(Error::LogFull));
        assert_eq!(timestamps(&log), std::vec![1, 2]);
        assert_eq!(log.dropped(), 2);
        // Rejected records do not consume sequence numbers.
        assert_eq!(log.next_seq(), 2);
    }

    #[test]
    fn zero_capacity() {
        let mut log: RecordLog<0> = RecordLog::new(FullPolicy::OverwriteOldest);
        assert_eq!(log.append(rec(1)), Err(Error::LogFull));
        assert_eq!(log.dropped(), 1);
        assert!(log.is_empty());
        assert!(log.oldest().is_none());
        assert!(log.newest().is_none());
        assert_eq!(log.iter().count(), 0);
    }

    #[test]
    fn capacity_one() {
        let mut log: RecordLog<1> = RecordLog::new(FullPolicy::OverwriteOldest);
        for ts in 0..3 {
            log.append(rec(ts)).unwrap();
        }
        assert_eq!(timestamps(&log), std::vec![2]);
        assert_eq!(log.dropped(), 2);
    }

    #[test]
    fn sequence_exhaustion_fails_closed() {
        let mut log: RecordLog<2> = RecordLog::resume(FullPolicy::OverwriteOldest, u64::MAX - 1, [0; 32]);
        assert_eq!(log.append(rec(1)), Ok(u64::MAX - 1));
        assert_eq!(log.append(rec(2)), Err(Error::SequenceExhausted));
        assert_eq!(log.len(), 1);
        assert_eq!(log.next_seq(), u64::MAX);
    }

    #[test]
    fn append_overwrites_caller_seq() {
        let mut log: RecordLog<2> = RecordLog::new(FullPolicy::RejectNew);
        let mut r = rec(1);
        r.set_seq(999);
        r.set_chain_hash(Some([1; 32]));
        log.append(r).unwrap();
        assert_eq!(log.oldest().unwrap().seq(), 0);
        #[cfg(not(feature = "hash-chain"))]
        assert!(log.oldest().unwrap().chain_hash().is_none());
    }

    #[test]
    fn clear_keeps_sequence() {
        let mut log: RecordLog<2> = RecordLog::new(FullPolicy::OverwriteOldest);
        log.append(rec(1)).unwrap();
        log.append(rec(2)).unwrap();
        let last = log.last_hash();
        log.clear();
        assert!(log.is_empty());
        assert_eq!(log.chain_anchor(), last);
        assert_eq!(log.append(rec(3)), Ok(2));
        assert_eq!(log.oldest().unwrap().timestamp(), 3);
    }

    #[test]
    fn wraparound_many_times() {
        let mut log: RecordLog<5> = RecordLog::new(FullPolicy::OverwriteOldest);
        for ts in 0..1000u64 {
            log.append(rec(ts)).unwrap();
            let ts_list = timestamps(&log);
            let expected: std::vec::Vec<u64> = (ts.saturating_sub(4)..=ts).collect();
            assert_eq!(ts_list, expected);
        }
    }
}
