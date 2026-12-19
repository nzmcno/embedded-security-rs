//! Allocation-free top-K selection.

use crate::record::FlowRecord;

/// Up to `K` flow records borrowed from a [`FlowTable`](crate::FlowTable),
/// ordered by total bytes, largest first.
///
/// Ties keep table order (the earlier slot wins). Built in O(N·K) time with no
/// allocation.
#[derive(Debug, Clone, Copy)]
pub struct TopFlows<'a, const K: usize> {
    entries: [Option<&'a FlowRecord>; K],
    len: usize,
}

impl<'a, const K: usize> TopFlows<'a, K> {
    pub(crate) fn from_records<I>(records: I) -> Self
    where
        I: Iterator<Item = &'a FlowRecord>,
    {
        let mut top = Self {
            entries: [None; K],
            len: 0,
        };
        for record in records {
            top.offer(record);
        }
        top
    }

    fn offer(&mut self, record: &'a FlowRecord) {
        let Some(last_index) = K.checked_sub(1) else {
            return; // K == 0: nothing is ever kept
        };
        let bytes = record.total().bytes;
        let mut pos = if self.len < K {
            self.len += 1;
            self.len - 1
        } else {
            match self.entries.get(last_index).copied().flatten() {
                Some(last) if last.total().bytes >= bytes => return,
                _ => last_index,
            }
        };
        if let Some(slot) = self.entries.get_mut(pos) {
            *slot = Some(record);
        }
        // Bubble towards the front while strictly larger than the predecessor.
        while pos > 0 {
            let prev = self.entries.get(pos - 1).copied().flatten();
            match prev {
                Some(p) if p.total().bytes < bytes => {
                    self.entries.swap(pos - 1, pos);
                    pos -= 1;
                }
                _ => break,
            }
        }
    }

    /// Number of records held (≤ `K` and ≤ the number of active flows).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no record is held.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Record at rank `index` (0 = largest).
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&'a FlowRecord> {
        if index >= self.len {
            return None;
        }
        self.entries.get(index).copied().flatten()
    }

    /// Iterates from the largest to the smallest record.
    pub fn iter(&self) -> impl Iterator<Item = &'a FlowRecord> + '_ {
        self.entries.iter().take(self.len).flatten().copied()
    }
}
