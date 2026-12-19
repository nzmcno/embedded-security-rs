//! Deterministic comparison of two inventories.

use core::cmp::Ordering;

use crate::inventory::Inventory;
use crate::record::{ChangeSet, ServiceKey, ServiceRecord};

/// Kind of difference for one service key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiffKind {
    /// Present only in the newer inventory.
    Added,
    /// Present only in the older inventory.
    Removed,
    /// Present in both with these field differences.
    Changed(ChangeSet),
}

/// One difference, in key order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiffEntry {
    /// Service key.
    pub key: ServiceKey,
    /// What differs.
    pub kind: DiffKind,
}

/// Totals of a diff. Counts are complete even when the output buffer was too
/// small (`truncated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct DiffSummary {
    /// Keys only in the newer inventory.
    pub added: usize,
    /// Keys only in the older inventory.
    pub removed: usize,
    /// Keys in both whose fields differ.
    pub changed: usize,
    /// Entries written to the output buffer.
    pub written: usize,
    /// `true` when at least one entry did not fit in the output buffer.
    pub truncated: bool,
}

impl DiffSummary {
    /// `true` when the inventories are equivalent (ignoring times, sources
    /// and counters).
    #[must_use]
    pub const fn is_identical(&self) -> bool {
        self.added == 0 && self.removed == 0 && self.changed == 0
    }
}

fn push(out: &mut [DiffEntry], summary: &mut DiffSummary, entry: DiffEntry) {
    match out.get_mut(summary.written) {
        Some(slot) => {
            *slot = entry;
            summary.written += 1;
        }
        None => summary.truncated = true,
    }
}

/// Compares `old` with `new` and writes differences into `out` in ascending
/// key order. Field differences are computed by [`ServiceRecord::compare`];
/// timestamps, sources and change counters are ignored.
///
/// Work: O(A + B) comparisons; no allocation.
pub fn diff<const A: usize, const B: usize>(
    old: &Inventory<A>,
    new: &Inventory<B>,
    out: &mut [DiffEntry],
) -> DiffSummary {
    let mut summary = DiffSummary::default();
    let mut a = old.iter().peekable();
    let mut b = new.iter().peekable();
    // Each iteration consumes at least one element from `a` or `b`, so the
    // loop is bounded by A + B iterations.
    loop {
        // `Less` = take from `old` only, `Greater` = take from `new` only.
        let order = match (a.peek(), b.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(x), Some(y)) => x.key().cmp(y.key()),
        };
        let step: (Option<&ServiceRecord>, Option<&ServiceRecord>) = match order {
            Ordering::Less => (a.next(), None),
            Ordering::Greater => (None, b.next()),
            Ordering::Equal => (a.next(), b.next()),
        };
        match step {
            (Some(x), None) => {
                summary.removed += 1;
                push(out, &mut summary, DiffEntry { key: *x.key(), kind: DiffKind::Removed });
            }
            (None, Some(y)) => {
                summary.added += 1;
                push(out, &mut summary, DiffEntry { key: *y.key(), kind: DiffKind::Added });
            }
            (Some(x), Some(y)) => {
                let changes = x.compare(y);
                if !changes.is_empty() {
                    summary.changed += 1;
                    push(
                        out,
                        &mut summary,
                        DiffEntry {
                            key: *y.key(),
                            kind: DiffKind::Changed(changes),
                        },
                    );
                }
            }
            (None, None) => break,
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Observation, PortState, SourceId, Transport};
    use crate::text::AuthorizationRef;
    use core::net::{IpAddr, Ipv4Addr};

    fn key(port: u16) -> ServiceKey {
        ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), Transport::Tcp, port).unwrap()
    }

    fn obs(port: u16, state: PortState) -> Observation {
        Observation::new(key(port), state, AuthorizationRef::new("ENG-1").unwrap(), 1, SourceId(1))
    }

    fn placeholder() -> DiffEntry {
        DiffEntry {
            key: key(1),
            kind: DiffKind::Added,
        }
    }

    #[test]
    fn empty_inventories_are_identical() {
        let a: Inventory<1> = Inventory::new();
        let b: Inventory<3> = Inventory::new();
        let s = diff(&a, &b, &mut []);
        assert!(s.is_identical());
        assert_eq!(s.written, 0);
        assert!(!s.truncated);
    }

    #[test]
    fn added_removed_changed_in_key_order() {
        let mut old: Inventory<4> = Inventory::new();
        let mut new: Inventory<4> = Inventory::new();
        old.observe(&obs(22, PortState::Open)).unwrap();
        old.observe(&obs(80, PortState::Open)).unwrap();
        old.observe(&obs(443, PortState::Open)).unwrap();
        new.observe(&obs(80, PortState::Closed)).unwrap();
        new.observe(&obs(443, PortState::Open)).unwrap();
        new.observe(&obs(8080, PortState::Open)).unwrap();

        let mut out = [placeholder(); 4];
        let s = diff(&old, &new, &mut out);
        assert_eq!((s.added, s.removed, s.changed, s.written), (1, 1, 1, 3));
        assert!(!s.truncated);
        assert_eq!(out[0], DiffEntry { key: key(22), kind: DiffKind::Removed });
        assert_eq!(
            out[1],
            DiffEntry {
                key: key(80),
                kind: DiffKind::Changed(ChangeSet::STATE)
            }
        );
        assert_eq!(out[2], DiffEntry { key: key(8080), kind: DiffKind::Added });
    }

    #[test]
    fn small_output_truncates_but_counts_everything() {
        let old: Inventory<4> = Inventory::new();
        let mut new: Inventory<4> = Inventory::new();
        for p in [1, 2, 3] {
            new.observe(&obs(p, PortState::Open)).unwrap();
        }
        let mut out = [placeholder(); 1];
        let s = diff(&old, &new, &mut out);
        assert_eq!(s.added, 3);
        assert_eq!(s.written, 1);
        assert!(s.truncated);
        assert_eq!(out[0].key, key(1));
    }

    #[test]
    fn identical_contents_ignore_times() {
        let mut old: Inventory<2> = Inventory::new();
        let mut new: Inventory<2> = Inventory::new();
        old.observe(&obs(22, PortState::Open)).unwrap();
        let mut later = obs(22, PortState::Open);
        later.observed_at = 99;
        later.source = SourceId(5);
        new.observe(&later).unwrap();
        assert!(diff(&old, &new, &mut []).is_identical());
    }
}
