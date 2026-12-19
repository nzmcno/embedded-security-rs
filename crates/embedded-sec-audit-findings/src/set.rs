//! Bounded, deduplicating collection of findings.

use core::cmp::Ordering;

use crate::{Error, Finding, Severity};

/// Number of findings per severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SeverityCounts {
    /// Count of `Info` findings.
    pub info: u32,
    /// Count of `Low` findings.
    pub low: u32,
    /// Count of `Medium` findings.
    pub medium: u32,
    /// Count of `High` findings.
    pub high: u32,
    /// Count of `Critical` findings.
    pub critical: u32,
}

impl SeverityCounts {
    /// Count for one severity.
    #[must_use]
    pub const fn get(&self, severity: Severity) -> u32 {
        match severity {
            Severity::Info => self.info,
            Severity::Low => self.low,
            Severity::Medium => self.medium,
            Severity::High => self.high,
            Severity::Critical => self.critical,
        }
    }

    /// Sum of all counts (saturating).
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.info
            .saturating_add(self.low)
            .saturating_add(self.medium)
            .saturating_add(self.high)
            .saturating_add(self.critical)
    }

    fn increment(&mut self, severity: Severity) {
        let slot = match severity {
            Severity::Info => &mut self.info,
            Severity::Low => &mut self.low,
            Severity::Medium => &mut self.medium,
            Severity::High => &mut self.high,
            Severity::Critical => &mut self.critical,
        };
        *slot = slot.saturating_add(1);
    }
}

/// Result of [`FindingSet::insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InsertOutcome {
    /// The finding was stored in a new slot.
    Inserted,
    /// The finding duplicated an existing (code, subject) and was merged.
    Merged,
}

/// Up to `N` findings, deduplicated by (code, subject identity).
///
/// RAM: roughly `N * size_of::<Option<Finding>>()` plus 16 bytes (estimate).
pub struct FindingSet<const N: usize> {
    // Invariant: slots[..len] are all `Some`, slots[len..] are all `None`.
    slots: [Option<Finding>; N],
    len: usize,
    rejected: u32,
    evidence_dropped: u32,
}

impl<const N: usize> FindingSet<N> {
    /// An empty set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
            len: 0,
            rejected: 0,
            evidence_dropped: 0,
        }
    }

    /// Inserts a finding, merging it into an existing one with the same key.
    ///
    /// On merge, severity/confidence/sensitivity take the maximum and new
    /// evidence is appended while room remains (overflow is counted in
    /// [`FindingSet::evidence_dropped`]).
    ///
    /// # Errors
    ///
    /// [`Error::SetFull`] if the finding is new and the set is full; the
    /// rejection is counted in [`FindingSet::rejected`].
    pub fn insert(&mut self, finding: Finding) -> Result<InsertOutcome, Error> {
        let len = self.len;
        if let Some(existing) = self
            .slots
            .iter_mut()
            .take(len)
            .flatten()
            .find(|e| e.same_key(&finding))
        {
            let dropped = existing.merge_from(&finding);
            self.evidence_dropped = self.evidence_dropped.saturating_add(dropped);
            return Ok(InsertOutcome::Merged);
        }
        let Some(slot) = self.slots.get_mut(len) else {
            self.rejected = self.rejected.saturating_add(1);
            return Err(Error::SetFull);
        };
        *slot = Some(finding);
        // len < N <= usize::MAX, so this cannot overflow.
        self.len = len.saturating_add(1);
        Ok(InsertOutcome::Inserted)
    }

    /// Findings in current order (insertion order until [`FindingSet::sort`]).
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.slots.iter().take(self.len).flatten()
    }

    /// The finding at `index`, if any.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Finding> {
        if index >= self.len {
            return None;
        }
        self.slots.get(index).and_then(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no findings are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of findings rejected because the set was full (saturating).
    #[must_use]
    pub const fn rejected(&self) -> u32 {
        self.rejected
    }

    /// Number of evidence references lost while merging duplicates (saturating).
    #[must_use]
    pub const fn evidence_dropped(&self) -> u32 {
        self.evidence_dropped
    }

    /// Per-severity counts.
    #[must_use]
    pub fn counts(&self) -> SeverityCounts {
        let mut counts = SeverityCounts::default();
        for f in self.iter() {
            counts.increment(f.severity());
        }
        counts
    }

    /// The highest severity present, or `None` when empty.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }

    /// Sorts in place by [`Finding::report_order`] without allocating.
    ///
    /// Deduplication makes every key unique, so the order is total and the
    /// result deterministic even though the sort is unstable.
    pub fn sort(&mut self) {
        let len = self.len;
        if let Some(active) = self.slots.get_mut(..len) {
            active.sort_unstable_by(|a, b| match (a, b) {
                (Some(a), Some(b)) => a.report_order(b),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            });
        }
    }

    /// Removes all findings and resets counters.
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
        self.rejected = 0;
        self.evidence_dropped = 0;
    }
}

impl<const N: usize> Default for FindingSet<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> core::fmt::Debug for FindingSet<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FindingSet")
            .field("len", &self.len)
            .field("capacity", &N)
            .field("rejected", &self.rejected)
            .field("evidence_dropped", &self.evidence_dropped)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Confidence, EvidenceRef, FindingCode, Sensitivity, Subject, SubjectKind};

    fn code(s: &str) -> FindingCode {
        FindingCode::new(s).unwrap()
    }

    fn subj(v: &str) -> Subject {
        Subject::new(SubjectKind::MacAddress, v, Sensitivity::Personal).unwrap()
    }

    #[test]
    fn insert_dedup_and_capacity() {
        let mut set: FindingSet<2> = FindingSet::new();
        assert!(set.is_empty());
        assert_eq!(
            set.insert(Finding::new(code("A-1"), Severity::Low, "a")),
            Ok(InsertOutcome::Inserted)
        );
        assert_eq!(
            set.insert(Finding::new(code("A-1"), Severity::High, "a")),
            Ok(InsertOutcome::Merged)
        );
        assert_eq!(set.len(), 1);
        assert_eq!(set.get(0).unwrap().severity(), Severity::High);
        assert_eq!(
            set.insert(
                Finding::new(code("A-1"), Severity::Low, "a").with_subject(subj("02:00:00:00:00:01"))
            ),
            Ok(InsertOutcome::Inserted)
        );
        assert_eq!(set.len(), 2);
        // Full: new key rejected, duplicate still merges.
        assert_eq!(
            set.insert(Finding::new(code("B-1"), Severity::Low, "b")),
            Err(Error::SetFull)
        );
        assert_eq!(set.rejected(), 1);
        assert_eq!(
            set.insert(
                Finding::new(code("A-1"), Severity::Medium, "a")
                    .with_subject(subj("02:00:00:00:00:01"))
            ),
            Ok(InsertOutcome::Merged)
        );
        assert!(set.get(2).is_none());
    }

    #[test]
    fn zero_capacity_set() {
        let mut set: FindingSet<0> = FindingSet::new();
        assert_eq!(
            set.insert(Finding::new(code("A-1"), Severity::Low, "a")),
            Err(Error::SetFull)
        );
        assert_eq!(set.rejected(), 1);
        assert_eq!(set.max_severity(), None);
        set.sort();
        assert_eq!(set.counts().total(), 0);
    }

    #[test]
    fn counts_and_max() {
        let mut set: FindingSet<8> = FindingSet::default();
        assert_eq!(set.max_severity(), None);
        set.insert(Finding::new(code("A"), Severity::Low, "")).unwrap();
        set.insert(Finding::new(code("B"), Severity::Low, "")).unwrap();
        set.insert(Finding::new(code("C"), Severity::Critical, ""))
            .unwrap();
        set.insert(Finding::new(code("D"), Severity::Info, "")).unwrap();
        let c = set.counts();
        assert_eq!(c.low, 2);
        assert_eq!(c.critical, 1);
        assert_eq!(c.info, 1);
        assert_eq!(c.medium, 0);
        assert_eq!(c.get(Severity::Low), 2);
        assert_eq!(c.total(), 4);
        assert_eq!(set.max_severity(), Some(Severity::Critical));
    }

    #[test]
    fn sort_is_deterministic() {
        let mut set: FindingSet<8> = FindingSet::new();
        set.insert(Finding::new(code("Z"), Severity::Low, "")).unwrap();
        set.insert(
            Finding::new(code("M"), Severity::High, "").with_confidence(Confidence::Low),
        )
        .unwrap();
        set.insert(
            Finding::new(code("N"), Severity::High, "").with_confidence(Confidence::High),
        )
        .unwrap();
        set.insert(Finding::new(code("A"), Severity::Low, "")).unwrap();
        set.insert(
            Finding::new(code("A"), Severity::Low, "").with_subject(subj("02:00:00:00:00:02")),
        )
        .unwrap();
        set.insert(
            Finding::new(code("A"), Severity::Low, "").with_subject(subj("02:00:00:00:00:01")),
        )
        .unwrap();
        set.sort();
        let order: std::vec::Vec<(&str, Option<&str>)> = set
            .iter()
            .map(|f| (f.code().as_str(), f.subject().map(Subject::raw_value)))
            .collect();
        assert_eq!(
            order,
            std::vec![
                ("N", None),
                ("M", None),
                ("A", None),
                ("A", Some("02:00:00:00:00:01")),
                ("A", Some("02:00:00:00:00:02")),
                ("Z", None),
            ]
        );
    }

    #[test]
    fn evidence_drop_counter() {
        let mut set: FindingSet<1> = FindingSet::new();
        let mut f = Finding::new(code("A"), Severity::Low, "");
        for i in 0..crate::MAX_EVIDENCE {
            f.push_evidence(EvidenceRef::record(0, i as u64)).unwrap();
        }
        set.insert(f).unwrap();
        let g = Finding::new(code("A"), Severity::Low, "")
            .with_evidence(EvidenceRef::record(9, 9))
            .unwrap();
        assert_eq!(set.insert(g), Ok(InsertOutcome::Merged));
        assert_eq!(set.evidence_dropped(), 1);
    }

    #[test]
    fn clear_resets() {
        let mut set: FindingSet<1> = FindingSet::new();
        set.insert(Finding::new(code("A"), Severity::Low, "")).unwrap();
        let _ = set.insert(Finding::new(code("B"), Severity::Low, ""));
        set.clear();
        assert!(set.is_empty());
        assert_eq!(set.rejected(), 0);
        assert_eq!(set.iter().count(), 0);
        assert_eq!(set.capacity(), 1);
    }
}
