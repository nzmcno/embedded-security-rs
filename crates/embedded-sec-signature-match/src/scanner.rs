//! Streaming matcher with a bounded carry buffer and a work budget.

use core::fmt;

use crate::{Condition, Error, OffsetConstraint, Pattern, PatternByte, Rule};

/// Outcome of [`Scanner::feed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FeedStatus {
    /// The whole chunk was scanned.
    Continue,
    /// The budget ran out; some bytes were not scanned (and never will be).
    BudgetExhausted,
}

/// Per-rule decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Verdict {
    /// The condition is satisfied (final; matching is monotonic).
    Matched,
    /// The stream was finished within budget and the condition is not
    /// satisfied.
    NotMatched,
    /// The stream is not finished yet.
    Pending,
    /// The budget was exhausted before the condition was satisfied; the
    /// unscanned remainder could have matched.
    Inconclusive,
}

/// Counters returned by [`Scanner::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScanSummary {
    /// Bytes inspected.
    pub bytes_scanned: u64,
    /// Whether data was skipped because of the budget.
    pub budget_exhausted: bool,
    /// Rules whose verdict is [`Verdict::Matched`].
    pub rules_matched: usize,
}

/// One rule's result, yielded by [`Scanner::results`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RuleResult {
    /// Index into the rule slice.
    pub rule_index: usize,
    /// Caller-defined rule id.
    pub rule_id: u32,
    /// Decision.
    pub verdict: Verdict,
    /// Number of the rule's patterns that matched.
    pub patterns_matched: usize,
}

/// Streaming multi-rule matcher.
///
/// - `MAX_PATTERNS`: total patterns over all rules (one first-match slot each).
/// - `CARRY`: bytes kept from previous chunks; patterns may be at most
///   `CARRY + 1` bytes long so that matches spanning chunk boundaries are
///   found.
///
/// Every absolute start offset is tested for every still-unmatched pattern
/// exactly once — when the byte completing that candidate arrives — so the
/// results do not depend on how the stream is split into chunks. Each pattern
/// records its first (lowest) matching start offset and is then retired.
///
/// Complexity: naive matching, O(n · Σm) byte comparisons for `n` stream
/// bytes and total pattern length `Σm` (worst case); `At` constraints limit a
/// pattern to one candidate. RAM: about `16 * MAX_PATTERNS + CARRY + 48`
/// bytes (estimate). No heap, no recursion.
pub struct Scanner<'r, const MAX_PATTERNS: usize, const CARRY: usize> {
    rules: &'r [Rule<'r>],
    first: [Option<u64>; MAX_PATTERNS],
    carry: [u8; CARRY],
    carry_len: usize,
    position: u64,
    budget: u64,
    exhausted: bool,
    finished: bool,
}

const fn to_u64(n: usize) -> u64 {
    // usize is at most 64 bits on every supported target; saturate otherwise.
    if (n as u128) > (u64::MAX as u128) {
        u64::MAX
    } else {
        n as u64
    }
}

impl<'r, const MAX_PATTERNS: usize, const CARRY: usize> Scanner<'r, MAX_PATTERNS, CARRY> {
    /// Validates `rules` and creates a scanner that inspects at most
    /// `budget` bytes (`u64::MAX` for effectively unlimited).
    ///
    /// # Errors
    ///
    /// [`Error::NoPatterns`], [`Error::InvalidCondition`],
    /// [`Error::EmptyPattern`], [`Error::AllWildcards`],
    /// [`Error::PatternLongerThanCarry`], [`Error::InvalidOffsetRange`],
    /// [`Error::TooManyPatterns`].
    pub fn new(rules: &'r [Rule<'r>], budget: u64) -> Result<Self, Error> {
        let mut total = 0usize;
        for (rule, r) in rules.iter().enumerate() {
            let count = r.patterns().len();
            if count == 0 {
                return Err(Error::NoPatterns { rule });
            }
            if let Condition::AtLeast(n) = r.condition() {
                if n == 0 || usize::from(n) > count {
                    return Err(Error::InvalidCondition { rule });
                }
            }
            for (pattern, p) in r.patterns().iter().enumerate() {
                let bytes = p.bytes();
                if bytes.is_empty() {
                    return Err(Error::EmptyPattern { rule, pattern });
                }
                if bytes.iter().all(|b| b.is_any()) {
                    return Err(Error::AllWildcards { rule, pattern });
                }
                if bytes.len() > CARRY.saturating_add(1) {
                    return Err(Error::PatternLongerThanCarry { rule, pattern });
                }
                if let OffsetConstraint::Within { start, end } = p.constraint() {
                    if start > end {
                        return Err(Error::InvalidOffsetRange { rule, pattern });
                    }
                }
            }
            total = total.saturating_add(count);
            if total > MAX_PATTERNS {
                return Err(Error::TooManyPatterns);
            }
        }
        Ok(Self {
            rules,
            first: [None; MAX_PATTERNS],
            carry: [0; CARRY],
            carry_len: 0,
            position: 0,
            budget,
            exhausted: false,
            finished: false,
        })
    }

    /// Scans the next chunk.
    ///
    /// If the chunk would exceed the budget, only the bytes within budget are
    /// scanned and [`FeedStatus::BudgetExhausted`] is returned; later feeds
    /// scan nothing and return the same status.
    ///
    /// # Errors
    ///
    /// [`Error::ScanFinished`] after [`finish`](Self::finish).
    pub fn feed(&mut self, chunk: &[u8]) -> Result<FeedStatus, Error> {
        if self.finished {
            return Err(Error::ScanFinished);
        }
        if self.exhausted {
            return Ok(FeedStatus::BudgetExhausted);
        }
        let remaining = self.budget.saturating_sub(self.position);
        let chunk_len = to_u64(chunk.len());
        let (data, skipped) = if chunk_len <= remaining {
            (chunk, false)
        } else {
            // remaining < chunk.len() <= usize::MAX, so the conversion succeeds.
            let take = usize::try_from(remaining).unwrap_or(0);
            (chunk.get(..take).unwrap_or(&[]), true)
        };
        if !data.is_empty() {
            self.scan(data);
            self.update_carry(data);
            // position + len(data) <= budget <= u64::MAX.
            self.position = self.position.saturating_add(to_u64(data.len()));
        }
        if skipped {
            self.exhausted = true;
            Ok(FeedStatus::BudgetExhausted)
        } else {
            Ok(FeedStatus::Continue)
        }
    }

    /// Ends the stream. Verdicts become final (`Pending` turns into
    /// `NotMatched`, or `Inconclusive` if the budget was exhausted).
    pub fn finish(&mut self) -> ScanSummary {
        self.finished = true;
        ScanSummary {
            bytes_scanned: self.position,
            budget_exhausted: self.exhausted,
            rules_matched: self
                .results()
                .filter(|r| r.verdict == Verdict::Matched)
                .count(),
        }
    }

    /// Convenience: [`feed`](Self::feed) one buffer, then
    /// [`finish`](Self::finish).
    ///
    /// # Errors
    ///
    /// [`Error::ScanFinished`] if already finished.
    pub fn scan_all(&mut self, data: &[u8]) -> Result<ScanSummary, Error> {
        self.feed(data)?;
        Ok(self.finish())
    }

    /// Bytes inspected so far (absolute offset of the next byte).
    #[must_use]
    pub const fn bytes_scanned(&self) -> u64 {
        self.position
    }

    /// Whether the budget has been exhausted.
    #[must_use]
    pub const fn is_budget_exhausted(&self) -> bool {
        self.exhausted
    }

    /// The validated rules.
    #[must_use]
    pub const fn rules(&self) -> &'r [Rule<'r>] {
        self.rules
    }

    /// First matching start offset of pattern `pattern_index` of rule
    /// `rule_index`, if it has matched.
    #[must_use]
    pub fn first_match(&self, rule_index: usize, pattern_index: usize) -> Option<u64> {
        let (base, rule) = self.rule_base(rule_index)?;
        if pattern_index >= rule.patterns().len() {
            return None;
        }
        let slot = base.checked_add(pattern_index)?;
        self.first.get(slot).copied().flatten()
    }

    /// Current verdict for rule `rule_index`, or `None` if out of range.
    #[must_use]
    pub fn verdict(&self, rule_index: usize) -> Option<Verdict> {
        let (base, rule) = self.rule_base(rule_index)?;
        Some(self.verdict_at(base, rule))
    }

    /// Iterates over all rules' results in rule order.
    pub fn results(&self) -> RuleResults<'_, 'r, MAX_PATTERNS, CARRY> {
        RuleResults {
            scanner: self,
            next: 0,
            base: 0,
        }
    }

    fn rule_base(&self, rule_index: usize) -> Option<(usize, &'r Rule<'r>)> {
        let rules = self.rules;
        let rule = rules.get(rule_index)?;
        let base = rules
            .get(..rule_index)?
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.patterns().len()));
        Some((base, rule))
    }

    fn matched_count(&self, base: usize, count: usize) -> usize {
        let end = base.saturating_add(count);
        self.first
            .get(base..end)
            .map_or(0, |slots| slots.iter().filter(|s| s.is_some()).count())
    }

    fn verdict_at(&self, base: usize, rule: &Rule<'_>) -> Verdict {
        let matched = self.matched_count(base, rule.patterns().len());
        if rule.is_satisfied_by(matched) {
            Verdict::Matched
        } else if self.exhausted {
            Verdict::Inconclusive
        } else if self.finished {
            Verdict::NotMatched
        } else {
            Verdict::Pending
        }
    }

    /// Tests every candidate whose last byte lies in `data`.
    fn scan(&mut self, data: &[u8]) {
        let pos_before = self.position;
        let Some(pos_after) = pos_before.checked_add(to_u64(data.len())) else {
            return;
        };
        let carry_len = self.carry_len.min(CARRY);
        // Invariant: the carry holds the last min(CARRY, position) bytes.
        let window_start = pos_before.saturating_sub(to_u64(carry_len));
        let rules = self.rules;
        let mut slot = 0usize;
        for rule in rules {
            for pattern in rule.patterns() {
                if matches!(self.first.get(slot), Some(None)) {
                    let carry = self.carry.get(..carry_len).unwrap_or(&[]);
                    let found = find_first(pattern, carry, data, window_start, pos_before, pos_after);
                    if let (Some(offset), Some(dst)) = (found, self.first.get_mut(slot)) {
                        *dst = Some(offset);
                    }
                }
                slot = slot.saturating_add(1);
            }
        }
    }

    /// Keeps the last `min(CARRY, total)` bytes of `carry ++ data`.
    fn update_carry(&mut self, data: &[u8]) {
        let carry_len = self.carry_len.min(CARRY);
        if data.len() >= CARRY {
            let tail = data.get(data.len() - CARRY..).unwrap_or(&[]);
            if let Some(dst) = self.carry.get_mut(..tail.len()) {
                dst.copy_from_slice(tail);
            }
            self.carry_len = tail.len();
        } else {
            // data.len() < CARRY: keep `keep` old bytes, then append data.
            let keep = carry_len.min(CARRY - data.len());
            let drop = carry_len - keep;
            self.carry.copy_within(drop..carry_len, 0);
            if let Some(dst) = self.carry.get_mut(keep..keep + data.len()) {
                dst.copy_from_slice(data);
            }
            self.carry_len = keep + data.len();
        }
    }
}

/// Smallest start offset `s` of a match of `pattern` whose end `s + m` lies
/// in `(pos_before, pos_after]` and satisfies the offset constraint.
///
/// The virtual window is `carry ++ data`, starting at absolute offset
/// `window_start`.
fn find_first(
    pattern: &Pattern<'_>,
    carry: &[u8],
    data: &[u8],
    window_start: u64,
    pos_before: u64,
    pos_after: u64,
) -> Option<u64> {
    let bytes = pattern.bytes();
    let m = to_u64(bytes.len());
    if m == 0 || pos_after <= pos_before {
        return None;
    }
    let (min_end, max_end) = pattern.constraint().end_bounds(m)?;
    // pos_before < pos_after <= u64::MAX, so + 1 cannot overflow.
    let lo = core::cmp::max(pos_before + 1, min_end);
    let hi = core::cmp::min(pos_after, max_end);
    if lo > hi {
        return None;
    }
    let mut end = lo;
    loop {
        // end >= min_end >= m.
        let start = end - m;
        // start >= window_start because m - 1 <= CARRY (validated) and the
        // carry holds min(CARRY, pos_before) bytes.
        let rel = usize::try_from(start.checked_sub(window_start)?).ok()?;
        if window_matches(bytes, carry, data, rel) {
            return Some(start);
        }
        if end >= hi {
            return None;
        }
        end += 1;
    }
}

fn window_matches(pattern: &[PatternByte], carry: &[u8], data: &[u8], rel: usize) -> bool {
    let mut index = rel;
    for pb in pattern {
        let byte = if index < carry.len() {
            carry.get(index)
        } else {
            data.get(index - carry.len())
        };
        match byte {
            Some(&b) if pb.matches(b) => {}
            _ => return false,
        }
        let Some(next) = index.checked_add(1) else {
            return false;
        };
        index = next;
    }
    true
}

/// `Debug` omits the carry buffer, which holds scanned (possibly sensitive)
/// artifact bytes.
impl<const MAX_PATTERNS: usize, const CARRY: usize> fmt::Debug
    for Scanner<'_, MAX_PATTERNS, CARRY>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scanner")
            .field("rules", &self.rules.len())
            .field("bytes_scanned", &self.position)
            .field("budget", &self.budget)
            .field("exhausted", &self.exhausted)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

/// Iterator over per-rule results. Created by [`Scanner::results`].
#[derive(Debug)]
pub struct RuleResults<'s, 'r, const MAX_PATTERNS: usize, const CARRY: usize> {
    scanner: &'s Scanner<'r, MAX_PATTERNS, CARRY>,
    next: usize,
    base: usize,
}

impl<const MAX_PATTERNS: usize, const CARRY: usize> Iterator
    for RuleResults<'_, '_, MAX_PATTERNS, CARRY>
{
    type Item = RuleResult;

    fn next(&mut self) -> Option<RuleResult> {
        let rule = self.scanner.rules.get(self.next)?;
        let count = rule.patterns().len();
        let result = RuleResult {
            rule_index: self.next,
            rule_id: rule.id(),
            verdict: self.scanner.verdict_at(self.base, rule),
            patterns_matched: self.scanner.matched_count(self.base, count),
        };
        self.next += 1;
        self.base = self.base.saturating_add(count);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PatternBuf;

    const fn pb<const N: usize>(text: &str) -> PatternBuf<N> {
        match PatternBuf::parse(text) {
            Ok(p) => p,
            Err(_) => panic!("invalid test pattern"),
        }
    }

    const MZ: PatternBuf<4> = pb("4D 5A ?? 00");
    const AB: PatternBuf<2> = pb("41 42");

    #[test]
    fn match_spanning_every_chunk_boundary() {
        let mz = MZ; // local copy: patterns borrow it
        let pats = [Pattern::new(mz.as_slice())];
        let rules = [Rule::new(7, &pats, Condition::All)];
        let data = [0x00, 0x4D, 0x5A, 0x99, 0x00, 0x11];
        for split in 0..=data.len() {
            let mut s = Scanner::<1, 3>::new(&rules, u64::MAX).unwrap();
            s.feed(&data[..split]).unwrap();
            s.feed(&data[split..]).unwrap();
            assert_eq!(s.first_match(0, 0), Some(1), "split {split}");
            let summary = s.finish();
            assert_eq!(summary.rules_matched, 1);
            assert_eq!(s.verdict(0), Some(Verdict::Matched));
        }
        // One byte at a time.
        let mut s = Scanner::<1, 3>::new(&rules, u64::MAX).unwrap();
        for b in data {
            s.feed(&[b]).unwrap();
        }
        assert_eq!(s.first_match(0, 0), Some(1));
    }

    #[test]
    fn wildcard_nibbles() {
        let pat = pb::<3>("?D 5? ??");
        let pats = [Pattern::new(pat.as_slice())];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 2>::new(&rules, u64::MAX).unwrap();
        // 0x3D matches ?D, 0x5F matches 5?, then any byte.
        s.scan_all(&[0x3C, 0x3D, 0x5F, 0xEE]).unwrap();
        assert_eq!(s.first_match(0, 0), Some(1));
        // Wildcard tail must still be present: stream ending early does not match.
        let mut s = Scanner::<1, 2>::new(&rules, u64::MAX).unwrap();
        s.scan_all(&[0x3D, 0x5F]).unwrap();
        assert_eq!(s.verdict(0), Some(Verdict::NotMatched));
    }

    #[test]
    fn offset_constraints() {
        let ab = AB; // local copy: patterns borrow it
        let pats = [
            Pattern::new(ab.as_slice()).at(2),
            Pattern::new(ab.as_slice()).within(4, 8),
        ];
        let rules = [Rule::new(1, &pats, Condition::All)];
        // "AB" at 0, 3, 6: At(2) never matches; Within(4,8) first matches at 6.
        let data = b"AB_AB_AB";
        let mut s = Scanner::<2, 1>::new(&rules, u64::MAX).unwrap();
        s.scan_all(data).unwrap();
        assert_eq!(s.first_match(0, 0), None);
        assert_eq!(s.first_match(0, 1), Some(6));
        assert_eq!(s.verdict(0), Some(Verdict::NotMatched));

        // Within end is exclusive: [4, 7) cannot contain "AB" at 6.
        let pats = [Pattern::new(ab.as_slice()).within(4, 7)];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 1>::new(&rules, u64::MAX).unwrap();
        s.scan_all(data).unwrap();
        assert_eq!(s.verdict(0), Some(Verdict::NotMatched));

        let pats = [Pattern::new(ab.as_slice()).at(3)];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 1>::new(&rules, u64::MAX).unwrap();
        s.feed(b"AB_A").unwrap();
        s.feed(b"B").unwrap();
        assert_eq!(s.first_match(0, 0), Some(3));
    }

    #[test]
    fn at_near_u64_max_never_matches() {
        let ab = AB; // local copy: patterns borrow it
        let pats = [Pattern::new(ab.as_slice()).at(u64::MAX - 1)];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 1>::new(&rules, u64::MAX).unwrap();
        s.scan_all(b"ABAB").unwrap();
        assert_eq!(s.verdict(0), Some(Verdict::NotMatched));
    }

    #[test]
    fn conditions_and_results() {
        static X: [PatternByte; 1] = [PatternByte::exact(b'X')];
        static Y: [PatternByte; 1] = [PatternByte::exact(b'Y')];
        static Z: [PatternByte; 1] = [PatternByte::exact(b'Z')];
        static P: [Pattern<'static>; 3] = [Pattern::new(&X), Pattern::new(&Y), Pattern::new(&Z)];
        static RULES: [Rule<'static>; 3] = [
            Rule::new(10, &P, Condition::All),
            Rule::new(11, &P, Condition::Any),
            Rule::new(12, &P, Condition::AtLeast(2)),
        ];
        let mut s = Scanner::<9, 0>::new(&RULES, u64::MAX).unwrap();
        s.feed(b"..X..Y").unwrap();
        assert_eq!(s.verdict(0), Some(Verdict::Pending));
        assert_eq!(s.verdict(1), Some(Verdict::Matched));
        assert_eq!(s.verdict(2), Some(Verdict::Matched));
        s.finish();
        let results: std::vec::Vec<RuleResult> = s.results().collect();
        assert_eq!(
            results,
            [
                RuleResult { rule_index: 0, rule_id: 10, verdict: Verdict::NotMatched, patterns_matched: 2 },
                RuleResult { rule_index: 1, rule_id: 11, verdict: Verdict::Matched, patterns_matched: 2 },
                RuleResult { rule_index: 2, rule_id: 12, verdict: Verdict::Matched, patterns_matched: 2 },
            ]
        );
        assert_eq!(s.first_match(2, 1), Some(5));
        assert_eq!(s.first_match(2, 3), None);
        assert_eq!(s.first_match(3, 0), None);
        assert_eq!(s.verdict(3), None);
        assert_eq!(s.feed(b"Z"), Err(Error::ScanFinished));
    }

    #[test]
    fn budget_exhaustion_mid_chunk() {
        let ab = AB; // local copy: patterns borrow it
        let pats = [Pattern::new(ab.as_slice())];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 1>::new(&rules, 4).unwrap();
        assert_eq!(s.feed(b"xxx").unwrap(), FeedStatus::Continue);
        // Budget allows one more byte: "A" is scanned, "B" is not.
        assert_eq!(s.feed(b"AB").unwrap(), FeedStatus::BudgetExhausted);
        assert_eq!(s.bytes_scanned(), 4);
        assert_eq!(s.feed(b"AB").unwrap(), FeedStatus::BudgetExhausted);
        let summary = s.finish();
        assert!(summary.budget_exhausted);
        assert_eq!(summary.bytes_scanned, 4);
        assert_eq!(s.verdict(0), Some(Verdict::Inconclusive));

        // Exactly consuming the budget is not exhaustion.
        let mut s = Scanner::<1, 1>::new(&rules, 2).unwrap();
        assert_eq!(s.feed(b"AB").unwrap(), FeedStatus::Continue);
        assert_eq!(s.feed(b"").unwrap(), FeedStatus::Continue);
        let summary = s.finish();
        assert!(!summary.budget_exhausted);
        assert_eq!(s.verdict(0), Some(Verdict::Matched));

        // Zero budget.
        let mut s = Scanner::<1, 1>::new(&rules, 0).unwrap();
        assert_eq!(s.feed(b"AB").unwrap(), FeedStatus::BudgetExhausted);
        assert_eq!(s.bytes_scanned(), 0);
    }

    #[test]
    fn validation_errors() {
        static EMPTY: [PatternByte; 0] = [];
        static ANY2: [PatternByte; 2] = [PatternByte::ANY, PatternByte::ANY];
        static ONE: [PatternByte; 1] = [PatternByte::exact(1)];
        static LONG: [PatternByte; 3] = [PatternByte::exact(1); 3];

        let none: [Pattern<'_>; 0] = [];
        let r = [Rule::new(1, &none, Condition::Any)];
        assert_eq!(Scanner::<4, 4>::new(&r, 1).err(), Some(Error::NoPatterns { rule: 0 }));

        let p = [Pattern::new(&ONE)];
        for c in [Condition::AtLeast(0), Condition::AtLeast(2)] {
            let r = [Rule::new(1, &p, c)];
            assert_eq!(
                Scanner::<4, 4>::new(&r, 1).err(),
                Some(Error::InvalidCondition { rule: 0 })
            );
        }

        let p = [Pattern::new(&ONE), Pattern::new(&EMPTY)];
        let r = [Rule::new(1, &p, Condition::Any)];
        assert_eq!(
            Scanner::<4, 4>::new(&r, 1).err(),
            Some(Error::EmptyPattern { rule: 0, pattern: 1 })
        );

        let p = [Pattern::new(&ANY2)];
        let r = [Rule::new(1, &p, Condition::Any)];
        assert_eq!(
            Scanner::<4, 4>::new(&r, 1).err(),
            Some(Error::AllWildcards { rule: 0, pattern: 0 })
        );

        let p = [Pattern::new(&LONG)];
        let r = [Rule::new(1, &p, Condition::Any)];
        assert_eq!(
            Scanner::<4, 1>::new(&r, 1).err(),
            Some(Error::PatternLongerThanCarry { rule: 0, pattern: 0 })
        );
        assert!(Scanner::<4, 2>::new(&r, 1).is_ok());

        let p = [Pattern::new(&ONE).within(5, 4)];
        let r = [Rule::new(1, &p, Condition::Any)];
        assert_eq!(
            Scanner::<4, 4>::new(&r, 1).err(),
            Some(Error::InvalidOffsetRange { rule: 0, pattern: 0 })
        );

        let p = [Pattern::new(&ONE), Pattern::new(&ONE)];
        let r = [Rule::new(1, &p, Condition::All), Rule::new(2, &p, Condition::All)];
        assert_eq!(Scanner::<3, 4>::new(&r, 1).err(), Some(Error::TooManyPatterns));
        assert!(Scanner::<4, 4>::new(&r, 1).is_ok());
    }

    #[test]
    fn overlapping_occurrences_report_first() {
        let aa = pb::<2>("41 41");
        let pats = [Pattern::new(aa.as_slice())];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 1>::new(&rules, u64::MAX).unwrap();
        s.feed(b"xA").unwrap();
        s.feed(b"AA").unwrap();
        assert_eq!(s.first_match(0, 0), Some(1));
    }

    #[test]
    fn debug_hides_carry() {
        let ab = AB; // local copy: patterns borrow it
        let pats = [Pattern::new(ab.as_slice())];
        let rules = [Rule::new(1, &pats, Condition::Any)];
        let mut s = Scanner::<1, 8>::new(&rules, u64::MAX).unwrap();
        s.feed(b"SECRETXY").unwrap();
        let d = std::format!("{s:?}");
        assert!(!d.contains("carry"));
        assert!(d.contains("bytes_scanned: 8"));
    }
}
