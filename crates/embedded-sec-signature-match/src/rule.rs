//! Rules: an id, borrowed patterns and a condition.

use crate::Pattern;

/// How many of a rule's patterns must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Condition {
    /// Every pattern must match.
    All,
    /// At least one pattern must match.
    Any,
    /// At least `n` patterns must match (`1 <= n <= pattern count`).
    AtLeast(u16),
}

/// A caller-supplied rule. Typically `static` data:
///
/// ```rust
/// use embedded_sec_signature_match::{Condition, Pattern, PatternByte, Rule};
/// static HDR: [PatternByte; 2] = [PatternByte::exact(0xE9), PatternByte::ANY];
/// static PATS: [Pattern<'static>; 1] = [Pattern::new(&HDR).at(0)];
/// static RULES: [Rule<'static>; 1] = [Rule::new(1, &PATS, Condition::All)];
/// assert_eq!(RULES[0].id(), 1);
/// ```
///
/// Validation (non-empty, condition range, pattern lengths, offset ranges)
/// happens in [`Scanner::new`](crate::Scanner::new).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rule<'r> {
    id: u32,
    patterns: &'r [Pattern<'r>],
    condition: Condition,
}

impl<'r> Rule<'r> {
    /// Creates a rule.
    #[must_use]
    pub const fn new(id: u32, patterns: &'r [Pattern<'r>], condition: Condition) -> Self {
        Self {
            id,
            patterns,
            condition,
        }
    }

    /// Caller-defined rule id.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Patterns in caller order.
    #[must_use]
    pub const fn patterns(&self) -> &'r [Pattern<'r>] {
        self.patterns
    }

    /// Condition.
    #[must_use]
    pub const fn condition(&self) -> Condition {
        self.condition
    }

    /// Returns `true` if `matched` of this rule's patterns satisfy the
    /// condition.
    #[must_use]
    pub fn is_satisfied_by(&self, matched: usize) -> bool {
        match self.condition {
            Condition::All => matched >= self.patterns.len(),
            Condition::Any => matched >= 1,
            Condition::AtLeast(n) => matched >= usize::from(n),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PatternByte;

    static B: [PatternByte; 1] = [PatternByte::exact(1)];
    static P: [Pattern<'static>; 3] = [Pattern::new(&B), Pattern::new(&B), Pattern::new(&B)];

    #[test]
    fn conditions() {
        let all = Rule::new(1, &P, Condition::All);
        assert!(!all.is_satisfied_by(2));
        assert!(all.is_satisfied_by(3));
        let any = Rule::new(2, &P, Condition::Any);
        assert!(!any.is_satisfied_by(0));
        assert!(any.is_satisfied_by(1));
        let two = Rule::new(3, &P, Condition::AtLeast(2));
        assert!(!two.is_satisfied_by(1));
        assert!(two.is_satisfied_by(2));
    }
}
