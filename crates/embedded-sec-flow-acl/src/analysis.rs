//! Static analysis of a rule set.
//!
//! Shadowing, redundancy, correlation and generalization follow the
//! single-firewall definitions in E. Al-Shaer, H. Hamed, R. Boutaba, M. Hasan,
//! "Conflict Classification and Analysis of Distributed Firewall Policies",
//! IEEE JSAC 23(10), 2005, sections III-A and IV-A
//! (doi:10.1109/JSAC.2005.854119), written from the paper's text. The remaining
//! findings are this crate's own.

use core::fmt;

use crate::relation::Relation;
use crate::rule::Action;
use crate::ruleset::RuleSet;

/// How serious a [`Finding`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Often intentional; worth a look.
    Info,
    /// Probably not what the author wants, or needlessly complex.
    Warning,
    /// The policy does not do what one of its rules says.
    Error,
}

/// One result of [`RuleSet::analyze`]. Indices are zero-based rule positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// `rule` never decides a flow with known ports: the earlier rule `by`
    /// matches everything it matches and has the opposite action.
    Shadowed {
        /// The rule without effect.
        rule: usize,
        /// First earlier rule that covers it.
        by: usize,
    },
    /// `rule` can be removed without changing the action of any verdict: `by`
    /// covers it with the same action.
    Redundant {
        /// The removable rule.
        rule: usize,
        /// Covering rule, earlier or later than `rule`.
        by: usize,
    },
    /// `rule` and the earlier rule `with` have opposite actions and overlap
    /// without either containing the other: their order decides the overlap.
    Correlated {
        /// The later rule.
        rule: usize,
        /// The earlier rule.
        with: usize,
    },
    /// `rule` strictly contains the earlier rule `of`, which has the opposite
    /// action: `of` is an exception to `rule`.
    Generalizing {
        /// The later, wider rule.
        rule: usize,
        /// The earlier, narrower rule.
        of: usize,
    },
    /// An allow rule restricts neither the addresses nor the service (any
    /// protocol, or TCP/UDP with every destination port).
    OverlyBroadAllow {
        /// The rule.
        rule: usize,
    },
    /// Flows no rule matches are allowed.
    DefaultAllow,
    /// There are no rules; the default action applies to everything.
    EmptyRuleSet,
}

impl Finding {
    /// Stable identifier. Codes are never reused for a different meaning.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Shadowed { .. } => "FACL-001",
            Self::Redundant { .. } => "FACL-002",
            Self::Correlated { .. } => "FACL-003",
            Self::Generalizing { .. } => "FACL-004",
            Self::OverlyBroadAllow { .. } => "FACL-005",
            Self::DefaultAllow => "FACL-006",
            Self::EmptyRuleSet => "FACL-007",
        }
    }

    /// Severity assigned by this crate.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Shadowed { .. } => Severity::Error,
            Self::Redundant { .. }
            | Self::Correlated { .. }
            | Self::OverlyBroadAllow { .. }
            | Self::DefaultAllow
            | Self::EmptyRuleSet => Severity::Warning,
            Self::Generalizing { .. } => Severity::Info,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::Shadowed { rule, by } => {
                write!(f, "rule {rule} is shadowed by rule {by} with the opposite action")
            }
            Self::Redundant { rule, by } => {
                write!(f, "rule {rule} is redundant, rule {by} covers it with the same action")
            }
            Self::Correlated { rule, with } => write!(
                f,
                "rule {rule} partly overlaps rule {with} with the opposite action, order matters"
            ),
            Self::Generalizing { rule, of } => {
                write!(f, "rule {rule} generalizes rule {of}, which is an exception to it")
            }
            Self::OverlyBroadAllow { rule } => {
                write!(f, "rule {rule} allows any address and any service")
            }
            Self::DefaultAllow => f.write_str("flows that match no rule are allowed"),
            Self::EmptyRuleSet => f.write_str("the rule set has no rules"),
        }
    }
}

impl<const N: usize> RuleSet<N> {
    /// Reports findings to `sink` in a deterministic order: set-wide findings,
    /// then per rule in evaluation order, then rules made redundant by a later
    /// rule.
    ///
    /// A rule covered by an earlier one yields exactly one finding (`Shadowed`
    /// or `Redundant`, naming the first covering rule) and is not compared
    /// further; fix it and analyse again.
    ///
    /// The analysis is **pairwise**. A rule that is unreachable only because
    /// several earlier rules *together* cover it is not reported as shadowed or
    /// redundant, so an empty result does not prove that every rule is
    /// reachable.
    ///
    /// Uses O(len²) rule comparisons and `N` bytes of stack; meant for
    /// configuration time, not per packet.
    pub fn analyze<F: FnMut(Finding)>(&self, mut sink: F) {
        if self.is_empty() {
            sink(Finding::EmptyRuleSet);
        }
        if self.default_action() == Action::Allow {
            sink(Finding::DefaultAllow);
        }

        let mut covered = [false; N];
        for (y, later) in self.rules().enumerate() {
            let cover = self
                .rules()
                .enumerate()
                .take(y)
                .find(|(_, earlier)| earlier.covers(later));
            if let Some((x, earlier)) = cover {
                if let Some(flag) = covered.get_mut(y) {
                    *flag = true;
                }
                sink(if earlier.action() == later.action() {
                    Finding::Redundant { rule: y, by: x }
                } else {
                    Finding::Shadowed { rule: y, by: x }
                });
                continue;
            }
            if later.is_overly_broad_allow() {
                sink(Finding::OverlyBroadAllow { rule: y });
            }
            for (x, earlier) in self.rules().enumerate().take(y) {
                if covered.get(x) == Some(&true) || earlier.action() == later.action() {
                    continue;
                }
                match earlier.relation(later) {
                    Relation::Subset => sink(Finding::Generalizing { rule: y, of: x }),
                    Relation::Overlap => sink(Finding::Correlated { rule: y, with: x }),
                    // `Equal` and `Superset` would have made `later` covered.
                    Relation::Disjoint | Relation::Equal | Relation::Superset => {}
                }
            }
        }

        // A rule is also redundant if a later rule with the same action contains
        // it and nothing in between with the opposite action touches it. The
        // paper's intervening-rule condition does not mention a rule contained in
        // `earlier`; such a rule is shadowed now but would start to match if
        // `earlier` were removed, so any overlap blocks the finding here.
        for (x, earlier) in self.rules().enumerate() {
            if covered.get(x) == Some(&true) {
                continue;
            }
            for (y, later) in self.rules().enumerate().skip(x + 1) {
                let relation = earlier.relation(later);
                if earlier.action() != later.action() {
                    if relation.intersects() {
                        break;
                    }
                } else if relation == Relation::Subset {
                    sink(Finding::Redundant { rule: x, by: y });
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn codes_are_unique_and_lead_the_message() {
        let all = [
            Finding::Shadowed { rule: 1, by: 0 },
            Finding::Redundant { rule: 1, by: 0 },
            Finding::Correlated { rule: 1, with: 0 },
            Finding::Generalizing { rule: 1, of: 0 },
            Finding::OverlyBroadAllow { rule: 0 },
            Finding::DefaultAllow,
            Finding::EmptyRuleSet,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(a.to_string().starts_with(a.code()));
            for b in all.iter().skip(i + 1) {
                assert_ne!(a.code(), b.code());
            }
        }
        assert!(Severity::Info < Severity::Warning && Severity::Warning < Severity::Error);
    }
}
