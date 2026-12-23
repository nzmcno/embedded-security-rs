//! Fixed-capacity ordered rule sets and first-match evaluation.

use crate::flow::Flow;
use crate::parser::{self, ParseError};
use crate::rule::{Action, Rule, RuleMatch};
use crate::Error;

/// What a [`Verdict`] is based on. Indices are zero-based insertion positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Basis {
    /// The first matching rule.
    Rule(usize),
    /// An allow would have applied, but this earlier deny rule names a protocol
    /// or ports the flow does not show and may therefore match it. The verdict
    /// is [`Action::Deny`].
    PossibleDeny(usize),
    /// No rule matched; the default action applies.
    Default,
}

/// Outcome of [`RuleSet::evaluate`]. It is advice: this crate enforces nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct Verdict {
    action: Action,
    basis: Basis,
    certain: bool,
}

impl Verdict {
    /// The resulting action.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// Why this action was chosen.
    #[must_use]
    pub const fn basis(&self) -> Basis {
        self.basis
    }

    /// Index of the first matching rule; `None` if the verdict comes from the
    /// default action or from a rule that only *may* match.
    #[must_use]
    pub const fn matched_rule(&self) -> Option<usize> {
        match self.basis {
            Basis::Rule(index) => Some(index),
            Basis::PossibleDeny(_) | Basis::Default => None,
        }
    }

    /// `true` if the action would be the same whatever the unseen protocol or
    /// ports are. Always `true` for flows with known ports and for
    /// [`Action::Allow`]. `false` means a [`Action::Deny`] was chosen although
    /// an allow could not be excluded; it may be over-cautious.
    #[must_use]
    pub const fn is_certain(&self) -> bool {
        self.certain
    }
}

/// An ordered list of at most `N` rules and a default action.
///
/// Storage is inline, roughly 48 bytes per slot (estimate, not measured).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet<const N: usize> {
    /// The first `len` slots are `Some`, the rest `None`.
    slots: [Option<Rule>; N],
    len: usize,
    default_action: Action,
}

impl<const N: usize> RuleSet<N> {
    /// An empty rule set; `default_action` applies to flows no rule matches.
    #[must_use]
    pub const fn new(default_action: Action) -> Self {
        Self {
            slots: [None; N],
            len: 0,
            default_action,
        }
    }

    /// Parses the text format (see the crate documentation). Without a
    /// `default` statement the default action is [`Action::Deny`].
    ///
    /// # Errors
    ///
    /// [`ParseError`] with the line and column of the first problem, including
    /// more than `N` rules.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        parser::parse_rule_set(text)
    }

    /// Appends a rule with the lowest precedence so far.
    ///
    /// # Errors
    ///
    /// [`Error::CapacityExceeded`] if `N` rules are already stored; the set is
    /// unchanged.
    pub fn push(&mut self, rule: Rule) -> Result<(), Error> {
        let slot = self
            .slots
            .get_mut(self.len)
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(rule);
        self.len += 1;
        Ok(())
    }

    pub(crate) fn set_default_action(&mut self, action: Action) {
        self.default_action = action;
    }

    /// Action for flows no rule matches.
    #[must_use]
    pub const fn default_action(&self) -> Action {
        self.default_action
    }

    /// Number of rules.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if there are no rules.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The rule at `index`, if any.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Rule> {
        self.slots.get(index)?.as_ref()
    }

    /// Rules in evaluation order.
    pub fn rules(&self) -> impl Iterator<Item = &Rule> + '_ {
        self.slots.iter().take(self.len).flatten()
    }

    /// Evaluates one flow: the first matching rule decides, otherwise the
    /// default action applies. Deterministic, at most `N` rule tests.
    ///
    /// If the flow hides its ports or protocol, rules that name them are
    /// undetermined and never count as matching. An undetermined allow is
    /// skipped. An undetermined deny is remembered: if a later rule or the
    /// default would allow the flow, the verdict is `Deny` with
    /// [`Basis::PossibleDeny`].
    pub fn evaluate(&self, flow: &Flow) -> Verdict {
        let mut possible_deny = None;
        let mut possible_allow = false;
        let mut action = self.default_action;
        let mut basis = Basis::Default;
        for (index, rule) in self.rules().enumerate() {
            match (rule.match_flow(flow), rule.action()) {
                (RuleMatch::NoMatch, _) => {}
                (RuleMatch::Undetermined, Action::Allow) => possible_allow = true,
                (RuleMatch::Undetermined, Action::Deny) => {
                    possible_deny = possible_deny.or(Some(index));
                }
                (RuleMatch::Match, matched) => {
                    action = matched;
                    basis = Basis::Rule(index);
                    break;
                }
            }
        }
        match (action, possible_deny) {
            (Action::Allow, Some(index)) => Verdict {
                action: Action::Deny,
                basis: Basis::PossibleDeny(index),
                certain: false,
            },
            (Action::Allow, None) => Verdict {
                action,
                basis,
                certain: true,
            },
            (Action::Deny, _) => Verdict {
                action,
                basis,
                certain: !possible_allow,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(action: Action) -> Rule {
        Rule::builder(action).build().unwrap()
    }

    #[test]
    fn capacity_is_enforced() {
        let mut set: RuleSet<2> = RuleSet::new(Action::Deny);
        assert!(set.is_empty());
        assert_eq!(set.push(all(Action::Allow)), Ok(()));
        assert_eq!(set.push(all(Action::Deny)), Ok(()));
        assert_eq!(set.push(all(Action::Deny)), Err(Error::CapacityExceeded));
        assert_eq!(set.len(), 2);
        assert_eq!(set.rules().count(), 2);
        assert_eq!(set.get(0).map(Rule::action), Some(Action::Allow));
        assert_eq!(set.get(1).map(Rule::action), Some(Action::Deny));
        assert_eq!(set.get(2), None);
    }

    #[test]
    fn zero_capacity_is_usable() {
        let mut set: RuleSet<0> = RuleSet::new(Action::Deny);
        assert_eq!(set.push(all(Action::Allow)), Err(Error::CapacityExceeded));
        assert_eq!(set.rules().count(), 0);
        assert_eq!(set.get(0), None);
    }
}
