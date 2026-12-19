//! The immutable authorization scope and its static checks.

use core::fmt;

use crate::{Operation, ScopeError, Target, TargetRule};

/// Maximum engagement id length in bytes.
pub const MAX_ENGAGEMENT_ID_LEN: usize = 64;

/// Inclusive validity window in caller-defined time units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValidityWindow {
    not_before: u64,
    not_after: u64,
}

impl ValidityWindow {
    /// Creates a window valid for `not_before <= now <= not_after`.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidWindow`] if `not_before > not_after`.
    pub const fn new(not_before: u64, not_after: u64) -> Result<Self, ScopeError> {
        if not_before > not_after {
            return Err(ScopeError::InvalidWindow);
        }
        Ok(Self {
            not_before,
            not_after,
        })
    }

    /// Start (inclusive).
    #[must_use]
    pub const fn not_before(&self) -> u64 {
        self.not_before
    }

    /// End (inclusive).
    #[must_use]
    pub const fn not_after(&self) -> u64 {
        self.not_after
    }

    /// `true` if `now` is inside the window.
    #[must_use]
    pub const fn contains(&self, now: u64) -> bool {
        now >= self.not_before && now <= self.not_after
    }
}

/// Token bucket parameters: up to `capacity` operations in a burst, `refill`
/// tokens added per whole elapsed `period` (caller time units).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RateLimit {
    capacity: u32,
    refill: u32,
    period: u64,
}

impl RateLimit {
    /// Creates a rate limit. `refill == 0` means the bucket never refills
    /// (a hard per-target cap of `capacity`).
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidRateLimit`] for `capacity == 0` (use
    /// `max_operations = 0` to forbid) or `period == 0`.
    pub const fn new(capacity: u32, refill: u32, period: u64) -> Result<Self, ScopeError> {
        if capacity == 0 || period == 0 {
            return Err(ScopeError::InvalidRateLimit);
        }
        Ok(Self {
            capacity,
            refill,
            period,
        })
    }

    /// Burst capacity.
    #[must_use]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Tokens added per period.
    #[must_use]
    pub const fn refill(&self) -> u32 {
        self.refill
    }

    /// Refill period (caller time units, > 0).
    #[must_use]
    pub const fn period(&self) -> u64 {
        self.period
    }
}

/// Grant and budget for one operation kind. An operation without a budget
/// entry is never allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationBudget {
    op: Operation,
    max_operations: u32,
    max_bytes: u64,
    rate: Option<RateLimit>,
}

impl OperationBudget {
    /// Grants `op` up to `max_operations` times and `max_bytes` declared
    /// bytes in total (use `u64::MAX` for no byte limit), without a rate
    /// limit.
    #[must_use]
    pub const fn new(op: Operation, max_operations: u32, max_bytes: u64) -> Self {
        Self {
            op,
            max_operations,
            max_bytes,
            rate: None,
        }
    }

    /// Adds a per-target token bucket.
    #[must_use]
    pub const fn with_rate(mut self, rate: RateLimit) -> Self {
        self.rate = Some(rate);
        self
    }

    /// The operation.
    #[must_use]
    pub const fn op(&self) -> Operation {
        self.op
    }

    /// Total operation budget.
    #[must_use]
    pub const fn max_operations(&self) -> u32 {
        self.max_operations
    }

    /// Total declared-byte budget.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Per-target rate limit.
    #[must_use]
    pub const fn rate(&self) -> Option<RateLimit> {
        self.rate
    }
}

/// Why a request was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum DenyReason {
    /// `now` is before the validity window.
    NotYetValid,
    /// `now` is after the validity window.
    Expired,
    /// A deny rule matched (deny wins over allow).
    ExplicitlyDenied,
    /// No allow rule matches the target.
    NotInScope,
    /// The target is in scope but the operation is not granted for it, or
    /// the operation has no budget entry.
    OperationNotAllowed,
    /// The total operation budget is used up.
    OperationBudgetExhausted,
    /// The declared bytes would exceed the byte budget.
    ByteBudgetExhausted,
    /// The per-target token bucket is empty.
    RateLimited,
    /// No free rate-bucket slot for a new target (fail closed).
    RateTableFull,
}

impl DenyReason {
    /// Stable snake_case name for audit records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::ExplicitlyDenied => "explicitly_denied",
            Self::NotInScope => "not_in_scope",
            Self::OperationNotAllowed => "operation_not_allowed",
            Self::OperationBudgetExhausted => "operation_budget_exhausted",
            Self::ByteBudgetExhausted => "byte_budget_exhausted",
            Self::RateLimited => "rate_limited",
            Self::RateTableFull => "rate_table_full",
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of a scope check.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// The operation may proceed.
    Allowed,
    /// The operation must not proceed.
    Denied(DenyReason),
}

impl Decision {
    /// `true` for [`Decision::Allowed`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// The deny reason, if denied.
    #[must_use]
    pub const fn deny_reason(&self) -> Option<DenyReason> {
        match self {
            Self::Allowed => None,
            Self::Denied(r) => Some(*r),
        }
    }
}

/// Immutable, caller-supplied authorization scope for one engagement.
///
/// Rules and budgets are borrowed (typically `'static` data or a stack
/// array). The decision procedure is default deny; see
/// [`AuthorizationScope::evaluate`].
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationScope<'a> {
    engagement: &'a str,
    window: ValidityWindow,
    allow: &'a [TargetRule<'a>],
    deny: &'a [TargetRule<'a>],
    budgets: &'a [OperationBudget],
}

impl<'a> AuthorizationScope<'a> {
    /// Builds and validates a scope.
    ///
    /// # Errors
    ///
    /// [`ScopeError::InvalidEngagementId`] (empty, longer than
    /// [`MAX_ENGAGEMENT_ID_LEN`], or not printable ASCII without spaces),
    /// [`ScopeError::DuplicateBudget`] (two budgets for one operation).
    pub fn new(
        engagement: &'a str,
        window: ValidityWindow,
        allow: &'a [TargetRule<'a>],
        deny: &'a [TargetRule<'a>],
        budgets: &'a [OperationBudget],
    ) -> Result<Self, ScopeError> {
        let id = engagement.as_bytes();
        if id.is_empty()
            || id.len() > MAX_ENGAGEMENT_ID_LEN
            || !id.iter().all(u8::is_ascii_graphic)
        {
            return Err(ScopeError::InvalidEngagementId);
        }
        let mut seen = [false; Operation::COUNT];
        for b in budgets {
            let slot = seen
                .get_mut(b.op().index())
                .ok_or(ScopeError::DuplicateBudget)?;
            if *slot {
                return Err(ScopeError::DuplicateBudget);
            }
            *slot = true;
        }
        Ok(Self {
            engagement,
            window,
            allow,
            deny,
            budgets,
        })
    }

    /// Engagement id.
    #[must_use]
    pub const fn engagement(&self) -> &'a str {
        self.engagement
    }

    /// Validity window.
    #[must_use]
    pub const fn window(&self) -> ValidityWindow {
        self.window
    }

    /// Allow rules.
    #[must_use]
    pub const fn allow_rules(&self) -> &'a [TargetRule<'a>] {
        self.allow
    }

    /// Deny rules.
    #[must_use]
    pub const fn deny_rules(&self) -> &'a [TargetRule<'a>] {
        self.deny
    }

    /// The budget entry for `op`, if granted.
    #[must_use]
    pub fn budget(&self, op: Operation) -> Option<&'a OperationBudget> {
        self.budgets.iter().find(|b| b.op() == op)
    }

    /// Static part of the decision (no budgets consumed or checked):
    ///
    /// 1. window (`NotYetValid` / `Expired`),
    /// 2. any matching deny rule covering `op` (`ExplicitlyDenied`),
    /// 3. any matching allow rule (`NotInScope`),
    /// 4. a matching allow rule covering `op` (`OperationNotAllowed`),
    /// 5. a budget entry for `op` (`OperationNotAllowed`).
    ///
    /// Returns the operation's budget entry on success.
    ///
    /// # Errors
    ///
    /// The first failing step's [`DenyReason`].
    pub fn evaluate(
        &self,
        target: &Target<'_>,
        op: Operation,
        now: u64,
    ) -> Result<&'a OperationBudget, DenyReason> {
        if now < self.window.not_before() {
            return Err(DenyReason::NotYetValid);
        }
        if now > self.window.not_after() {
            return Err(DenyReason::Expired);
        }
        if self.deny.iter().any(|r| r.applies(target, op)) {
            return Err(DenyReason::ExplicitlyDenied);
        }
        let mut in_scope = false;
        let mut granted = false;
        for rule in self.allow {
            if rule.matcher.matches(target) {
                in_scope = true;
                if rule.ops.contains(op) {
                    granted = true;
                    break;
                }
            }
        }
        if !in_scope {
            return Err(DenyReason::NotInScope);
        }
        if !granted {
            return Err(DenyReason::OperationNotAllowed);
        }
        self.budget(op).ok_or(DenyReason::OperationNotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ipv4Cidr, Matcher, OperationSet};
    use core::net::Ipv4Addr;

    #[test]
    fn window_bounds() {
        assert_eq!(ValidityWindow::new(10, 9), Err(ScopeError::InvalidWindow));
        let w = ValidityWindow::new(100, 200).unwrap();
        assert!(!w.contains(99));
        assert!(w.contains(100));
        assert!(w.contains(200));
        assert!(!w.contains(201));
        let point = ValidityWindow::new(5, 5).unwrap();
        assert!(point.contains(5));
        assert!(!point.contains(4) && !point.contains(6));
        let all = ValidityWindow::new(0, u64::MAX).unwrap();
        assert!(all.contains(0) && all.contains(u64::MAX));
    }

    #[test]
    fn rate_limit_validation() {
        assert_eq!(RateLimit::new(0, 1, 1), Err(ScopeError::InvalidRateLimit));
        assert_eq!(RateLimit::new(1, 1, 0), Err(ScopeError::InvalidRateLimit));
        assert!(RateLimit::new(1, 0, 1).is_ok());
    }

    #[test]
    fn engagement_id_and_duplicates() {
        let w = ValidityWindow::new(0, 10).unwrap();
        assert_eq!(
            AuthorizationScope::new("", w, &[], &[], &[]).map(|_| ()),
            Err(ScopeError::InvalidEngagementId)
        );
        assert_eq!(
            AuthorizationScope::new("ENG 1", w, &[], &[], &[]).map(|_| ()),
            Err(ScopeError::InvalidEngagementId)
        );
        let long = "E".repeat(MAX_ENGAGEMENT_ID_LEN + 1);
        assert_eq!(
            AuthorizationScope::new(&long, w, &[], &[], &[]).map(|_| ()),
            Err(ScopeError::InvalidEngagementId)
        );
        let max = "E".repeat(MAX_ENGAGEMENT_ID_LEN);
        assert!(AuthorizationScope::new(&max, w, &[], &[], &[]).is_ok());
        let dup = [
            OperationBudget::new(Operation::ActiveQuery, 1, 1),
            OperationBudget::new(Operation::ActiveQuery, 2, 2),
        ];
        assert_eq!(
            AuthorizationScope::new("ENG-1", w, &[], &[], &dup).map(|_| ()),
            Err(ScopeError::DuplicateBudget)
        );
    }

    #[test]
    fn evaluate_order() {
        let net = Ipv4Cidr::parse("192.0.2.0/24").unwrap();
        let allow = [TargetRule::new(
            Matcher::Ipv4(net),
            OperationSet::of(Operation::PassiveObserve).with(Operation::ActiveQuery),
        )];
        let deny = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::host(Ipv4Addr::new(
            192, 0, 2, 13,
        ))))];
        let budgets = [OperationBudget::new(Operation::PassiveObserve, 10, u64::MAX)];
        let w = ValidityWindow::new(100, 200).unwrap();
        let scope = AuthorizationScope::new("ENG-1", w, &allow, &deny, &budgets).unwrap();

        let ok = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(scope.evaluate(&ok, Operation::PassiveObserve, 150).is_ok());
        assert_eq!(
            scope.evaluate(&ok, Operation::PassiveObserve, 99).map(|_| ()),
            Err(DenyReason::NotYetValid)
        );
        assert_eq!(
            scope.evaluate(&ok, Operation::PassiveObserve, 201).map(|_| ()),
            Err(DenyReason::Expired)
        );
        let denied = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 13));
        assert_eq!(
            scope.evaluate(&denied, Operation::PassiveObserve, 150).map(|_| ()),
            Err(DenyReason::ExplicitlyDenied)
        );
        let outside = Target::Ipv4(Ipv4Addr::new(198, 51, 100, 1));
        assert_eq!(
            scope.evaluate(&outside, Operation::PassiveObserve, 150).map(|_| ()),
            Err(DenyReason::NotInScope)
        );
        // In scope but the rule does not cover ServiceProbe.
        assert_eq!(
            scope.evaluate(&ok, Operation::ServiceProbe, 150).map(|_| ()),
            Err(DenyReason::OperationNotAllowed)
        );
        // Covered by the rule but no budget entry.
        assert_eq!(
            scope.evaluate(&ok, Operation::ActiveQuery, 150).map(|_| ()),
            Err(DenyReason::OperationNotAllowed)
        );
    }

    #[test]
    fn empty_scope_denies_everything() {
        let w = ValidityWindow::new(0, u64::MAX).unwrap();
        let scope = AuthorizationScope::new("ENG-0", w, &[], &[], &[]).unwrap();
        let t = Target::Ipv4(Ipv4Addr::new(192, 0, 2, 1));
        for op in Operation::ALL {
            assert_eq!(
                scope.evaluate(&t, op, 0).map(|_| ()),
                Err(DenyReason::NotInScope)
            );
        }
    }

    #[test]
    fn decision_helpers() {
        assert!(Decision::Allowed.is_allowed());
        assert_eq!(Decision::Allowed.deny_reason(), None);
        let d = Decision::Denied(DenyReason::RateLimited);
        assert!(!d.is_allowed());
        assert_eq!(d.deny_reason(), Some(DenyReason::RateLimited));
        assert_eq!(DenyReason::NotInScope.as_str(), "not_in_scope");
    }
}
