//! Budget enforcement over an [`AuthorizationScope`].

use core::fmt;

use crate::{AuthorizationScope, Decision, DenyReason, Operation, RateLimit, Target};

/// Usage charged so far for one operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Usage {
    /// Operations consumed (saturating).
    pub operations: u32,
    /// Declared bytes consumed (saturating).
    pub bytes: u64,
}

impl Usage {
    const ZERO: Self = Self {
        operations: 0,
        bytes: 0,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bucket {
    key: u64,
    op: Operation,
    tokens: u32,
    last_refill: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BucketPlan {
    NoRateLimit,
    Existing {
        slot: usize,
        tokens_after: u32,
        last_refill: u64,
    },
    New {
        slot: usize,
        key: u64,
        tokens_after: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plan {
    op: Operation,
    bucket: BucketPlan,
}

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Non-cryptographic FNV-1a 64 fingerprint of the canonical target, used only
/// as a rate-bucket key. A collision merges two targets into one bucket,
/// which makes limiting stricter, never looser.
fn fingerprint(target: &Target<'_>) -> u64 {
    match target.canonical() {
        Target::Ipv4(a) => fnv(fnv(FNV_OFFSET, &[1]), &a.octets()),
        Target::Ipv6(a) => fnv(fnv(FNV_OFFSET, &[2]), &a.octets()),
        Target::Mac(m) => fnv(fnv(FNV_OFFSET, &[3]), &m.octets()),
        Target::Ble(b) => {
            let kind = match b.kind {
                crate::BleAddrKind::Public => 0u8,
                crate::BleAddrKind::Random => 1u8,
            };
            fnv(fnv(FNV_OFFSET, &[4, kind]), &b.addr.octets())
        }
        Target::Bssid(m) => fnv(fnv(FNV_OFFSET, &[5]), &m.octets()),
        Target::Ssid(s) => fnv(fnv(FNV_OFFSET, &[6]), s.as_bytes()),
        Target::Dns(n) => {
            let mut h = fnv(FNV_OFFSET, &[7]);
            for &b in n.as_str().as_bytes() {
                h = fnv(h, &[b.to_ascii_lowercase()]);
            }
            h
        }
    }
}

/// Refills a bucket for `now`. Returns `(tokens, last_refill)`.
///
/// No refill when `now` is not after the last refill (including a clock that
/// went backwards: fail closed) or when `refill == 0`. Only whole periods
/// count; when the bucket becomes full, the refill time is reset to `now`.
fn refilled(bucket: &Bucket, rate: RateLimit, now: u64) -> (u32, u64) {
    if now <= bucket.last_refill || rate.refill() == 0 {
        return (bucket.tokens, bucket.last_refill);
    }
    let elapsed = now - bucket.last_refill;
    // period > 0 is guaranteed by RateLimit::new.
    let periods = elapsed / rate.period();
    if periods == 0 {
        return (bucket.tokens, bucket.last_refill);
    }
    let capacity = u64::from(rate.capacity());
    let tokens = u64::from(bucket.tokens)
        .saturating_add(periods.saturating_mul(u64::from(rate.refill())))
        .min(capacity);
    let tokens = u32::try_from(tokens).unwrap_or(rate.capacity());
    let last = if tokens >= rate.capacity() {
        now
    } else {
        // periods * period <= elapsed, so this stays <= now.
        bucket
            .last_refill
            .saturating_add(periods.saturating_mul(rate.period()))
    };
    (tokens, last)
}

/// Enforces an [`AuthorizationScope`] and its budgets.
///
/// `B` is the capacity of the per-(target, operation) rate-bucket table.
/// When it is full, a bucket that has refilled to capacity (equivalent to a
/// fresh one) is reused; otherwise new targets are denied with
/// [`DenyReason::RateTableFull`] (fail closed).
///
/// No interior mutability: [`ScopeEnforcer::check`] takes `&self` and never
/// changes state; [`ScopeEnforcer::consume`] takes `&mut self`, evaluates
/// every rule first and only then charges operations, bytes and a token.
///
/// RAM: ~`B * 32 + 6 * 16 + 80` bytes (estimate).
pub struct ScopeEnforcer<'a, const B: usize> {
    scope: AuthorizationScope<'a>,
    usage: [Usage; Operation::COUNT],
    buckets: [Option<Bucket>; B],
    denials: u32,
}

impl<'a, const B: usize> ScopeEnforcer<'a, B> {
    /// Starts enforcement with zero usage.
    #[must_use]
    pub const fn new(scope: AuthorizationScope<'a>) -> Self {
        Self {
            scope,
            usage: [Usage::ZERO; Operation::COUNT],
            buckets: [None; B],
            denials: 0,
        }
    }

    /// The scope being enforced.
    #[must_use]
    pub const fn scope(&self) -> &AuthorizationScope<'a> {
        &self.scope
    }

    /// Would an operation with no declared bytes be allowed now? Does not
    /// change any state.
    pub fn check(&self, target: &Target<'_>, op: Operation, now: u64) -> Decision {
        self.check_with_bytes(target, op, now, 0)
    }

    /// Would an operation declaring `bytes` be allowed now? Does not change
    /// any state.
    pub fn check_with_bytes(&self, target: &Target<'_>, op: Operation, now: u64, bytes: u64) -> Decision {
        match self.plan(target, op, now, bytes) {
            Ok(_) => Decision::Allowed,
            Err(reason) => Decision::Denied(reason),
        }
    }

    /// Decides and, if allowed, charges one operation, `bytes` declared bytes
    /// and one rate token. A denial changes nothing except the denial counter.
    pub fn consume(&mut self, target: &Target<'_>, op: Operation, now: u64, bytes: u64) -> Decision {
        match self.plan(target, op, now, bytes) {
            Ok(plan) => {
                self.apply(plan, now, bytes);
                Decision::Allowed
            }
            Err(reason) => {
                self.denials = self.denials.saturating_add(1);
                Decision::Denied(reason)
            }
        }
    }

    /// Usage charged so far for `op`.
    #[must_use]
    pub fn usage(&self, op: Operation) -> Usage {
        self.usage.get(op.index()).copied().unwrap_or_default()
    }

    /// Remaining operations for `op` (`None` if `op` is not granted).
    #[must_use]
    pub fn remaining_operations(&self, op: Operation) -> Option<u32> {
        let budget = self.scope.budget(op)?;
        Some(budget.max_operations().saturating_sub(self.usage(op).operations))
    }

    /// Number of denials returned by [`ScopeEnforcer::consume`] (saturating).
    #[must_use]
    pub const fn denials(&self) -> u32 {
        self.denials
    }

    /// Number of occupied rate-bucket slots.
    #[must_use]
    pub fn rate_buckets_in_use(&self) -> usize {
        self.buckets.iter().filter(|b| b.is_some()).count()
    }

    fn plan(&self, target: &Target<'_>, op: Operation, now: u64, bytes: u64) -> Result<Plan, DenyReason> {
        let budget = self.scope.evaluate(target, op, now)?;
        let usage = self.usage(op);
        if usage.operations >= budget.max_operations() {
            return Err(DenyReason::OperationBudgetExhausted);
        }
        let total = usage
            .bytes
            .checked_add(bytes)
            .ok_or(DenyReason::ByteBudgetExhausted)?;
        if total > budget.max_bytes() {
            return Err(DenyReason::ByteBudgetExhausted);
        }
        let bucket = match budget.rate() {
            None => BucketPlan::NoRateLimit,
            Some(rate) => self.plan_bucket(fingerprint(target), op, rate, now)?,
        };
        Ok(Plan { op, bucket })
    }

    fn plan_bucket(&self, key: u64, op: Operation, rate: RateLimit, now: u64) -> Result<BucketPlan, DenyReason> {
        for (slot, entry) in self.buckets.iter().enumerate() {
            if let Some(b) = entry {
                if b.key == key && b.op == op {
                    let (tokens, last_refill) = refilled(b, rate, now);
                    let Some(tokens_after) = tokens.checked_sub(1) else {
                        return Err(DenyReason::RateLimited);
                    };
                    return Ok(BucketPlan::Existing {
                        slot,
                        tokens_after,
                        last_refill,
                    });
                }
            }
        }
        // New bucket starts full; capacity >= 1 by RateLimit::new.
        let tokens_after = rate.capacity().saturating_sub(1);
        if let Some(slot) = self.buckets.iter().position(Option::is_none) {
            return Ok(BucketPlan::New {
                slot,
                key,
                tokens_after,
            });
        }
        // Reuse a bucket that is back at full capacity: it carries no state.
        for (slot, entry) in self.buckets.iter().enumerate() {
            if let Some(b) = entry {
                let reclaimable = match self.scope.budget(b.op).and_then(|bud| bud.rate()) {
                    Some(r) => refilled(b, r, now).0 >= r.capacity(),
                    None => true,
                };
                if reclaimable {
                    return Ok(BucketPlan::New {
                        slot,
                        key,
                        tokens_after,
                    });
                }
            }
        }
        Err(DenyReason::RateTableFull)
    }

    fn apply(&mut self, plan: Plan, now: u64, bytes: u64) {
        if let Some(u) = self.usage.get_mut(plan.op.index()) {
            u.operations = u.operations.saturating_add(1);
            u.bytes = u.bytes.saturating_add(bytes);
        }
        match plan.bucket {
            BucketPlan::NoRateLimit => {}
            BucketPlan::Existing {
                slot,
                tokens_after,
                last_refill,
            } => {
                if let Some(Some(b)) = self.buckets.get_mut(slot) {
                    b.tokens = tokens_after;
                    b.last_refill = last_refill;
                }
            }
            BucketPlan::New {
                slot,
                key,
                tokens_after,
            } => {
                if let Some(entry) = self.buckets.get_mut(slot) {
                    *entry = Some(Bucket {
                        key,
                        op: plan.op,
                        tokens: tokens_after,
                        last_refill: now,
                    });
                }
            }
        }
    }
}

impl<const B: usize> fmt::Debug for ScopeEnforcer<'_, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeEnforcer")
            .field("engagement", &self.scope.engagement())
            .field("usage", &self.usage)
            .field("rate_buckets_in_use", &self.rate_buckets_in_use())
            .field("rate_bucket_capacity", &B)
            .field("denials", &self.denials)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv_known_answers() {
        // FNV-1a 64 published test vectors (Fowler/Noll/Vo reference):
        // "" -> offset basis, "a" -> 0xaf63dc4c8601ec8c.
        assert_eq!(fnv(FNV_OFFSET, b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv(FNV_OFFSET, b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn dns_fingerprint_is_case_insensitive() {
        let a = Target::Dns(crate::DnsName::new("Host.Example.TEST").unwrap());
        let b = Target::Dns(crate::DnsName::new("host.example.test.").unwrap());
        assert_eq!(fingerprint(&a), fingerprint(&b));
        let c = Target::Dns(crate::DnsName::new("host2.example.test").unwrap());
        assert_ne!(fingerprint(&a), fingerprint(&c));
    }

    #[test]
    fn refill_math() {
        let rate = RateLimit::new(3, 1, 10).unwrap();
        let b = Bucket {
            key: 0,
            op: Operation::ActiveQuery,
            tokens: 0,
            last_refill: 100,
        };
        assert_eq!(refilled(&b, rate, 100), (0, 100));
        assert_eq!(refilled(&b, rate, 109), (0, 100));
        assert_eq!(refilled(&b, rate, 110), (1, 110));
        assert_eq!(refilled(&b, rate, 125), (2, 120));
        // Full: refill time resets to now.
        assert_eq!(refilled(&b, rate, 1_000), (3, 1_000));
        // Clock went backwards: no refill.
        assert_eq!(refilled(&b, rate, 50), (0, 100));
        // Huge elapsed time saturates instead of overflowing.
        assert_eq!(refilled(&b, rate, u64::MAX), (3, u64::MAX));
        let no_refill = RateLimit::new(3, 0, 10).unwrap();
        assert_eq!(refilled(&b, no_refill, 1_000), (0, 100));
    }
}
