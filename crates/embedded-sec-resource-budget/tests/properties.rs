//! Property tests for the accounting invariants.

use embedded_sec_resource_budget::{Budget, Counter, Gauge, Resource, TokenBucket, WorkMeter};
use proptest::prelude::*;

proptest! {
    #[test]
    fn budget_used_never_exceeds_limit(limit in any::<u64>(), ops in proptest::collection::vec((any::<bool>(), any::<u64>()), 0..64)) {
        let mut b = Budget::new(Resource::Bytes, limit);
        for (consume, amount) in ops {
            let before = b.used();
            if consume {
                match b.try_consume(amount) {
                    Ok(()) => prop_assert_eq!(b.used(), before + amount),
                    Err(e) => {
                        prop_assert_eq!(b.used(), before);
                        prop_assert!(e.requested > e.available);
                    }
                }
            } else {
                b.release(amount);
            }
            prop_assert!(b.used() <= b.limit());
            prop_assert!(b.peak_used() >= b.used());
        }
    }

    #[test]
    fn sub_budget_charges_parent_exactly(parent_limit in 0u64..1_000, child_limit in 0u64..1_000, amounts in proptest::collection::vec(0u64..200, 0..32)) {
        let mut parent = Budget::new(Resource::Operations, parent_limit);
        let child_used;
        {
            let mut child = parent.sub_budget(child_limit);
            for a in amounts {
                let _ = child.try_consume(a);
                prop_assert!(child.used() <= child_limit);
            }
            child_used = child.used();
        }
        prop_assert_eq!(parent.used(), child_used);
        prop_assert!(parent.used() <= parent_limit);
    }

    #[test]
    fn meter_conserves_fuel(fuel in any::<u32>(), steps in proptest::collection::vec(any::<u32>(), 0..32)) {
        let mut m = WorkMeter::new(fuel);
        for s in steps {
            let _ = m.steps(s);
            prop_assert_eq!(u64::from(m.spent()) + u64::from(m.remaining()), u64::from(fuel));
        }
    }

    #[test]
    fn token_bucket_never_exceeds_capacity(
        capacity in 1u32..100,
        interval in 1u32..10_000,
        events in proptest::collection::vec((any::<u64>(), 0u32..120), 0..64),
    ) {
        let mut b = TokenBucket::new(capacity, interval, 0).unwrap();
        for (now, want) in events {
            let _ = b.try_acquire(now, want);
            prop_assert!(b.available(now) <= capacity);
        }
    }

    #[test]
    fn counters_saturate(adds in proptest::collection::vec(any::<u64>(), 0..16)) {
        let mut c = Counter::new();
        let mut g = Gauge::new();
        let mut expected: u64 = 0;
        for a in adds {
            c.add(a);
            g.increase(a);
            expected = expected.saturating_add(a);
            prop_assert_eq!(c.get(), expected);
            prop_assert_eq!(g.peak(), expected);
        }
    }
}
