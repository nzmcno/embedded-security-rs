//! Delays, lockouts, successes, buckets, recovery, reboots and clocks.

use embedded_sec_auth_throttle::{
    Delays, Limits, LockReason, Now, Permit, Policy, Recovery, Refusal, Scope, StalePermit,
    StoredState, Throttle,
};

/// Three free attempts, then 1, 2, 4, 8, 8, ... seconds.
fn policy(lockout_after: Option<u32>) -> Policy {
    let delays = Delays::Doubling { first_ms: 1_000, longest_ms: 8_000 };
    Policy::new(3, delays, lockout_after).unwrap()
}

/// A global policy that stays out of the way: 100 free attempts.
fn loose() -> Policy {
    let delays = Delays::Doubling { first_ms: 1_000, longest_ms: 1_000 };
    Policy::new(100, delays, None).unwrap()
}

fn fresh<const B: usize>(limits: Limits) -> Throttle<B> {
    Throttle::recover(limits, Recovery::FirstBoot, Now::uptime(0))
}

fn begin<const B: usize>(throttle: &mut Throttle<B>, bucket: usize, now: Now) -> Permit {
    throttle.begin(bucket, now).expect("attempt should be allowed").confirm_persisted()
}

fn fail_times<const B: usize>(throttle: &mut Throttle<B>, bucket: usize, now: Now, times: u32) {
    for _ in 0..times {
        begin(throttle, bucket, now).fail();
    }
}

fn succeed<const B: usize>(throttle: &mut Throttle<B>, permit: Permit) {
    throttle.record_success(permit).expect("permit is current").confirm_persisted();
}

/// The state as it would be read back after a power cycle.
fn reboot<const B: usize>(throttle: &Throttle<B>, limits: Limits, now: Now) -> Throttle<B> {
    let state = StoredState::decode(throttle.record().as_bytes()).unwrap();
    Throttle::restore(limits, state, now)
}

fn wait(remaining_ms: u64, scope: Scope) -> Result<(), Refusal> {
    Err(Refusal::Wait { remaining_ms, scope })
}

#[test]
fn delays_grow_and_end_exactly() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    fail_times(&mut throttle, 0, Now::uptime(100), 3);
    let mut now = 100;
    for delay in [1_000, 2_000, 4_000, 8_000, 8_000] {
        assert_eq!(throttle.check(0, Now::uptime(now)), wait(delay, Scope::Bucket));
        assert_eq!(throttle.check(0, Now::uptime(now + delay - 1)), wait(1, Scope::Bucket));
        now += delay;
        assert_eq!(throttle.check(0, Now::uptime(now)), Ok(()));
        begin(&mut throttle, 0, Now::uptime(now)).fail();
    }
    assert_eq!(throttle.failures(0), Some(8));
    assert_eq!(throttle.total_failures(), 8);
}

#[test]
fn a_refusal_changes_no_persistent_state() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(Some(4)), loose()));
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    let before = throttle.record();
    for uptime in [0, 1, 500, 999] {
        assert!(throttle.begin(0, Now::uptime(uptime)).is_err());
        assert!(throttle.begin(1, Now::uptime(uptime)).is_err());
    }
    assert_eq!(throttle.record(), before);

    begin(&mut throttle, 0, Now::uptime(1_000)).fail();
    let locked = throttle.record();
    assert!(throttle.begin(0, Now::uptime(u64::MAX)).is_err());
    assert_eq!(throttle.record(), locked);
}

#[test]
fn a_success_clears_the_bucket() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    let permit = begin(&mut throttle, 0, Now::uptime(1_000));
    assert_eq!(throttle.failures(0), Some(4));
    succeed(&mut throttle, permit);
    assert_eq!(throttle.failures(0), Some(0));
    // Only the successful attempt is taken back from the total.
    assert_eq!(throttle.total_failures(), 3);
    fail_times(&mut throttle, 0, Now::uptime(1_000), 3);
    assert_eq!(throttle.check(0, Now::uptime(1_000)), wait(1_000, Scope::Bucket));
}

#[test]
fn lockout_needs_an_administrative_reset() {
    let limits = Limits::new(policy(Some(4)), loose());
    let mut throttle: Throttle<2> = fresh(limits);
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    begin(&mut throttle, 0, Now::uptime(1_000)).fail();

    let locked = Err(Refusal::Locked(LockReason::BucketLimit));
    assert_eq!(throttle.check(0, Now::uptime(u64::MAX)), locked);
    assert_eq!(throttle.check(1, Now::uptime(1_000)), Ok(()));
    let mut throttle = reboot(&throttle, limits, Now::uptime(0));
    assert_eq!(throttle.check(0, Now::uptime(u64::MAX)), locked);

    throttle.administrative_reset().confirm_persisted();
    assert_eq!(throttle.failures(0), Some(0));
    assert_eq!(throttle.total_failures(), 0);
    let mut throttle = reboot(&throttle, limits, Now::uptime(0));
    assert_eq!(throttle.check(0, Now::uptime(0)), Ok(()));
}

#[test]
fn the_last_allowed_attempt_may_succeed() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(Some(4)), loose()));
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    let permit = begin(&mut throttle, 0, Now::uptime(1_000));
    assert_eq!(
        throttle.check(0, Now::uptime(9_000)),
        Err(Refusal::Locked(LockReason::BucketLimit))
    );
    succeed(&mut throttle, permit);
    assert_eq!(throttle.check(0, Now::uptime(1_000)), Ok(()));
}

#[test]
fn the_total_limit_ignores_successes() {
    let limits = Limits::new(policy(None), loose()).with_total_limit(5).unwrap();
    let mut throttle: Throttle<1> = fresh(limits);
    for _ in 0..2 {
        fail_times(&mut throttle, 0, Now::uptime(0), 2);
        let permit = begin(&mut throttle, 0, Now::uptime(0));
        succeed(&mut throttle, permit);
    }
    assert_eq!((throttle.failures(0), throttle.total_failures()), (Some(0), 4));

    // The fifth attempt may take place and lifts the limit if it succeeds.
    let permit = begin(&mut throttle, 0, Now::uptime(0));
    let locked = Err(Refusal::Locked(LockReason::TotalLimit));
    assert_eq!(throttle.check(0, Now::uptime(0)), locked);
    succeed(&mut throttle, permit);
    assert_eq!(throttle.check(0, Now::uptime(0)), Ok(()));

    begin(&mut throttle, 0, Now::uptime(0)).fail();
    assert_eq!(throttle.check(0, Now::uptime(u64::MAX)), locked);
}

#[test]
fn unknown_buckets_are_refused() {
    let mut throttle: Throttle<2> = fresh(Limits::default());
    assert_eq!(throttle.check(2, Now::uptime(0)), Err(Refusal::UnknownBucket));
    assert_eq!(
        throttle.begin(usize::MAX, Now::uptime(0)).unwrap_err(),
        Refusal::UnknownBucket
    );
    assert_eq!(throttle.failures(2), None);
    assert_eq!(throttle.total_failures(), 0);
}

// Permits.

#[test]
fn a_dropped_or_leaked_permit_counts_as_failure() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    drop(begin(&mut throttle, 0, Now::uptime(0)));
    core::mem::forget(begin(&mut throttle, 0, Now::uptime(0)));
    assert_eq!(throttle.failures(0), Some(2));
}

#[test]
fn a_success_keeps_attempts_that_began_later() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    let first = begin(&mut throttle, 0, Now::uptime(0));
    let second = begin(&mut throttle, 0, Now::uptime(0));
    let third = begin(&mut throttle, 0, Now::uptime(0));

    succeed(&mut throttle, second);
    assert_eq!((throttle.failures(0), throttle.total_failures()), (Some(1), 2));
    // The first attempt lies before a success already; the third stays.
    succeed(&mut throttle, first);
    assert_eq!((throttle.failures(0), throttle.total_failures()), (Some(1), 1));
    third.fail();
    assert_eq!((throttle.failures(0), throttle.total_failures()), (Some(1), 1));
}

#[test]
fn a_permit_from_before_a_reset_is_stale() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    let old = begin(&mut throttle, 0, Now::uptime(0));
    throttle.administrative_reset().confirm_persisted();
    begin(&mut throttle, 0, Now::uptime(0)).fail();
    let before = throttle.record();
    assert_eq!(throttle.record_success(old).unwrap_err(), StalePermit);
    assert_eq!(throttle.record(), before);
    assert_eq!((throttle.failures(0), throttle.total_failures()), (Some(1), 1));
}

// Buckets and the global policy.

#[test]
fn buckets_are_independent_below_the_global_limit() {
    let mut throttle: Throttle<3> = fresh(Limits::new(policy(None), loose()));
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    fail_times(&mut throttle, 2, Now::uptime(0), 1);
    assert_eq!(throttle.check(0, Now::uptime(0)), wait(1_000, Scope::Bucket));
    assert_eq!(throttle.check(1, Now::uptime(0)), Ok(()));
    assert_eq!(throttle.check(2, Now::uptime(0)), Ok(()));
    let failures = [throttle.failures(0), throttle.failures(1), throttle.failures(2)];
    assert_eq!(failures, [Some(3), Some(0), Some(1)]);
}

#[test]
fn rotating_buckets_hits_the_global_policy() {
    // Global: 4 free attempts, then 5 seconds each, locked after 6.
    let delays = Delays::Doubling { first_ms: 5_000, longest_ms: 5_000 };
    let global = Policy::new(4, delays, Some(6)).unwrap();
    let mut throttle: Throttle<8> = fresh(Limits::new(policy(None), global));
    for bucket in 0..4 {
        begin(&mut throttle, bucket, Now::uptime(0)).fail();
    }
    for bucket in 0..8 {
        assert_eq!(throttle.check(bucket, Now::uptime(0)), wait(5_000, Scope::Global));
    }
    begin(&mut throttle, 4, Now::uptime(5_000)).fail();
    assert_eq!(throttle.check(5, Now::uptime(9_999)), wait(1, Scope::Global));
    begin(&mut throttle, 5, Now::uptime(10_000)).fail();
    for bucket in 0..8 {
        assert_eq!(
            throttle.check(bucket, Now::uptime(u64::MAX)),
            Err(Refusal::Locked(LockReason::GlobalLimit))
        );
    }
}

#[test]
fn a_success_removes_only_its_share_of_the_global_budget() {
    let delays = Delays::Doubling { first_ms: 5_000, longest_ms: 5_000 };
    let global = Policy::new(3, delays, None).unwrap();
    let mut throttle: Throttle<2> = fresh(Limits::new(policy(None), global));
    // Attacker on bucket 1 at time 0.
    fail_times(&mut throttle, 1, Now::uptime(0), 3);
    // The owner logs in on bucket 0 at 5 s.
    let permit = begin(&mut throttle, 0, Now::uptime(5_000));
    assert_eq!(throttle.check(0, Now::uptime(5_000)), wait(5_000, Scope::Global));
    succeed(&mut throttle, permit);
    assert_eq!(throttle.failures(1), Some(3));
    // The wait runs from the attacker's last attempt again, not from the login.
    assert_eq!(throttle.check(0, Now::uptime(5_000)), Ok(()));
    // The attacker has no fresh budget: the next failure is the fourth.
    begin(&mut throttle, 1, Now::uptime(5_000)).fail();
    assert_eq!(throttle.check(0, Now::uptime(5_000)), wait(5_000, Scope::Global));
}

#[test]
fn accounts_must_not_share_a_bucket() {
    let limits = Limits::new(policy(Some(4)), loose());

    // Shared: two guesses at another account, one login to the attacker's own.
    let mut shared: Throttle<1> = fresh(limits);
    for _ in 0..10 {
        fail_times(&mut shared, 0, Now::uptime(0), 2);
        let own_login = begin(&mut shared, 0, Now::uptime(0));
        succeed(&mut shared, own_login);
    }
    assert_eq!((shared.failures(0), shared.total_failures()), (Some(0), 20));

    // The total limit ends this: 2, 4 and 6 failures after each round, then the seventh.
    let mut bounded: Throttle<1> = fresh(limits.with_total_limit(7).unwrap());
    for _ in 0..3 {
        fail_times(&mut bounded, 0, Now::uptime(0), 2);
        let own_login = begin(&mut bounded, 0, Now::uptime(0));
        succeed(&mut bounded, own_login);
    }
    begin(&mut bounded, 0, Now::uptime(0)).fail();
    assert_eq!(
        bounded.check(0, Now::uptime(0)),
        Err(Refusal::Locked(LockReason::TotalLimit))
    );

    // Separate buckets: the login does not help with the other account.
    let mut separate: Throttle<2> = fresh(limits);
    fail_times(&mut separate, 0, Now::uptime(0), 3);
    let own_login = begin(&mut separate, 1, Now::uptime(0));
    succeed(&mut separate, own_login);
    assert_eq!(separate.check(0, Now::uptime(0)), wait(1_000, Scope::Bucket));
}

#[test]
fn a_bucket_without_successes_fills_the_global_lockout() {
    // Bucket 1 stands for unknown user names: nobody can succeed there.
    let delays = Delays::Doubling { first_ms: 5_000, longest_ms: 5_000 };
    let global = Policy::new(4, delays, Some(6)).unwrap();
    let mut throttle: Throttle<2> = fresh(Limits::new(policy(None), global));
    let mut uptime = 0;
    for failures in 1..=5 {
        // 20 s are longer than every delay here.
        uptime += 20_000;
        begin(&mut throttle, 1, Now::uptime(uptime)).fail();
        // The owner logs in after each of them, which does not help.
        uptime += 20_000;
        let permit = begin(&mut throttle, 0, Now::uptime(uptime));
        succeed(&mut throttle, permit);
        assert_eq!(throttle.failures(1), Some(failures));
    }
    uptime += 20_000;
    begin(&mut throttle, 1, Now::uptime(uptime)).fail();
    assert_eq!(
        throttle.check(0, Now::uptime(u64::MAX)),
        Err(Refusal::Locked(LockReason::GlobalLimit))
    );
}

#[test]
fn the_longer_wait_is_reported() {
    let delays = Delays::Doubling { first_ms: 1_500, longest_ms: 1_500 };
    let global = Policy::new(3, delays, None).unwrap();
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), global));
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    assert_eq!(throttle.check(0, Now::uptime(0)), wait(1_500, Scope::Global));
    begin(&mut throttle, 0, Now::uptime(1_500)).fail();
    assert_eq!(throttle.check(0, Now::uptime(1_500)), wait(2_000, Scope::Bucket));
}

// Recovery.

#[test]
fn recovery_with_the_longest_delay() {
    let limits = Limits::new(policy(Some(10)), loose());
    let start = Now::uptime(50);
    let mut throttle: Throttle<2> = Throttle::recover(limits, Recovery::LongestDelay, start);
    assert_eq!(throttle.failures(0), Some(0));
    assert_eq!(throttle.check(0, start), wait(8_000, Scope::Bucket));

    // It survives a reboot and is not shortened by it.
    let mut throttle = reboot(&throttle, limits, Now::uptime(0));
    assert_eq!(throttle.check(0, Now::uptime(7_999)), wait(1, Scope::Bucket));
    // A failure: again the longest delay instead of a free attempt.
    begin(&mut throttle, 0, Now::uptime(8_000)).fail();
    assert_eq!(throttle.check(0, Now::uptime(8_000)), wait(8_000, Scope::Bucket));

    // A success makes the history known, but only for its own bucket.
    let permit = begin(&mut throttle, 0, Now::uptime(16_000));
    succeed(&mut throttle, permit);
    assert_eq!(throttle.check(0, Now::uptime(16_000)), Ok(()));
    begin(&mut throttle, 1, Now::uptime(16_000)).fail();
    assert_eq!(throttle.check(1, Now::uptime(16_000)), wait(8_000, Scope::Bucket));
    // While bucket 1 is unknown, the global policy uses its longest delay too.
    assert_eq!(throttle.check(0, Now::uptime(16_000)), wait(1_000, Scope::Global));
}

#[test]
fn recovery_locked() {
    let limits = Limits::new(policy(None), loose());
    let mut throttle: Throttle<1> = Throttle::recover(limits, Recovery::Locked, Now::uptime(0));
    let locked = Err(Refusal::Locked(LockReason::Recovery));
    assert_eq!(throttle.check(0, Now::uptime(u64::MAX)), locked);
    let mut throttle = reboot(&throttle, limits, Now::uptime(0));
    assert_eq!(throttle.check(0, Now::uptime(u64::MAX)), locked);
    throttle.administrative_reset().confirm_persisted();
    assert_eq!(throttle.check(0, Now::uptime(0)), Ok(()));
}

// Reboots and clocks.

#[test]
fn a_reboot_starts_the_wait_again() {
    let limits = Limits::new(policy(None), loose());
    let mut throttle: Throttle<1> = fresh(limits);
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    for uptime_at_restore in [0, 300, 999] {
        throttle = reboot(&throttle, limits, Now::uptime(uptime_at_restore));
        assert_eq!(
            throttle.check(0, Now::uptime(uptime_at_restore)),
            wait(1_000, Scope::Bucket)
        );
        assert_eq!(
            throttle.check(0, Now::uptime(uptime_at_restore + 999)),
            wait(1, Scope::Bucket)
        );
    }
    assert_eq!(throttle.check(0, Now::uptime(1_999)), Ok(()));
}

#[test]
fn a_reboot_keeps_free_attempts_free() {
    let limits = Limits::new(policy(None), loose());
    let mut throttle: Throttle<1> = fresh(limits);
    fail_times(&mut throttle, 0, Now::uptime(0), 2);
    let mut throttle = reboot(&throttle, limits, Now::uptime(0));
    begin(&mut throttle, 0, Now::uptime(0)).fail();
    assert_eq!(throttle.check(0, Now::uptime(0)), wait(1_000, Scope::Bucket));
}

#[test]
fn a_trusted_wall_clock_shortens_the_wait_after_a_reboot() {
    const T0: u64 = 1_700_000_000_000;
    let limits = Limits::new(policy(None), loose());
    let mut throttle: Throttle<1> = fresh(limits);
    fail_times(&mut throttle, 0, Now::uptime(0).with_trusted_wall_clock(T0), 3);

    let mut rebooted = reboot(&throttle, limits, Now::uptime(0));
    let at = |wall| Now::uptime(100).with_trusted_wall_clock(wall);
    // Unknown wall clock: 100 ms of uptime count.
    assert_eq!(rebooted.check(0, Now::uptime(100)), wait(900, Scope::Bucket));
    // The larger of the two elapsed times counts.
    assert_eq!(rebooted.check(0, at(T0 + 50)), wait(900, Scope::Bucket));
    assert_eq!(rebooted.check(0, at(T0 + 600)), wait(400, Scope::Bucket));
    assert_eq!(rebooted.check(0, at(T0 + 1_000)), Ok(()));
    // Backwards: no credit, but no longer wait either.
    assert_eq!(rebooted.check(0, at(T0 - 1)), wait(900, Scope::Bucket));
    assert_eq!(rebooted.check(0, at(1)), wait(900, Scope::Bucket));
    // A huge jump is believed. This is why the clock must be trustworthy.
    assert_eq!(rebooted.check(0, at(u64::MAX)), Ok(()));

    // The next attempt belongs to this boot, where only uptime counts.
    begin(&mut rebooted, 0, at(T0 + 1_000)).fail();
    assert_eq!(rebooted.check(0, at(T0 + 999_999)), wait(2_000, Scope::Bucket));
}

#[test]
fn a_wall_clock_unknown_at_the_attempt_gives_no_credit() {
    let limits = Limits::new(policy(None), loose());
    let mut throttle: Throttle<1> = fresh(limits);
    fail_times(&mut throttle, 0, Now::uptime(0), 3);
    let mut throttle = reboot(&throttle, limits, Now::uptime(0));
    let now = Now::uptime(0).with_trusted_wall_clock(1_700_000_000_000);
    assert_eq!(throttle.check(0, now), wait(1_000, Scope::Bucket));
}

#[test]
fn uptime_going_backwards_starts_the_wait_again() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    // Just before a 32-bit millisecond counter wraps.
    let before_wrap = u64::from(u32::MAX) - 10;
    fail_times(&mut throttle, 0, Now::uptime(before_wrap), 3);
    assert_eq!(throttle.check(0, Now::uptime(before_wrap + 10)), wait(990, Scope::Bucket));
    // After the wrap the full second runs from the new value, not 49 days.
    assert_eq!(throttle.check(0, Now::uptime(5)), wait(1_000, Scope::Bucket));
    assert_eq!(throttle.check(0, Now::uptime(1_004)), wait(1, Scope::Bucket));
    assert_eq!(throttle.check(0, Now::uptime(1_005)), Ok(()));
}

/// Not wanted, but unavoidable if a wrapped counter must not block for days. It
/// is why `Now::uptime` asks for a fresh reading at every call.
#[test]
fn an_outdated_uptime_reading_ends_the_wait_early() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    fail_times(&mut throttle, 0, Now::uptime(10_000), 3);
    assert_eq!(throttle.check(0, Now::uptime(10_000)), wait(1_000, Scope::Bucket));
    // A time stamp taken nine seconds earlier, then a current one again.
    assert_eq!(throttle.check(0, Now::uptime(1_000)), wait(1_000, Scope::Bucket));
    assert_eq!(throttle.check(0, Now::uptime(10_000)), Ok(()));
}

#[test]
fn uptime_at_the_end_of_its_range() {
    let mut throttle: Throttle<1> = fresh(Limits::new(policy(None), loose()));
    fail_times(&mut throttle, 0, Now::uptime(u64::MAX - 500), 3);
    assert_eq!(throttle.check(0, Now::uptime(u64::MAX)), wait(500, Scope::Bucket));
}
