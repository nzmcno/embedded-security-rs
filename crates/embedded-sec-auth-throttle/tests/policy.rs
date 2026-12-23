//! Policy validation, delays, and guess counts derived by hand.

use embedded_sec_auth_throttle::{
    Delays, Limits, Policy, PolicyError, MAX_FREE_ATTEMPTS, MIN_DELAY_MS,
};

const SECOND: u64 = 1_000;
const HOUR: u64 = 3_600 * SECOND;
const DAY: u64 = 24 * HOUR;

fn doubling(first_ms: u64, longest_ms: u64) -> Delays {
    Delays::Doubling { first_ms, longest_ms }
}

#[test]
fn free_attempts_are_bounded() {
    let new = |free| Policy::new(free, doubling(1_000, 1_000), None);
    assert_eq!(new(0), Err(PolicyError::FreeAttemptsOutOfRange));
    assert!(new(1).is_ok());
    assert!(new(MAX_FREE_ATTEMPTS).is_ok());
    assert_eq!(new(MAX_FREE_ATTEMPTS + 1), Err(PolicyError::FreeAttemptsOutOfRange));
    assert_eq!(new(u32::MAX), Err(PolicyError::FreeAttemptsOutOfRange));
}

#[test]
fn policies_that_never_delay_are_rejected() {
    let new = |delays| Policy::new(3, delays, Some(10));
    assert_eq!(new(doubling(0, 0)), Err(PolicyError::DelayTooShort));
    assert_eq!(new(doubling(0, HOUR)), Err(PolicyError::DelayTooShort));
    assert_eq!(new(doubling(MIN_DELAY_MS - 1, HOUR)), Err(PolicyError::DelayTooShort));
    assert!(new(doubling(MIN_DELAY_MS, MIN_DELAY_MS)).is_ok());

    assert_eq!(new(Delays::Table(&[])), Err(PolicyError::DelayTooShort));
    assert_eq!(new(Delays::Table(&[0])), Err(PolicyError::DelayTooShort));
    assert_eq!(new(Delays::Table(&[999, 5_000])), Err(PolicyError::DelayTooShort));
    assert!(new(Delays::Table(&[1_000])).is_ok());
}

#[test]
fn decreasing_delays_are_rejected() {
    let new = |delays| Policy::new(3, delays, None);
    assert_eq!(new(doubling(2_000, 1_999)), Err(PolicyError::DelaysDecrease));
    assert!(new(doubling(2_000, 2_000)).is_ok());
    assert_eq!(new(Delays::Table(&[1_000, 5_000, 4_999])), Err(PolicyError::DelaysDecrease));
    assert_eq!(new(Delays::Table(&[5_000, 1_000])), Err(PolicyError::DelaysDecrease));
    assert!(new(Delays::Table(&[1_000, 5_000, 5_000])).is_ok());
}

#[test]
fn lockout_must_come_after_the_first_delay() {
    let new = |limit| Policy::new(3, doubling(1_000, 8_000), Some(limit));
    assert_eq!(new(0), Err(PolicyError::LockoutBeforeDelay));
    assert_eq!(new(3), Err(PolicyError::LockoutBeforeDelay));
    assert!(new(4).is_ok());

    let limits = Limits::new(new(4).unwrap(), new(4).unwrap());
    assert_eq!(limits.with_total_limit(0), Err(PolicyError::LockoutBeforeDelay));
    assert_eq!(limits.with_total_limit(3), Err(PolicyError::LockoutBeforeDelay));
    assert!(limits.with_total_limit(4).is_ok());
}

#[test]
fn doubling_delays() {
    let policy = Policy::new(3, doubling(1_000, 6_000), None).unwrap();
    let delays: Vec<u64> = (0..8).map(|failures| policy.delay_after_ms(failures)).collect();
    // Three free attempts, then 1, 2, 4 seconds; 8 is cut to 6.
    assert_eq!(delays, [0, 0, 0, 1_000, 2_000, 4_000, 6_000, 6_000]);
    assert_eq!(policy.delay_after_ms(u32::MAX), 6_000);
    assert_eq!(policy.longest_delay_ms(), 6_000);
}

#[test]
fn table_delays() {
    let policy = Policy::new(1, Delays::Table(&[1_000, 5_000]), None).unwrap();
    let delays: Vec<u64> = (0..5).map(|failures| policy.delay_after_ms(failures)).collect();
    assert_eq!(delays, [0, 1_000, 5_000, 5_000, 5_000]);
    assert_eq!(policy.delay_after_ms(u32::MAX), 5_000);
    assert_eq!(policy.longest_delay_ms(), 5_000);
}

#[test]
fn guesses_of_a_small_policy() {
    // Delays 1, 2, 4, 8, 8, ... seconds after three free attempts. Attempt 4
    // comes at 1 s, 5 at 3 s, 6 at 7 s, 7 at 15 s, 8 at 23 s, 9 at 31 s, 10 at
    // 39 s; then the lockout.
    let policy = Policy::new(3, doubling(1_000, 8_000), Some(10)).unwrap();
    for (horizon_ms, guesses) in [
        (0, 3),
        (999, 3),
        (1_000, 4),
        (2_999, 4),
        (3_000, 5),
        (6_999, 5),
        (7_000, 6),
        (14_999, 6),
        (15_000, 7),
        (22_999, 7),
        (23_000, 8),
        (38_999, 9),
        (39_000, 10),
        (39_001, 10),
        (u64::MAX, 10),
    ] {
        assert_eq!(policy.guesses_within(horizon_ms), guesses, "horizon {horizon_ms}");
    }
}

#[test]
fn guesses_with_a_table_and_without_lockout() {
    // Attempt 2 at 1 s, then every 5 s: 6 s, 11 s.
    let policy = Policy::new(1, Delays::Table(&[1_000, 5_000, 5_000]), None).unwrap();
    for (horizon_ms, guesses) in
        [(0, 1), (999, 1), (1_000, 2), (5_999, 2), (6_000, 3), (10_999, 3), (11_000, 4)]
    {
        assert_eq!(policy.guesses_within(horizon_ms), guesses, "horizon {horizon_ms}");
    }
    // One guess per second, a constant delay from the start.
    let constant = Policy::new(1, doubling(1_000, 1_000), None).unwrap();
    assert_eq!(constant.guesses_within(DAY), 86_401);
    assert_eq!(constant.guesses_within(u64::MAX), 1 + u64::MAX / 1_000);
}

#[test]
fn guesses_with_extreme_delays_do_not_overflow() {
    let policy = Policy::new(1, doubling(1_000, u64::MAX), None).unwrap();
    // 1000 * (2^k - 1) <= u64::MAX = 18446744073709551615 holds up to k = 54:
    // 1000 * 2^54 = 18014398509481984000, while 1000 * 2^55 is above it.
    assert_eq!(policy.guesses_within(u64::MAX), 1 + 54);
}

#[test]
fn online_guessing_preset() {
    // Five attempts at once, then at 30, 90, 210, 450, 930, 1890 and 3810 s
    // (attempt 12), then one per hour.
    let policy = Policy::ONLINE_GUESSING;
    assert_eq!(policy.guesses_within(0), 5);
    assert_eq!(policy.guesses_within(HOUR), 11);
    assert_eq!(policy.guesses_within(3_810 * SECOND), 12);
    // 12 + floor((86400 - 3810) / 3600) = 12 + 22.
    assert_eq!(policy.guesses_within(DAY), 34);
    // Attempt 100: 3810 + 88 * 3600 = 320610 s. Attempt 101 never comes.
    assert_eq!(policy.guesses_within(320_610 * SECOND - 1), 99);
    assert_eq!(policy.guesses_within(320_610 * SECOND), 100);
    assert_eq!(policy.guesses_within(u64::MAX), 100);
}

#[test]
fn local_pin_preset() {
    // Three attempts at once, then at 30, 90, 210, 450, 930, 1890 and 3810 s.
    let policy = Policy::LOCAL_PIN;
    assert_eq!(policy.guesses_within(3_810 * SECOND - 1), 9);
    assert_eq!(policy.guesses_within(3_810 * SECOND), 10);
    assert_eq!(policy.guesses_within(u64::MAX), 10);
}

#[test]
fn one_pin_in_several_buckets_needs_the_same_global_lockout() {
    // A global lockout at 100 leaves 8 * 10 guesses at the same PIN.
    let loose = Limits::new(Policy::LOCAL_PIN, Policy::ONLINE_GUESSING);
    assert_eq!(loose.guesses_within(8, u64::MAX), 80);
    let strict = Limits::new(Policy::LOCAL_PIN, Policy::LOCAL_PIN);
    assert_eq!(strict.guesses_within(8, u64::MAX), 10);
}

#[test]
fn default_limits_with_several_buckets() {
    let limits = Limits::default();
    // Global policy: 10 at once, one at 30 s, then one per minute:
    // 10 + 1 + floor(3570 / 60) = 70 within an hour.
    for (buckets, hour, day) in [(1, 11, 34), (2, 22, 68), (3, 33, 100), (8, 70, 100)] {
        assert_eq!(limits.guesses_within(buckets, HOUR), hour, "{buckets} buckets, one hour");
        assert_eq!(limits.guesses_within(buckets, DAY), day, "{buckets} buckets, one day");
    }
    // Eight buckets: 12 attempts each up to 3810 s, the 13th of each at 7410 s.
    assert_eq!(limits.guesses_within(8, 7_410 * SECOND - 1), 96);
    assert_eq!(limits.guesses_within(8, 7_410 * SECOND), 100);

    let capped = limits.with_total_limit(50).unwrap();
    assert_eq!(capped.guesses_within(1, DAY), 34);
    assert_eq!(capped.guesses_within(2, DAY), 50);
}
