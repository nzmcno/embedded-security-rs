//! Property tests. The reference model keeps a plain log of failed attempts and
//! recomputes every answer from it; it shares no code with the crate.

use embedded_sec_auth_throttle::{
    Delays, Limits, Now, Permit, Policy, Record, Recovery, Refusal, StoredState, Throttle,
};
use proptest::prelude::*;

const BUCKETS: usize = 3;

/// A doubling policy in plain numbers.
#[derive(Debug, Clone, Copy)]
struct Rule {
    free: u32,
    first_ms: u64,
    longest_ms: u64,
    lockout: Option<u32>,
}

impl Rule {
    fn policy(&self) -> Policy {
        let delays = Delays::Doubling { first_ms: self.first_ms, longest_ms: self.longest_ms };
        Policy::new(self.free, delays, self.lockout).unwrap()
    }

    /// Delay after `failures` failures, by repeated doubling.
    fn delay(&self, failures: u32) -> u64 {
        if failures < self.free {
            return 0;
        }
        let mut delay = self.first_ms;
        for _ in self.free..failures {
            delay = (delay * 2).min(self.longest_ms);
        }
        delay
    }

    fn locked(&self, failures: u32) -> bool {
        self.lockout.is_some_and(|limit| failures >= limit)
    }
}

fn rule(max_free: u32) -> impl Strategy<Value = Rule> {
    (1..=max_free, 1_000u64..3_000, 1u64..20, proptest::option::of(1u32..8)).prop_map(
        |(free, first_ms, factor, extra)| Rule {
            free,
            first_ms,
            longest_ms: first_ms * factor,
            lockout: extra.map(|extra| free + extra),
        },
    )
}

#[derive(Debug, Clone, Copy)]
struct Setup {
    bucket: Rule,
    global: Rule,
    total: Option<u32>,
}

impl Setup {
    fn limits(&self) -> Limits {
        let limits = Limits::new(self.bucket.policy(), self.global.policy());
        match self.total {
            Some(total) => limits.with_total_limit(total).unwrap(),
            None => limits,
        }
    }
}

fn setup() -> impl Strategy<Value = Setup> {
    (rule(3), rule(6), proptest::option::of(4u32..20))
        .prop_map(|(bucket, global, total)| Setup { bucket, global, total })
}

/// Failed attempts since the last success, with their real times.
#[derive(Debug, Clone, Default)]
struct Log {
    failures: Vec<(usize, u64)>,
    total: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Allowed,
    Wait(u64),
    Locked,
}

impl Log {
    fn count(&self, bucket: usize) -> u32 {
        self.failures.iter().filter(|(b, _)| *b == bucket).count() as u32
    }

    /// What the rules say at real time `now` if the device booted at `booted`.
    fn answer(&self, setup: &Setup, bucket: usize, booted: u64, now: u64) -> Answer {
        let own = self.count(bucket);
        let all = self.failures.len() as u32;
        if setup.total.is_some_and(|limit| self.total >= limit)
            || setup.bucket.locked(own)
            || setup.global.locked(all)
        {
            return Answer::Locked;
        }
        let mut allowed_at = now;
        for (b, time) in &self.failures {
            let start = (*time).max(booted);
            allowed_at = allowed_at.max(start + setup.global.delay(all));
            if *b == bucket {
                allowed_at = allowed_at.max(start + setup.bucket.delay(own));
            }
        }
        if allowed_at > now {
            Answer::Wait(allowed_at - now)
        } else {
            Answer::Allowed
        }
    }
}

fn answer_of(result: Result<(), Refusal>) -> Answer {
    match result {
        Ok(()) => Answer::Allowed,
        Err(Refusal::Wait { remaining_ms, .. }) => Answer::Wait(remaining_ms),
        Err(Refusal::Locked(_)) => Answer::Locked,
        Err(other) => panic!("unexpected refusal: {other}"),
    }
}

/// How an attempt goes on once it is allowed.
#[derive(Debug, Clone, Copy)]
enum Course {
    Failure,
    Success,
    /// The storage reports an error; the device keeps running.
    WriteError,
    /// Power cut before the record was written.
    CutBeforeWrite,
    /// Power cut after the record was written, before the result is known.
    CutAfterWrite,
    /// The success is not written; the device keeps running.
    SuccessNotWritten,
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Attempt(usize, Course),
    /// Wait until the bucket allows an attempt, if it is not locked.
    WaitFor(usize),
    Advance(u64),
    Reboot,
}

fn course() -> impl Strategy<Value = Course> {
    prop_oneof![
        5 => Just(Course::Failure),
        2 => Just(Course::Success),
        1 => Just(Course::WriteError),
        1 => Just(Course::CutBeforeWrite),
        1 => Just(Course::CutAfterWrite),
        1 => Just(Course::SuccessNotWritten),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (0..BUCKETS, course()).prop_map(|(bucket, course)| Step::Attempt(bucket, course)),
        4 => (0..BUCKETS).prop_map(Step::WaitFor),
        2 => (0u64..5_000).prop_map(Step::Advance),
        1 => Just(Step::Reboot),
    ]
}

fn load(limits: Limits, stored: &Record, uptime: u64) -> Throttle<BUCKETS> {
    let state = StoredState::decode(stored.as_bytes()).unwrap();
    Throttle::restore(limits, state, Now::uptime(uptime))
}

/// Attempts of an attacker who never succeeds, with unreliable clocks.
#[derive(Debug, Clone, Copy)]
enum Attack {
    Attempt(usize),
    /// Power cut before the record was written.
    CutBeforeWrite(usize),
    /// Wait as long as the last refusal said.
    WaitOut(usize),
    Advance(u64),
    Reboot,
    /// The uptime counter falls back.
    UptimeBack(u64),
    /// The wall clock is set back.
    WallBack(u64),
    /// The wall clock becomes known or unknown.
    ToggleWall,
}

fn attack() -> impl Strategy<Value = Attack> {
    prop_oneof![
        6 => (0..BUCKETS).prop_map(Attack::Attempt),
        1 => (0..BUCKETS).prop_map(Attack::CutBeforeWrite),
        5 => (0..BUCKETS).prop_map(Attack::WaitOut),
        2 => (0u64..5_000).prop_map(Attack::Advance),
        1 => Just(Attack::Reboot),
        1 => (0u64..20_000).prop_map(Attack::UptimeBack),
        1 => (0u64..20_000).prop_map(Attack::WallBack),
        1 => Just(Attack::ToggleWall),
    ]
}

/// Clocks that may fall back at any time but never advance faster than real
/// time. A clock that falls back and then catches up is not covered; see
/// `an_outdated_uptime_reading_ends_the_wait_early` in `state_machine.rs`.
struct Clocks {
    real_ms: u64,
    booted_ms: u64,
    uptime_lag_ms: u64,
    wall_lag_ms: u64,
    wall_known: bool,
}

impl Clocks {
    fn now(&self) -> Now {
        const EPOCH: u64 = 1_700_000_000_000;
        let uptime = (self.real_ms - self.booted_ms).saturating_sub(self.uptime_lag_ms);
        let now = Now::uptime(uptime);
        if self.wall_known {
            now.with_trusted_wall_clock(EPOCH + self.real_ms - self.wall_lag_ms)
        } else {
            now
        }
    }

    fn reboot(&mut self) {
        self.booted_ms = self.real_ms;
        self.uptime_lag_ms = 0;
    }
}

proptest! {
    /// The crate gives the same answers as the log-based model, whatever is
    /// written, lost or restarted.
    #[test]
    fn agrees_with_the_reference_model(
        setup in setup(),
        steps in proptest::collection::vec(step(), 0..80),
    ) {
        let limits = setup.limits();
        let mut throttle: Throttle<BUCKETS> =
            Throttle::recover(limits, Recovery::FirstBoot, Now::uptime(0));
        let mut stored = throttle.record();
        let mut memory = Log::default();
        let mut disk = Log::default();
        let mut real = 0u64;
        let mut booted = 0u64;

        for step in steps {
            let mut reboot = false;
            match step {
                Step::Advance(ms) => real += ms,
                Step::Reboot => reboot = true,
                Step::WaitFor(bucket) => {
                    if let Answer::Wait(ms) = memory.answer(&setup, bucket, booted, real) {
                        real += ms;
                    }
                }
                Step::Attempt(bucket, course) => {
                    let now = Now::uptime(real - booted);
                    let expected = memory.answer(&setup, bucket, booted, real);
                    let actual = answer_of(throttle.check(bucket, now));
                    prop_assert_eq!(&actual, &expected);
                    let pending = match throttle.begin(bucket, now) {
                        Ok(pending) => pending,
                        Err(refusal) => {
                            prop_assert_eq!(answer_of(Err(refusal)), expected);
                            continue;
                        }
                    };
                    prop_assert_eq!(expected, Answer::Allowed);

                    let before = memory.clone();
                    memory.failures.push((bucket, real));
                    memory.total += 1;
                    let write_works =
                        !matches!(course, Course::WriteError | Course::CutBeforeWrite);
                    let permit: Result<Permit, ()> = pending.persist_with(|record| {
                        if write_works {
                            stored = *record;
                            Ok(())
                        } else {
                            Err(())
                        }
                    });
                    prop_assert_eq!(permit.is_ok(), write_works);
                    if let Ok(permit) = permit {
                        disk = memory.clone();
                        match course {
                            Course::Success | Course::SuccessNotWritten => {
                                let change = throttle.record_success(permit).unwrap();
                                memory = before;
                                memory.failures.retain(|(b, _)| *b != bucket);
                                if matches!(course, Course::Success) {
                                    stored = *change.record();
                                    change.confirm_persisted();
                                    disk = memory.clone();
                                }
                            }
                            _ => permit.fail(),
                        }
                    }
                    reboot = matches!(course, Course::CutBeforeWrite | Course::CutAfterWrite);
                }
            }
            if reboot {
                booted = real;
                memory = disk.clone();
                throttle = load(limits, &stored, 0);
            }
            for bucket in 0..BUCKETS {
                prop_assert_eq!(throttle.failures(bucket), Some(memory.count(bucket)));
            }
            prop_assert_eq!(throttle.total_failures(), memory.total);
        }
    }

    /// The key invariant: without a success, the permits up to any point in real
    /// time never exceed what `Limits::guesses_within` promises.
    #[test]
    fn permits_never_exceed_the_policy(
        setup in setup(),
        attacks in proptest::collection::vec(attack(), 0..120),
    ) {
        let limits = setup.limits();
        let mut clocks = Clocks {
            real_ms: 0,
            booted_ms: 0,
            uptime_lag_ms: 0,
            wall_lag_ms: 0,
            wall_known: true,
        };
        let mut throttle: Throttle<BUCKETS> =
            Throttle::recover(limits, Recovery::FirstBoot, clocks.now());
        let mut stored = throttle.record();
        let mut permits = 0u64;

        for attack in attacks {
            match attack {
                Attack::Attempt(bucket) => {
                    if let Ok(pending) = throttle.begin(bucket, clocks.now()) {
                        stored = *pending.record();
                        pending.confirm_persisted().fail();
                        permits += 1;
                    }
                }
                Attack::CutBeforeWrite(bucket) => {
                    drop(throttle.begin(bucket, clocks.now()));
                    clocks.reboot();
                    throttle = Throttle::restore(
                        limits,
                        StoredState::decode(stored.as_bytes()).unwrap(),
                        clocks.now(),
                    );
                }
                Attack::WaitOut(bucket) => {
                    if let Err(Refusal::Wait { remaining_ms, .. }) =
                        throttle.check(bucket, clocks.now())
                    {
                        clocks.real_ms += remaining_ms;
                    }
                }
                Attack::Advance(ms) => clocks.real_ms += ms,
                Attack::Reboot => {
                    clocks.reboot();
                    throttle = Throttle::restore(
                        limits,
                        StoredState::decode(stored.as_bytes()).unwrap(),
                        clocks.now(),
                    );
                }
                Attack::UptimeBack(ms) => clocks.uptime_lag_ms += ms,
                Attack::WallBack(ms) => clocks.wall_lag_ms += ms,
                Attack::ToggleWall => clocks.wall_known = !clocks.wall_known,
            }
            prop_assert!(permits <= limits.guesses_within(BUCKETS, clocks.real_ms));
        }
    }

    /// An attacker who tries as early as possible gets exactly the promised
    /// number of guesses in a single bucket.
    #[test]
    fn guesses_within_is_exact_for_one_bucket(
        bucket in rule(5),
        horizon in 0u64..200_000,
    ) {
        let open = Delays::Doubling { first_ms: 1_000, longest_ms: 1_000 };
        // Never slower than the bucket: both allow at least one attempt per
        // second, and 100 attempts are free.
        let limits = Limits::new(bucket.policy(), Policy::new(100, open, None).unwrap());
        let mut throttle: Throttle<1> =
            Throttle::recover(limits, Recovery::FirstBoot, Now::uptime(0));
        let mut time = 0;
        let mut guesses = 0u64;
        while time <= horizon {
            match throttle.check(0, Now::uptime(time)) {
                Ok(()) => {
                    throttle.begin(0, Now::uptime(time)).unwrap().confirm_persisted().fail();
                    guesses += 1;
                }
                Err(Refusal::Wait { remaining_ms, .. }) => time += remaining_ms,
                Err(_) => break,
            }
        }
        prop_assert_eq!(bucket.policy().guesses_within(horizon), guesses);
    }

    /// Overlapping permits give the same counts as removing, on each success, the
    /// attempts of that bucket up to the successful one.
    #[test]
    fn overlapping_permits(
        actions in proptest::collection::vec(
            (0..BUCKETS, any::<bool>(), any::<prop::sample::Index>(), any::<bool>()),
            0..90,
        ),
    ) {
        let open = Delays::Doubling { first_ms: 1_000, longest_ms: 1_000 };
        let policy = Policy::new(100, open, None).unwrap();
        let mut throttle: Throttle<BUCKETS> = Throttle::recover(
            Limits::new(policy, policy),
            Recovery::FirstBoot,
            Now::uptime(0),
        );
        let mut outstanding: Vec<(usize, usize, Permit)> = Vec::new();
        let mut counted: Vec<(usize, usize)> = Vec::new();
        let mut total = 0;

        for (serial, (bucket, start, choice, success)) in actions.into_iter().enumerate() {
            if start || outstanding.is_empty() {
                let permit =
                    throttle.begin(bucket, Now::uptime(0)).unwrap().confirm_persisted();
                outstanding.push((bucket, serial, permit));
                counted.push((bucket, serial));
                total += 1;
            } else {
                let position = choice.index(outstanding.len());
                let (bucket, serial, permit) = outstanding.swap_remove(position);
                if success {
                    throttle.record_success(permit).unwrap().confirm_persisted();
                    counted.retain(|(b, s)| *b != bucket || *s > serial);
                    total -= 1;
                } else {
                    permit.fail();
                }
            }
            for bucket in 0..BUCKETS {
                let expected = counted.iter().filter(|(b, _)| *b == bucket).count() as u32;
                prop_assert_eq!(throttle.failures(bucket), Some(expected));
            }
            prop_assert_eq!(throttle.total_failures(), total);
        }
    }

    #[test]
    fn decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        prop_assert!(StoredState::<BUCKETS>::decode(&bytes).is_err());
        let (first, second) = bytes.split_at(bytes.len() / 2);
        prop_assert!(StoredState::<BUCKETS>::decode_newest(first, second).is_err());
    }
}
