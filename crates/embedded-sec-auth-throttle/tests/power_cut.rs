//! Power cuts at every step of an attempt, with two alternately written slots.

use embedded_sec_auth_throttle::{
    DecodeError, Delays, Limits, Now, Policy, Record, Recovery, Refusal, Slot, StoredState,
    Throttle, RECORD_LEN,
};

#[derive(Debug, PartialEq, Eq)]
struct PowerCut;

/// NOR-like storage: a slot is erased, then programmed from the front.
#[derive(Clone)]
struct Flash {
    slots: [[u8; RECORD_LEN]; 2],
    next: Slot,
}

impl Flash {
    fn erased() -> Self {
        Self { slots: [[0xFF; RECORD_LEN]; 2], next: Slot::First }
    }

    /// Writes the record but loses power after `limit` bytes.
    fn write_until(&mut self, record: &Record, limit: usize) -> Result<(), PowerCut> {
        let written = limit.min(RECORD_LEN);
        let slot = &mut self.slots[self.next.index()];
        slot.fill(0xFF);
        slot[..written].copy_from_slice(&record.as_bytes()[..written]);
        if written < RECORD_LEN {
            return Err(PowerCut);
        }
        self.next = self.next.other();
        Ok(())
    }

    fn write(&mut self, record: &Record) -> Result<(), PowerCut> {
        self.write_until(record, RECORD_LEN)
    }

    /// What the device does after boot.
    fn load(&mut self) -> Result<StoredState<1>, DecodeError> {
        let (newest, state) = StoredState::decode_newest(&self.slots[0], &self.slots[1])?;
        self.next = newest.other();
        Ok(state)
    }

    fn boot(&mut self) -> Throttle<1> {
        Throttle::restore(limits(), self.load().unwrap(), Now::uptime(0))
    }
}

/// Two free attempts, then 1, 2, 4, ... up to 60 seconds; locked after 6.
fn limits() -> Limits {
    let delays = Delays::Doubling { first_ms: 1_000, longest_ms: 60_000 };
    let policy = Policy::new(2, delays, Some(6)).unwrap();
    Limits::new(policy, policy)
}

/// A device with `failures` stored failures.
fn device(failures: u32) -> (Throttle<1>, Flash) {
    let mut flash = Flash::erased();
    let mut throttle = Throttle::recover(limits(), Recovery::FirstBoot, Now::uptime(0));
    flash.write(&throttle.record()).unwrap();
    for _ in 0..failures {
        let now = Now::uptime(wait_out(&mut throttle));
        throttle.begin(0, now).unwrap().persist_with(|record| flash.write(record)).unwrap().fail();
    }
    (throttle, flash)
}

/// Smallest uptime from zero on at which an attempt is allowed.
fn wait_out(throttle: &mut Throttle<1>) -> u64 {
    let mut uptime = 0;
    loop {
        match throttle.check(0, Now::uptime(uptime)) {
            Ok(()) => return uptime,
            Err(Refusal::Wait { remaining_ms, .. }) => uptime += remaining_ms,
            Err(refusal) => panic!("{refusal}"),
        }
    }
}

#[test]
fn torn_write_at_every_length() {
    for failures in 0..5 {
        for cut in 0..=RECORD_LEN {
            let (mut throttle, mut flash) = device(failures);
            let now = Now::uptime(wait_out(&mut throttle));
            let result = throttle
                .begin(0, now)
                .unwrap()
                .persist_with(|record| flash.write_until(record, cut));
            // The credential may be checked only if all bytes were written.
            assert_eq!(result.is_ok(), cut == RECORD_LEN);

            let after = flash.boot();
            let stored = after.failures(0).unwrap();
            if cut == RECORD_LEN {
                assert_eq!(stored, failures + 1);
            } else {
                // If the missing checksum bytes happen to be 0xFF, the record is
                // complete although the driver saw an error. Never less than
                // before.
                assert!(stored == failures || (cut > 123 && stored == failures + 1));
            }
        }
    }
}

#[test]
fn cutting_the_power_never_yields_extra_permits() {
    // The attacker cuts at a different step in every round.
    let mut flash = Flash::erased();
    let first: Throttle<1> = Throttle::recover(limits(), Recovery::FirstBoot, Now::uptime(0));
    flash.write(&first.record()).unwrap();

    let mut permits = 0;
    for round in 0..200 {
        let mut throttle = flash.boot();
        // Waiting out the full delay after every boot.
        let mut uptime = 0;
        while let Err(Refusal::Wait { remaining_ms, .. }) =
            throttle.check(0, Now::uptime(uptime))
        {
            uptime += remaining_ms;
        }
        let cut = if round % 3 == 0 { RECORD_LEN } else { (round * 7) % RECORD_LEN };
        if let Ok(pending) = throttle.begin(0, Now::uptime(uptime)) {
            if let Ok(permit) = pending.persist_with(|record| flash.write_until(record, cut)) {
                permits += 1;
                // Power cut during the check: the permit is simply gone.
                core::mem::forget(permit);
            }
        }
    }
    assert_eq!(permits, 6);
}

#[test]
fn power_cut_after_the_write_counts() {
    let (mut throttle, mut flash) = device(1);
    let permit =
        throttle.begin(0, Now::uptime(0)).unwrap().persist_with(|record| flash.write(record));
    assert!(permit.is_ok());
    // Reboot before the result is known.
    let mut throttle = flash.boot();
    assert_eq!(throttle.failures(0), Some(2));
    assert!(throttle.check(0, Now::uptime(999)).is_err());
}

#[test]
fn success_that_is_not_stored_counts_as_failure_after_a_reboot() {
    let (mut throttle, mut flash) = device(1);
    let permit = throttle
        .begin(0, Now::uptime(0))
        .unwrap()
        .persist_with(|record| flash.write(record))
        .unwrap();
    let result = throttle
        .record_success(permit)
        .unwrap()
        .persist_with(|record| flash.write_until(record, 60));
    assert_eq!(result, Err(PowerCut));
    assert_eq!(throttle.failures(0), Some(0));
    assert_eq!(flash.boot().failures(0), Some(2));
}

#[test]
fn success_that_is_stored_survives() {
    let (mut throttle, mut flash) = device(4);
    let now = Now::uptime(wait_out(&mut throttle));
    let permit =
        throttle.begin(0, now).unwrap().persist_with(|record| flash.write(record)).unwrap();
    throttle.record_success(permit).unwrap().persist_with(|record| flash.write(record)).unwrap();
    let after = flash.boot();
    assert_eq!((after.failures(0), after.total_failures()), (Some(0), 4));
}

#[test]
fn a_failing_storage_yields_no_permit_and_still_counts() {
    let mut throttle: Throttle<1> =
        Throttle::recover(limits(), Recovery::FirstBoot, Now::uptime(0));
    for expected in 1..=2 {
        let result = throttle.begin(0, Now::uptime(0)).unwrap().persist_with(|_| Err(PowerCut));
        assert_eq!(result.unwrap_err(), PowerCut);
        assert_eq!(throttle.failures(0), Some(expected));
    }
    // The delay applies although nothing was ever stored.
    assert!(throttle.begin(0, Now::uptime(999)).is_err());
}

#[test]
fn ignoring_the_write_yields_no_permit_and_still_counts() {
    let mut throttle: Throttle<1> =
        Throttle::recover(limits(), Recovery::FirstBoot, Now::uptime(0));
    drop(throttle.begin(0, Now::uptime(0)));
    drop(throttle.begin(0, Now::uptime(0)));
    assert_eq!(throttle.failures(0), Some(2));
    assert!(throttle.begin(0, Now::uptime(0)).is_err());
}

#[test]
fn power_cut_during_a_reset_keeps_the_lock() {
    let (mut throttle, mut flash) = device(6);
    let result =
        throttle.administrative_reset().persist_with(|record| flash.write_until(record, 100));
    assert_eq!(result, Err(PowerCut));
    let mut throttle = flash.boot();
    assert!(matches!(throttle.check(0, Now::uptime(u64::MAX)), Err(Refusal::Locked(_))));
}

#[test]
fn a_single_slot_is_lost_by_a_cut_and_needs_an_explicit_recovery() {
    let (_, flash) = device(3);
    // Only one slot, cut right after the erase.
    let erased = [0xFF; RECORD_LEN];
    assert_eq!(StoredState::<1>::decode(&erased), Err(DecodeError::Erased));
    // With the second slot the state is still there.
    let intact = &flash.slots[flash.next.other().index()];
    let (_, state) = StoredState::<1>::decode_newest(&erased, intact).unwrap();
    let throttle = Throttle::restore(limits(), state, Now::uptime(0));
    assert_eq!(throttle.failures(0), Some(3));
}

#[test]
fn a_recovery_replaces_the_readable_slot_first() {
    // An older record of this format next to a newer one with another number of
    // buckets. The state cannot be used, and the caller chooses `Locked`.
    let older = Throttle::<1>::recover(limits(), Recovery::FirstBoot, Now::uptime(0)).record();
    let newer = Throttle::<2>::recover(limits(), Recovery::FirstBoot, Now::uptime(0)).record();
    let locked = Throttle::<1>::recover(limits(), Recovery::Locked, Now::uptime(0)).record();
    let mismatch = DecodeError::BucketCountMismatch { stored: 2 };

    for cut in 0..=RECORD_LEN {
        // First write, over the readable slot: still an error at the next boot.
        let slots = [*older.as_bytes(), *newer.as_bytes()];
        let mut flash = Flash { slots, next: Slot::First };
        assert_eq!(flash.load().unwrap_err(), mismatch);
        assert_eq!(flash.write_until(&locked, cut).is_ok(), cut == RECORD_LEN);
        assert_eq!(flash.load().unwrap_err(), mismatch);

        // Second write: the recovered state is used, complete or not.
        let slots = [*locked.as_bytes(), *newer.as_bytes()];
        let mut flash = Flash { slots, next: Slot::Second };
        assert_eq!(flash.write_until(&locked, cut).is_ok(), cut == RECORD_LEN);
        assert!(matches!(flash.boot().check(0, Now::uptime(0)), Err(Refusal::Locked(_))));
    }

    // The other order brings the older state back.
    let slots = [*older.as_bytes(), *newer.as_bytes()];
    let mut flash = Flash { slots, next: Slot::Second };
    assert!(flash.write_until(&locked, 60).is_err());
    assert_eq!(flash.boot().check(0, Now::uptime(0)), Ok(()));
}

#[test]
fn monotonic_counter_detects_an_older_copy() {
    let (mut throttle, mut flash) = device(1);
    let mut copy = flash.clone();
    let mut counter = 0;
    throttle
        .begin(0, Now::uptime(0))
        .unwrap()
        .persist_with(|record| {
            flash.write(record)?;
            counter = record.sequence();
            Ok::<(), PowerCut>(())
        })
        .unwrap()
        .fail();

    let current = flash.load().unwrap().require_sequence(counter).unwrap();
    assert_eq!(current.sequence(), counter);
    let old = copy.load().unwrap();
    assert_eq!(
        old.require_sequence(counter).unwrap_err(),
        DecodeError::RolledBack { stored: counter - 1, minimum: counter }
    );

    // A recovery continues above the counter, so its records are accepted.
    let recovered: Throttle<1> =
        Throttle::recover(limits(), Recovery::LongestDelay, Now::uptime(0))
            .with_sequence_floor(counter);
    assert_eq!(recovered.record().sequence(), counter);
}
