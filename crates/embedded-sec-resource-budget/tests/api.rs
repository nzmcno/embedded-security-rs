//! Integration tests through the public API.

use embedded_sec_resource_budget::{
    registry::is_valid_name, Account, Budget, CounterRegistry, Deadline, Error, Exhausted, Gauge,
    Resource, TokenBucket, WorkMeter,
};

/// A phase helper generic over any account, as firmware would write it.
fn run_phase<A: Account>(acct: &mut A, items: u64) -> Result<u64, Exhausted> {
    let mut done = 0;
    for _ in 0..items {
        acct.try_charge(1)?;
        done += 1;
    }
    Ok(done)
}

#[test]
fn session_with_nested_phases() {
    let mut session = Budget::new(Resource::Operations, 10);
    {
        let mut discovery = session.sub_budget(6);
        assert_eq!(run_phase(&mut discovery, 4), Ok(4));
        {
            let mut deep = discovery.sub_budget(10);
            // limited by discovery's remaining 2
            assert_eq!(
                run_phase(&mut deep, 5),
                Err(Exhausted::new(Resource::Operations, 1, 0))
            );
            assert_eq!(deep.used(), 2);
        }
        assert_eq!(discovery.used(), 6);
    }
    assert_eq!(session.used(), 6);
    assert_eq!(session.remaining(), 4);
    let mut export = session.sub_budget(100);
    assert_eq!(run_phase(&mut export, 10), Err(Exhausted::new(Resource::Operations, 1, 0)));
    assert_eq!(export.used(), 4);
}

#[test]
fn exhausted_converts_into_error() {
    fn op(b: &mut Budget) -> Result<(), Error> {
        b.try_consume(2)?;
        Ok(())
    }
    let mut b = Budget::new(Resource::Bytes, 1);
    assert_eq!(
        op(&mut b),
        Err(Error::Exhausted(Exhausted::new(Resource::Bytes, 2, 1)))
    );
}

#[test]
fn deadline_and_meter_bound_a_loop() {
    let deadline = Deadline::new(100, 50);
    let mut meter = WorkMeter::new(1_000);
    let mut now = 100;
    let mut iterations = 0u32;
    loop {
        if deadline.check(now).is_err() || meter.step().is_err() {
            break;
        }
        iterations += 1;
        now += 1; // simulated clock: 1 ms per iteration
    }
    // elapsed 0..=50 inclusive is allowed: 51 iterations.
    assert_eq!(iterations, 51);
    assert_eq!(meter.spent(), 51);
}

#[test]
fn registry_snapshot_with_gauge_peak() {
    let mut reg = CounterRegistry::<4>::new();
    let rx = reg.register("rx").unwrap();
    let peak_id = reg.register("queue.peak").unwrap();
    let mut queue = Gauge::new();
    for depth in [1u64, 4, 2, 7, 3] {
        queue.set(depth);
        reg.increment(rx).unwrap();
    }
    reg.add(peak_id, queue.peak()).unwrap();
    let mut out = String::new();
    reg.write_snapshot(&mut out).unwrap();
    assert_eq!(out, "rx=5\nqueue.peak=7\n");
    assert!(is_valid_name("queue.peak"));
}

#[test]
fn token_bucket_limits_exports() {
    let mut bucket = TokenBucket::new(2, 1_000, 0).unwrap();
    let mut sent = 0;
    for t in (0..3_000).step_by(100) {
        if bucket.try_acquire(t, 1).is_ok() {
            sent += 1;
        }
    }
    // 2 at t=0..100, then one at 1000 and one at 2000.
    assert_eq!(sent, 4);
}
