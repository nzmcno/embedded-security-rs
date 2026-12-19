//! Bounds a simulated assessment session: total operations, a per-phase
//! sub-budget, a deadline, a parser step meter, diagnostic counters and an
//! export rate limit. Time is simulated; nothing touches hardware.
//!
//! Not executed in the authoring phase.

use embedded_sec_resource_budget::{
    Budget, CounterRegistry, Deadline, Error, Resource, TokenBucket, WorkMeter,
};

fn parse_frame(frame: &[u8], meter: &mut WorkMeter) -> Result<usize, Error> {
    let mut elements = 0;
    for _byte in frame {
        meter.step()?; // adversarial frames cannot force unbounded work
        elements += 1;
    }
    Ok(elements)
}

fn main() -> Result<(), Error> {
    let mut counters = CounterRegistry::<4>::new();
    let frames = counters.register("frames")?;
    let rejected = counters.register("frames.rejected")?;
    let exported = counters.register("exports")?;

    let mut session = Budget::new(Resource::Operations, 100);
    let deadline = Deadline::new(0, 5_000);
    let mut exports = TokenBucket::new(1, 1_000, 0)?;

    let synthetic_frames: [&[u8]; 3] = [&[1, 2, 3], &[0; 64], &[9]];
    let mut now_ms = 0;
    {
        let mut phase = session.sub_budget(10);
        for frame in synthetic_frames {
            deadline.check(now_ms)?;
            phase.try_consume(1)?;
            counters.increment(frames)?;
            let mut meter = WorkMeter::new(32);
            if parse_frame(frame, &mut meter).is_err() {
                counters.increment(rejected)?;
            }
            if exports.try_acquire(now_ms, 1).is_ok() {
                counters.increment(exported)?;
            }
            now_ms += 400;
        }
    }

    let mut out = String::new();
    counters
        .write_snapshot(&mut out)
        .expect("writing to a String cannot fail");
    print!("{out}");
    println!("session used {} of {}", session.used(), session.limit());
    Ok(())
}
