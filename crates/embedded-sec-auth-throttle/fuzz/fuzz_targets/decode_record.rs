//! Fuzz target: the record decoder never panics, accepted records encode to the
//! same bytes, and a throttle restored from any accepted record keeps working.
//!
//! The checksum stops most mutated inputs. Seed the corpus with real records.
#![no_main]

use embedded_sec_auth_throttle::{Limits, Now, StoredState, Throttle, RECORD_LEN};
use libfuzzer_sys::fuzz_target;

fn exercise<const B: usize>(record: &[u8], uptime: u64, wall: u64) {
    let Ok(state) = StoredState::<B>::decode(record) else {
        return;
    };
    let mut throttle = Throttle::restore(Limits::default(), state, Now::uptime(0));
    assert_eq!(throttle.record().as_bytes().as_slice(), record);

    let now = Now::uptime(uptime).with_trusted_wall_clock(wall);
    for bucket in 0..=B {
        let allowed = throttle.check(bucket, now).is_ok();
        match throttle.begin(bucket, now) {
            Ok(pending) => {
                assert!(allowed);
                pending.confirm_persisted().fail();
                assert!(throttle.failures(bucket).is_some_and(|failures| failures > 0));
            }
            Err(_) => assert!(!allowed),
        }
    }
}

fuzz_target!(|input: (u64, u64, Vec<u8>)| {
    let (uptime, wall, bytes) = input;
    exercise::<1>(&bytes, uptime, wall);
    exercise::<3>(&bytes, uptime, wall);
    exercise::<8>(&bytes, uptime, wall);
    if let Some((first, second)) = bytes.split_at_checked(RECORD_LEN) {
        let _ = StoredState::<1>::decode_newest(first, second);
    }
});
