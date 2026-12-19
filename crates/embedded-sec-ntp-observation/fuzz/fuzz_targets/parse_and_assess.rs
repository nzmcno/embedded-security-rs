//! Fuzz target: arbitrary datagrams (and timestamps taken from the input
//! tail) must never panic decoding, trailer walking or assessment.
#![no_main]

use embedded_sec_ntp_observation::{
    assess, Exchange, NtpMessage, NtpPolicy, Timestamp, MAX_EXTENSION_FIELDS,
};
use libfuzzer_sys::fuzz_target;

fn tail_u64(data: &[u8], from_end: usize) -> u64 {
    let start = data.len().saturating_sub(from_end);
    data.get(start..)
        .and_then(|s| s.first_chunk::<8>())
        .map_or(0, |c| u64::from_be_bytes(*c))
}

fn fuzz_target_body(data: &[u8]) {
    let Ok(msg) = NtpMessage::parse(data) else {
        return;
    };
    let ex = Exchange::new(Timestamp(tail_u64(data, 16)), Timestamp(tail_u64(data, 8)));
    let _ = assess(&msg, Some(&ex), &NtpPolicy::new(), |_| {});
    let _ = assess(&msg, None, &NtpPolicy::new().with_max_abs_offset_ms(0), |_| {});
    if let NtpMessage::Time(t) = msg {
        let s = t.trailer_summary();
        assert!(usize::from(s.extension_fields) <= MAX_EXTENSION_FIELDS);
        assert!(t.extension_fields().count() <= MAX_EXTENSION_FIELDS);
        let _ = t.transmit_ts.to_unix_seconds_near(i64::from(t.stratum) << 40);
        let _ = t.transmit_ts.to_unix_seconds(i32::from(t.poll));
    }
}

fuzz_target!(|data: &[u8]| fuzz_target_body(data));
