#![no_main]
//! First byte selects delimiter/policy/redaction; the rest is fed in chunks whose sizes come
//! from the data itself. Asserts no panic, bounded records and forward progress.

use embedded_sec_serial_records::{
    Delimiter, LineConfig, LineFramer, OverflowPolicy, Redaction, TrafficMonitor,
};
use libfuzzer_sys::fuzz_target;

const SECRETS: &[&[u8]] = &[b"password=", b"token=", b"k"];
const N: usize = 24;

fuzz_target!(|data: &[u8]| {
    let Some((&control, stream)) = data.split_first() else {
        return;
    };
    let delimiter = match control % 6 {
        0 => Delimiter::Lf,
        1 => Delimiter::CrLf,
        2 => Delimiter::Cr,
        3 => Delimiter::Nul,
        4 => Delimiter::AnyNewline,
        _ => Delimiter::Byte(control),
    };
    let mut config = LineConfig::new(delimiter);
    if control & 0x08 != 0 {
        config = config.with_overflow(OverflowPolicy::Split);
    }
    if control & 0x10 != 0 {
        let r = Redaction::new(SECRETS)
            .expect("static patterns are valid")
            .ascii_case_insensitive(control & 0x20 != 0)
            .with_terminators(if control & 0x40 != 0 { &b""[..] } else { &b" \t"[..] });
        config = config.with_redaction(r);
    }
    let mut framer = LineFramer::<N>::new(config).expect("N > 0");
    let mut traffic = TrafficMonitor::new(10, 100).expect("non-zero");

    let mut rest = stream;
    let mut now = 0u64;
    while !rest.is_empty() {
        let take = (usize::from(rest[0]) % 7 + 1).min(rest.len());
        let (chunk, tail) = rest.split_at(take);
        now = now.wrapping_add(u64::from(chunk[0]));
        traffic.observe(chunk.len(), now);
        let mut sub = chunk;
        while !sub.is_empty() {
            let (used, record) = framer.poll(sub, now);
            assert!(used > 0 || record.is_some());
            if let Some(r) = record {
                assert!(r.data.len() <= N);
            }
            sub = &sub[used..];
        }
        rest = tail;
    }
    if let Some(r) = framer.flush(now) {
        assert!(r.data.len() <= N);
    }
    let d = framer.diagnostics();
    assert!(d.garbage_permille() <= 1000);
});
