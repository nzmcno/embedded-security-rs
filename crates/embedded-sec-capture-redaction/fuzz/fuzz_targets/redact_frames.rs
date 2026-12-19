#![no_main]
//! Runs every entry point with several policies over arbitrary bytes.
//! Invariants: no panic, the frame never grows, the fallback offset lies within
//! the frame, and with `FallbackAction::Drop` a dropped frame is all zeros.

use embedded_sec_capture_redaction::{
    FallbackAction, PayloadAction, PseudonymKey, RedactionPolicy, RedactionReport, Redactor,
};
use libfuzzer_sys::fuzz_target;

fn check(r: &RedactionReport, frame: &[u8], policy: &RedactionPolicy) {
    assert!(r.new_len <= frame.len());
    assert_eq!(r.original_len, frame.len());
    if let Some(u) = r.unparsed {
        assert!(u.offset <= frame.len());
        if policy.unparsed == FallbackAction::Drop {
            assert_eq!(r.new_len, 0);
            assert!(frame.iter().all(|&b| b == 0));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let key = PseudonymKey::new([0x5A; 32]);
    let mut zero_drop = RedactionPolicy::network_prefixes();
    zero_drop.payload = PayloadAction::Zero;
    zero_drop.unparsed = FallbackAction::Drop;
    let mut keep_zero = RedactionPolicy::pseudonymous();
    keep_zero.payload = PayloadAction::Keep;
    keep_zero.unparsed = FallbackAction::Zero;
    let redactors = [
        Redactor::new(RedactionPolicy::strict()),
        Redactor::new(zero_drop),
        Redactor::with_key(keep_zero, &key),
    ];
    for r in &redactors {
        let mut f = data.to_vec();
        let rep = r.ethernet(&mut f);
        check(&rep, &f, r.policy());
        let mut f = data.to_vec();
        let rep = r.ieee80211(&mut f);
        check(&rep, &f, r.policy());
        let mut f = data.to_vec();
        let rep = r.radiotap(&mut f);
        check(&rep, &f, r.policy());
        let mut f = data.to_vec();
        let rep = r.raw_ip(&mut f);
        check(&rep, &f, r.policy());
    }
});
