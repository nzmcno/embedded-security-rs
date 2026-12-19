//! Fuzz target: arbitrary bytes through the reader, option iterator,
//! analyzer and server table. Asserts "no panic" plus cheap invariants.
//! Inputs shorter than 240 octets are also tried with a valid magic cookie
//! spliced in so the option parser is reached.
#![no_main]

use embedded_sec_dhcp_observation::{
    analyze_segment, Limits, Message, Policy, ServerTable, MAGIC_COOKIE, MIN_MESSAGE_LEN,
};
use libfuzzer_sys::fuzz_target;

fn exercise(data: &[u8]) {
    let mut table = ServerTable::<4>::new();
    let report = analyze_segment::<16, 4>(data, &Policy::default(), &mut table, 0);
    assert!(report.len() <= 16);
    assert!(table.len() <= 4);
    if let Ok(msg) = Message::parse(data, Limits::default()) {
        assert!(msg.client_hw_addr().len() <= 16);
        for option in msg.options().flatten() {
            let _ = option.view();
        }
        let _ = msg.summary();
    }
}

fuzz_target!(|data: &[u8]| {
    exercise(data);
    if data.len() >= MIN_MESSAGE_LEN {
        let mut patched = data.to_vec();
        if let Some(cookie) = patched.get_mut(236..240) {
            cookie.copy_from_slice(&MAGIC_COOKIE);
        }
        exercise(&patched);
    }
});
