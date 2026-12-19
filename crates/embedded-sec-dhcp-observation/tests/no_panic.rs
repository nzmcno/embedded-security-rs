//! Property tests: arbitrary input never panics; option iteration stays
//! inside the message.

use embedded_sec_dhcp_observation::{
    analyze, analyze_segment, Limits, Message, Policy, ServerTable, MAGIC_COOKIE,
};
use proptest::prelude::*;

/// 240-octet header with a valid cookie followed by arbitrary option bytes,
/// so the option parser (not just the cookie check) is exercised.
fn with_cookie(header: &[u8], options: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    for (dst, src) in m.iter_mut().zip(header.iter()) {
        *dst = *src;
    }
    m[236..240].copy_from_slice(&MAGIC_COOKIE);
    m.extend_from_slice(options);
    m
}

proptest! {
    #[test]
    fn analyze_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..800)) {
        let r = analyze::<8>(&bytes, &Policy::default());
        prop_assert!(r.len() <= 8);
    }

    #[test]
    fn analyze_never_panics_with_valid_cookie(
        header in proptest::collection::vec(any::<u8>(), 0..236),
        options in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let m = with_cookie(&header, &options);
        let _ = analyze::<16>(&m, &Policy::default());
        let mut table = ServerTable::<2>::new();
        let _ = analyze_segment::<4, 2>(&m, &Policy::default(), &mut table, 0);
        prop_assert!(table.len() <= 2);
    }

    #[test]
    fn options_stay_within_message(
        header in proptest::collection::vec(any::<u8>(), 0..236),
        options in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let m = with_cookie(&header, &options);
        let msg = Message::parse(&m, Limits::default()).unwrap();
        let mut total = 0usize;
        for o in msg.options().flatten() {
            total += o.data.len() + 2;
            let _ = o.view();
        }
        // options + file + sname
        prop_assert!(total <= options.len() + 128 + 64);
        let _ = msg.summary();
    }
}
