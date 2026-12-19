//! Property tests: redaction never panics, never grows a frame, and is
//! idempotent for the strict policy.

mod common;

use embedded_sec_capture_redaction::{
    FallbackAction, IpAction, MacAction, PayloadAction, RedactionPolicy, RedactionReport, Redactor,
};
use proptest::prelude::*;

fn policies() -> impl Strategy<Value = RedactionPolicy> {
    (
        prop_oneof![
            Just(MacAction::Keep),
            Just(MacAction::ZeroAll),
            Just(MacAction::KeepOui),
            Just(MacAction::Pseudonymize)
        ],
        any::<bool>(),
        prop_oneof![
            Just(IpAction::Keep),
            any::<u8>().prop_map(IpAction::MaskToPrefix),
            any::<u8>().prop_map(|p| IpAction::Pseudonymize { keep_prefix: p })
        ],
        prop_oneof![Just(PayloadAction::Keep), Just(PayloadAction::Zero), Just(PayloadAction::Truncate)],
        prop_oneof![Just(FallbackAction::Truncate), Just(FallbackAction::Zero), Just(FallbackAction::Drop)],
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(mac, preserve, ip, payload, unparsed, recompute, zero_udp)| {
            let mut p = RedactionPolicy::strict();
            p.mac = mac;
            p.preserve_mac_flag_bits = preserve;
            p.ipv4 = ip;
            p.ipv6 = ip;
            p.payload = payload;
            p.unparsed = unparsed;
            p.recompute_ipv4_checksum = recompute;
            p.zero_udp_checksum_ipv4 = zero_udp;
            p
        })
}

fn check(report: &RedactionReport, len: usize) {
    assert_eq!(report.original_len, len);
    assert!(report.new_len <= len);
    if let Some(u) = report.unparsed {
        assert!(u.offset <= len);
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
        policy in policies(),
    ) {
        let r = Redactor::new(policy);
        let len = bytes.len();
        let mut f = bytes.clone();
        check(&r.ethernet(&mut f), len);
        let mut f = bytes.clone();
        check(&r.ieee80211(&mut f), len);
        let mut f = bytes.clone();
        check(&r.radiotap(&mut f), len);
        let mut f = bytes;
        check(&r.raw_ip(&mut f), len);
    }

    #[test]
    fn mutated_valid_frames_never_panic(
        idx in 0usize..64,
        val in any::<u8>(),
        cut in 0usize..=64,
        policy in policies(),
    ) {
        let r = Redactor::new(policy);
        for base in [common::eth_ipv4_udp(), common::wifi_data_ipv4_udp()] {
            let mut f = base;
            if let Some(b) = f.get_mut(idx) {
                *b = val;
            }
            f.truncate(cut);
            let len = f.len();
            let mut g = f.clone();
            check(&r.ethernet(&mut g), len);
            check(&r.ieee80211(&mut f), len);
        }
    }

    #[test]
    fn strict_is_idempotent(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        let r = Redactor::new(RedactionPolicy::strict());
        let mut once = bytes;
        let first = r.ethernet(&mut once);
        once.truncate(first.new_len);
        let mut twice = once.clone();
        let second = r.ethernet(&mut twice);
        twice.truncate(second.new_len);
        prop_assert_eq!(once, twice);
    }
}
