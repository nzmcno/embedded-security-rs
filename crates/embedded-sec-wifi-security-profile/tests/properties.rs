//! Property tests: arbitrary input never panics; parse/assess invariants.

use embedded_sec_wifi_security_profile::{
    assess, parse_rsne, parse_wpa_ie, AkmSuite, SecurityPolicy, SecurityProfile, MAX_LISTED_SUITES,
};
use proptest::prelude::*;

/// Encodes an RSNE body from parts (CCMP-128 group cipher).
fn encode_rsne(pairwise: &[u8], akms: &[u8], caps: u16) -> Vec<u8> {
    let mut v = vec![0x01, 0x00, 0x00, 0x0f, 0xac, 0x04];
    v.extend_from_slice(&u16::try_from(pairwise.len()).unwrap().to_le_bytes());
    for t in pairwise {
        v.extend_from_slice(&[0x00, 0x0f, 0xac, *t]);
    }
    v.extend_from_slice(&u16::try_from(akms.len()).unwrap().to_le_bytes());
    for t in akms {
        v.extend_from_slice(&[0x00, 0x0f, 0xac, *t]);
    }
    v.extend_from_slice(&caps.to_le_bytes());
    v
}

proptest! {
    #[test]
    fn parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(r) = parse_rsne(&data) {
            prop_assert_eq!(r.version, 1);
            prop_assert!(r.trailing_len <= data.len());
        }
        let _ = parse_wpa_ie(&data);
    }

    #[test]
    fn assess_never_panics_and_counts_are_consistent(
        cap in any::<u16>(),
        ies in proptest::collection::vec(any::<u8>(), 0..600),
        max in 0u16..300,
    ) {
        let mut policy = SecurityPolicy::recommended();
        policy.max_elements = max;
        let a = assess::<4>(cap, &ies, &policy);
        prop_assert_eq!(
            usize::from(a.finding_count()),
            a.findings().len() + usize::from(a.dropped())
        );
        for f in a.findings() {
            prop_assert!(Some(f.severity) <= a.highest_severity());
        }
    }

    #[test]
    fn rsne_round_trip_from_parts(
        pairwise in proptest::collection::vec(0u8..=13, 0..20),
        akms in proptest::collection::vec(0u8..=30, 0..20),
        caps in any::<u16>(),
    ) {
        let body = encode_rsne(&pairwise, &akms, caps);
        let r = parse_rsne(&body).unwrap();
        let pw = r.pairwise_ciphers.unwrap();
        prop_assert_eq!(usize::from(pw.declared_count()), pairwise.len());
        prop_assert_eq!(pw.stored_count(), pairwise.len().min(MAX_LISTED_SUITES));
        prop_assert_eq!(pw.overflowed(), pairwise.len() > MAX_LISTED_SUITES);
        let ak = r.akm_suites.unwrap();
        prop_assert_eq!(usize::from(ak.declared_count()), akms.len());
        // Every declared AKM is in the set, even beyond list capacity.
        for t in &akms {
            let suite = AkmSuite::from_rsn_selector(
                embedded_sec_wifi_security_profile::SuiteSelector::new([0x00, 0x0f, 0xac], *t),
            );
            prop_assert!(r.akm_set.contains(suite));
        }
        prop_assert_eq!(r.capabilities.unwrap().bits(), caps);
        prop_assert_eq!(r.trailing_len, 0);
    }

    #[test]
    fn sae_without_psk_is_wpa3_personal(caps in any::<u16>()) {
        let body = encode_rsne(&[4], &[8], caps);
        let mut ies = vec![48u8, u8::try_from(body.len()).unwrap()];
        ies.extend_from_slice(&body);
        let a = assess::<8>(0x0011, &ies, &SecurityPolicy::recommended());
        prop_assert_eq!(a.profile(), SecurityProfile::Wpa3Personal);
    }
}
