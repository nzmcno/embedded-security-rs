#![no_main]

use embedded_sec_wifi_security_profile::{parse_rsne, parse_wpa_ie, MAX_LISTED_SUITES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(rsne) = parse_rsne(data) {
        assert_eq!(rsne.version, 1);
        assert!(rsne.trailing_len <= data.len());
        if let Some(list) = rsne.pairwise_ciphers {
            assert!(list.stored_count() <= MAX_LISTED_SUITES);
            assert_eq!(list.iter().count(), list.stored_count());
        }
        if let Some(list) = rsne.akm_suites {
            assert!(list.stored_count() <= MAX_LISTED_SUITES);
        }
    }
    if let Ok(wpa) = parse_wpa_ie(data) {
        assert_eq!(wpa.version, 1);
        assert!(data.starts_with(&[0x00, 0x50, 0xf2, 0x01]));
    }
});
