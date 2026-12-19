//! Fuzz ATS parsing. Asserts: no panic, TL accounting holds.
#![no_main]

use embedded_sec_rfid_format_inspect::parse_ats;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ats) = parse_ats(data) {
        assert_eq!(ats.trailing_len() + usize::from(ats.tl()), data.len());
        let _ = (ats.fsc(), ats.tb1().fwt_us(), ats.tb1().sfgt_us(), ats.ta1().max_pcd_to_picc_kbps());
    }
});
