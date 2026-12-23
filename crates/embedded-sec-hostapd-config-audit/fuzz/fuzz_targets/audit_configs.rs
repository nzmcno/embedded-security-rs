#![no_main]

//! Audits the input as both files and compares some results with a simple reading
//! of the lines.

use embedded_sec_hostapd_config_audit::{
    audit_hostapd, audit_wpa_supplicant, FindingKind, Findings,
};
use libfuzzer_sys::fuzz_target;

fn check(all: &Findings<256>, few: &Findings<1>, lines: usize) {
    for finding in all.iter() {
        assert!(finding.to_string().contains(finding.kind.code()));
        assert!(finding.location.line().unwrap_or(1) as usize <= lines);
    }
    assert_eq!(few.len() + few.dropped(), all.len() + all.dropped());
    assert_eq!(few.highest_severity(), all.highest_severity());
}

fuzz_target!(|text: &[u8]| {
    let lines = || text.split(|byte| *byte == b'\n');
    let access_point = audit_hostapd(text);
    check(&access_point, &audit_hostapd(text), lines().count());
    let client = audit_wpa_supplicant(text);
    check(&client, &audit_wpa_supplicant(text), lines().count());

    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    for findings in [&access_point, &client] {
        if let Some(found) = findings.contains(FindingKind::Utf16) {
            assert_eq!(found, is_utf16);
        }
    }
    // Without the letters `wpa` or a driver, no network is protected.
    let has = |part: &[u8]| text.windows(part.len()).any(|window| window == part);
    if !is_utf16 && !has(b"wpa=") && !has(b"driver=") && access_point.dropped() == 0 {
        let is_reported = [
            FindingKind::Open,
            FindingKind::OpenDespiteSettings,
            FindingKind::Wep,
            FindingKind::Dot1xWithoutWpa,
        ]
        .into_iter()
        .any(|kind| access_point.contains(kind) == Some(true));
        assert!(is_reported);
    }
});
