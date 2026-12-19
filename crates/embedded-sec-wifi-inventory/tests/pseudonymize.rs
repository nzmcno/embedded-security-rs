//! Integration tests for the `pseudonymize` feature. Keys are synthetic test
//! values, not secrets.
#![cfg(feature = "pseudonymize")]

use embedded_sec_wifi_inventory::{
    ApObservation, Bssid, ExportPolicy, Inventory, PseudonymKey, Pseudonymizer, Ssid, KEY_LEN,
    TOKEN_LEN,
};

#[test]
fn export_with_tokens_correlates_without_raw_identifiers() {
    let pseudonymizer = Pseudonymizer::new(PseudonymKey::new([0x5a; KEY_LEN]));
    let mut inv: Inventory<4> = Inventory::default();
    let bssid = Bssid::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let ssid = Ssid::new(b"lab-ap-1").expect("ssid");
    inv.observe(&ApObservation::new(bssid, ssid, 6, -55, 0))
        .expect("room");

    let entry = inv.iter().next().expect("one entry");
    let exported = entry.export(&ExportPolicy::minimal());
    let bssid_token = pseudonymizer.bssid_token(&entry.bssid()).expect("hmac");
    let ssid_token = pseudonymizer.ssid_token(entry.ssid()).expect("hmac");

    // Same identifiers seen again give the same tokens (linkable by design).
    assert_eq!(pseudonymizer.bssid_token(&bssid), Ok(bssid_token));
    assert_eq!(pseudonymizer.ssid_token(&ssid), Ok(ssid_token));
    assert_eq!(bssid_token.as_bytes().len(), TOKEN_LEN);
    assert_ne!(bssid_token, ssid_token);

    // The export itself still carries no SSID.
    assert_eq!(exported.ssid, None);
}

#[test]
fn key_rotation_breaks_linkage() {
    let bssid = Bssid::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let a = Pseudonymizer::new(PseudonymKey::new([0x01; KEY_LEN]));
    let b = Pseudonymizer::new(PseudonymKey::new([0x02; KEY_LEN]));
    assert_ne!(a.bssid_token(&bssid), b.bssid_token(&bssid));
}

#[test]
fn hidden_ssid_tokens_differ_by_length() {
    let p = Pseudonymizer::new(PseudonymKey::new([0x03; KEY_LEN]));
    let empty = p.ssid_token(&Ssid::empty()).expect("hmac");
    let zeros = p.ssid_token(&Ssid::new(&[0u8; 8]).expect("ssid")).expect("hmac");
    assert_ne!(empty, zeros);
}

#[test]
fn key_debug_is_redacted() {
    let key = PseudonymKey::new([0x42; KEY_LEN]);
    assert_eq!(format!("{key:?}"), "PseudonymKey([REDACTED])");
}
