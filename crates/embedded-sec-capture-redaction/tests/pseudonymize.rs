//! Keyed pseudonymisation (feature `pseudonymize`).
#![cfg(feature = "pseudonymize")]

mod common;

use common::*;
use embedded_sec_capture_redaction::{IpAction, PseudonymKey, RedactionPolicy, Redactor};

#[test]
fn same_key_same_pseudonyms_across_frames() {
    let key = PseudonymKey::new([0x11; 32]);
    let r = Redactor::with_key(RedactionPolicy::pseudonymous(), &key);
    let mut a = eth_ipv4_udp();
    let mut b = eth_ipv4_udp();
    let ra = r.ethernet(&mut a);
    r.ethernet(&mut b);
    assert_eq!(a, b);
    assert_eq!(ra.pseudonymize_fallbacks, 0);
    assert_eq!(ra.mac_addresses_masked, 2);
    assert_eq!(ra.ip_addresses_masked, 2);
    // Pseudonyms differ from the originals (probability of a match ~2^-46 for
    // MACs; the inputs are fixed, so this is deterministic for this key).
    assert_ne!(&a[6..12], &MAC_A);
    // U/L bit set, I/G bit kept (MAC_A is unicast).
    assert_eq!(a[6] & 0x03, 0x02);
}

#[test]
fn different_keys_differ() {
    let k1 = PseudonymKey::new([0x11; 32]);
    let k2 = PseudonymKey::new([0x22; 32]);
    let mut a = eth_ipv4_udp();
    let mut b = eth_ipv4_udp();
    Redactor::with_key(RedactionPolicy::pseudonymous(), &k1).ethernet(&mut a);
    Redactor::with_key(RedactionPolicy::pseudonymous(), &k2).ethernet(&mut b);
    assert_ne!(&a[26..34], &b[26..34]);
}

#[test]
fn source_and_destination_get_distinct_pseudonyms() {
    let key = PseudonymKey::new([0x33; 32]);
    let mut f = eth_ipv4_udp();
    Redactor::with_key(RedactionPolicy::pseudonymous(), &key).ethernet(&mut f);
    assert_ne!(&f[0..6], &f[6..12]);
    assert_ne!(&f[26..30], &f[30..34]);
}

#[test]
fn prefix_is_kept_with_keyed_host_bits() {
    let key = PseudonymKey::new([0x44; 32]);
    let mut p = RedactionPolicy::pseudonymous();
    p.ipv4 = IpAction::Pseudonymize { keep_prefix: 24 };
    let mut f = eth_ipv4_udp();
    Redactor::with_key(p, &key).ethernet(&mut f);
    assert_eq!(&f[26..29], &[192, 0, 2]);
    assert_eq!(&f[30..33], &[198, 51, 100]);
}

#[test]
fn without_key_pseudonymous_policy_falls_back_to_zero() {
    let mut f = eth_ipv4_udp();
    let r = Redactor::new(RedactionPolicy::pseudonymous()).ethernet(&mut f);
    assert_eq!(r.pseudonymize_fallbacks, 4);
    assert_eq!(&f[26..34], &[0; 8]);
    assert_eq!(&f[6..12], &[0x02, 0, 0, 0, 0, 0]);
}

#[test]
fn broadcast_not_pseudonymised() {
    let key = PseudonymKey::new([0x55; 32]);
    let mut f = ethernet_header(BROADCAST, MAC_A, 0x0800);
    f.extend(ipv4_header(17, 28, 0));
    f.extend(udp_header());
    Redactor::with_key(RedactionPolicy::pseudonymous(), &key).ethernet(&mut f);
    assert_eq!(&f[0..6], &BROADCAST);
}

#[test]
fn redactor_debug_hides_key() {
    let key = PseudonymKey::new([0x66; 32]);
    let r = Redactor::with_key(RedactionPolicy::strict(), &key);
    let text = format!("{r:?}");
    assert!(text.contains("keyed: true"));
    assert!(!text.contains("102")); // 0x66
}
