//! IEEE 802.11 and radiotap redaction through the public API.
//!
//! Frame Control octet 0 = subtype << 4 | type << 2 | protocol version;
//! octet 1 flags: 0x01 ToDS, 0x02 FromDS, 0x40 Protected, 0x80 +HTC/Order
//! (IEEE 802.11-2020 §9.2.4.1).

mod common;

use common::*;
use embedded_sec_capture_redaction::{
    ipv4_header_checksum, Layer, PayloadAction, RedactionPolicy, Redactor, UnparsedReason,
};

fn strict() -> Redactor<'static> {
    Redactor::new(RedactionPolicy::strict())
}

const MASKED_LOCAL: [u8; 6] = [0x02, 0, 0, 0, 0, 0];

#[test]
fn data_frame_llc_ipv4_udp() {
    let mut f = wifi_data_ipv4_udp();
    assert_eq!(f.len(), 64);
    let r = strict().ieee80211(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 60, "payload after UDP removed");
    assert_eq!(&f[4..10], &MASKED_LOCAL);
    assert_eq!(&f[10..16], &MASKED_LOCAL, "0x06 keeps only I/G and U/L bits -> 0x02");
    assert_eq!(&f[16..22], &MASKED_LOCAL);
    assert_eq!(&f[44..52], &[0; 8]);
    assert_eq!(&f[42..44], &[0x7A, 0xCD]);
    assert_eq!(ipv4_header_checksum(&f[32..52]), Some(0x7ACD));
    assert_eq!(r.mac_addresses_masked, 3);
    assert_eq!(r.ip_addresses_masked, 2);
}

fn four_address_qos_header(qos0: u8) -> Vec<u8> {
    let mut f = vec![0x88, 0x03, 0x00, 0x00]; // QoS Data (subtype 8), ToDS | FromDS
    f.extend_from_slice(&MAC_A); // addr1 (RA)
    f.extend_from_slice(&MAC_B); // addr2 (TA)
    f.extend_from_slice(&MAC_C); // addr3 (DA)
    f.extend_from_slice(&[0x20, 0x00]); // sequence control
    f.extend_from_slice(&MAC_A); // addr4 (SA)
    f.extend_from_slice(&[qos0, 0x00]); // QoS control
    f
}

#[test]
fn four_address_qos_non_llc_body_is_unsupported() {
    let mut f = four_address_qos_header(0x00);
    f.extend_from_slice(&[0x01, 0x02, 0x03]);
    let r = strict().ieee80211(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Llc, UnparsedReason::Unsupported, 32));
    assert_eq!(r.new_len, 32);
    assert_eq!(r.mac_addresses_masked, 4);
    assert_eq!(&f[24..30], &MASKED_LOCAL, "addr4 masked");
}

#[test]
fn four_address_qos_with_llc_ipv6() {
    let mut f = four_address_qos_header(0x00);
    f.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x86, 0xDD]);
    f.extend(ipv6_header(17, 8));
    f.extend(udp_header());
    let r = strict().ieee80211(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 32 + 8 + 40 + 8);
    assert_eq!(r.ip_addresses_masked, 2);
}

#[test]
fn amsdu_body_is_unsupported() {
    let mut f = vec![0x88, 0x01, 0x00, 0x00]; // QoS Data, ToDS
    f.extend_from_slice(&MAC_A);
    f.extend_from_slice(&MAC_B);
    f.extend_from_slice(&MAC_C);
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(&[0x80, 0x00]); // QoS control: A-MSDU Present
    f.extend_from_slice(&[0u8; 14]); // would-be A-MSDU subframe header (DA, SA, length)
    let r = strict().ieee80211(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Ieee80211, UnparsedReason::Unsupported, 26));
    assert_eq!(r.new_len, 26);
}

#[test]
fn qos_with_htc_header_length() {
    // QoS Data with Order bit: 26 + 4 (HT Control) = 30-byte header, empty body.
    let mut f = vec![0x88, 0x81, 0x00, 0x00];
    f.extend_from_slice(&MAC_A);
    f.extend_from_slice(&MAC_B);
    f.extend_from_slice(&MAC_C);
    f.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // seq, QoS
    f.extend_from_slice(&[0x00; 4]); // HT Control
    let r = strict().ieee80211(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 30);
    // One byte short of the HT Control field is a truncated header.
    let mut short = f[..29].to_vec();
    let r = strict().ieee80211(&mut short);
    assert_eq!(r.unparsed.map(|u| (u.reason, u.offset)), Some((UnparsedReason::Truncated, 0)));
    assert_eq!(r.new_len, 0);
}

#[test]
fn protected_body_is_payload() {
    let mut f = vec![0x08, 0x41, 0x00, 0x00]; // Data, ToDS | Protected
    f.extend_from_slice(&MAC_A);
    f.extend_from_slice(&MAC_B);
    f.extend_from_slice(&MAC_C);
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(&[0x11; 16]); // security header + ciphertext (synthetic)
    let r = strict().ieee80211(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 24);

    let mut p = RedactionPolicy::strict();
    p.payload = PayloadAction::Keep;
    let mut g = f.clone();
    let r = Redactor::new(p).ieee80211(&mut g);
    assert_eq!(r.new_len, 40);
    assert_eq!(&g[24..40], &[0x11; 16]);
}

#[test]
fn null_data_has_no_body() {
    let mut f = vec![0x48, 0x01, 0x00, 0x00]; // Null (subtype 4), ToDS
    f.extend_from_slice(&MAC_A);
    f.extend_from_slice(&MAC_B);
    f.extend_from_slice(&MAC_C);
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(&[0xAB; 4]); // FCS
    let r = strict().ieee80211(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 24);
}

#[test]
fn ack_and_rts() {
    let mut ack = vec![0xD4, 0x00, 0x00, 0x00]; // ACK (control subtype 13)
    ack.extend_from_slice(&MAC_A);
    ack.extend_from_slice(&[0xAB; 4]); // FCS
    let r = strict().ieee80211(&mut ack);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 10);
    assert_eq!(r.mac_addresses_masked, 1);
    assert_eq!(&ack[4..10], &MASKED_LOCAL);

    let mut rts = vec![0xB4, 0x00, 0x10, 0x00]; // RTS (control subtype 11)
    rts.extend_from_slice(&MAC_A);
    rts.extend_from_slice(&MAC_B);
    let r = strict().ieee80211(&mut rts);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 16);
    assert_eq!(r.mac_addresses_masked, 2);
}

#[test]
fn unsupported_control_subtype() {
    let mut f = vec![0x74, 0x00, 0x00, 0x00]; // Control Wrapper (subtype 7)
    f.extend_from_slice(&MAC_A);
    let r = strict().ieee80211(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Ieee80211, UnparsedReason::Unsupported, 4));
    assert_eq!(r.new_len, 4, "addr1 removed by the fallback");
}

fn beacon() -> Vec<u8> {
    let mut f = vec![0x80, 0x00, 0x00, 0x00]; // Beacon (management subtype 8)
    f.extend_from_slice(&BROADCAST); // addr1 (DA)
    f.extend_from_slice(&MAC_C); // addr2 (SA)
    f.extend_from_slice(&MAC_C); // addr3 (BSSID)
    f.extend_from_slice(&[0x00, 0x00]); // sequence control
    f.extend_from_slice(&[0; 8]); // timestamp
    f.extend_from_slice(&[0x64, 0x00]); // beacon interval
    f.extend_from_slice(&[0x01, 0x00]); // capability
    f.extend_from_slice(&[0x00, 0x07]); // SSID element, length 7
    f.extend_from_slice(b"example"); // synthetic SSID
    f
}

#[test]
fn beacon_body_removed() {
    let mut f = beacon();
    let r = strict().ieee80211(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 24);
    assert_eq!(&f[4..10], &BROADCAST);
    assert_eq!(r.mac_addresses_masked, 2);
}

#[test]
fn beacon_body_zeroed() {
    let mut p = RedactionPolicy::strict();
    p.payload = PayloadAction::Zero;
    let mut f = beacon();
    let len = f.len();
    let r = Redactor::new(p).ieee80211(&mut f);
    assert_eq!(r.new_len, len);
    assert!(f[24..].iter().all(|&b| b == 0));
    assert_eq!(r.bytes_zeroed, len - 24);
}

#[test]
fn management_with_htc() {
    let mut f = beacon();
    f[1] = 0x80; // +HTC: header grows to 28 bytes
    let r = strict().ieee80211(&mut f);
    assert_eq!(r.new_len, 28);
}

#[test]
fn extension_type_and_protocol_version() {
    let mut ext = vec![0x0C, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6]; // type 3
    let r = strict().ieee80211(&mut ext);
    assert_eq!(r.unparsed.map(|u| u.offset), Some(2));
    assert_eq!(r.new_len, 2);

    let mut pv1 = vec![0x01, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6];
    let r = strict().ieee80211(&mut pv1);
    assert_eq!(r.unparsed.map(|u| (u.reason, u.offset)), Some((UnparsedReason::Unsupported, 0)));
    assert_eq!(r.new_len, 0);
}

#[test]
fn every_truncation_of_data_frame_is_safe() {
    let full = wifi_data_ipv4_udp();
    for len in 0..=full.len() {
        let mut f = full[..len].to_vec();
        let r = strict().ieee80211(&mut f);
        assert!(r.new_len <= len, "len {len}");
        if len < 24 {
            assert_eq!(r.new_len, 0, "len {len}");
        } else {
            assert_eq!(&f[16..22], &MASKED_LOCAL, "len {len}");
        }
    }
}

fn radiotap_ack() -> Vec<u8> {
    // Radiotap: version 0, pad 0, it_len 8 (LE), it_present 0.
    let mut f = vec![0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    f.extend_from_slice(&[0xD4, 0x00, 0x00, 0x00]);
    f.extend_from_slice(&MAC_A);
    f.extend_from_slice(&[0xAB; 4]); // FCS
    f
}

#[test]
fn radiotap_then_ack() {
    let mut f = radiotap_ack();
    let r = strict().radiotap(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 18);
    assert_eq!(&f[0..8], &[0x00, 0x00, 0x08, 0x00, 0, 0, 0, 0], "radiotap kept");
    assert_eq!(&f[12..18], &MASKED_LOCAL);
}

#[test]
fn radiotap_errors() {
    let mut f = radiotap_ack();
    f[0] = 1; // unknown version
    let r = strict().radiotap(&mut f);
    assert_eq!(r.unparsed.map(|u| (u.layer, u.reason)), Some((Layer::Radiotap, UnparsedReason::Unsupported)));
    assert_eq!(r.new_len, 0);

    let mut f = radiotap_ack();
    f[2] = 4; // it_len 4 < 8
    let r = strict().radiotap(&mut f);
    assert_eq!(r.unparsed.map(|u| u.reason), Some(UnparsedReason::Malformed));

    let mut f = radiotap_ack();
    f[3] = 0x01; // it_len 0x0108 > frame length
    let r = strict().radiotap(&mut f);
    assert_eq!(r.unparsed.map(|u| u.reason), Some(UnparsedReason::Truncated));

    let mut f = vec![0x00, 0x00, 0x08];
    let r = strict().radiotap(&mut f);
    assert_eq!(r.unparsed.map(|u| u.reason), Some(UnparsedReason::Truncated));
}
