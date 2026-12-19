//! Ethernet / VLAN / ARP / IPv4 / IPv6 / TCP / UDP redaction through the public API.

mod common;

use common::*;
use embedded_sec_capture_redaction::{
    ipv4_header_checksum, FallbackAction, IpAction, Layer, MacAction, PayloadAction,
    RedactionPolicy, Redactor, UnparsedReason,
};

fn strict() -> Redactor<'static> {
    Redactor::new(RedactionPolicy::strict())
}

#[test]
fn strict_ipv4_udp() {
    let mut f = eth_ipv4_udp();
    let r = strict().ethernet(&mut f);
    assert_eq!(r.original_len, 46);
    assert_eq!(r.new_len, 42, "payload truncated after the UDP header");
    assert_eq!(r.bytes_removed(), 4);
    assert!(r.is_fully_parsed());
    assert_eq!(r.mac_addresses_masked, 2);
    assert_eq!(r.ip_addresses_masked, 2);
    // MACs zeroed, U/L bit (0x02) of the first octet kept.
    assert_eq!(&f[0..6], &[0x02, 0, 0, 0, 0, 0]);
    assert_eq!(&f[6..12], &[0x02, 0, 0, 0, 0, 0]);
    // Addresses zeroed.
    assert_eq!(&f[26..34], &[0; 8]);
    // Header checksum recomputed: words 4500+0020+0001+0000+4011 = 0x8532,
    // addresses now zero, complement = 0x7ACD.
    assert_eq!(&f[24..26], &[0x7A, 0xCD]);
    assert_eq!(r.ipv4_checksums_recomputed, 1);
    assert_eq!(ipv4_header_checksum(&f[14..34]), Some(0x7ACD));
    // UDP checksum zeroed, ports kept.
    assert_eq!(&f[34..42], &[0x14, 0xE9, 0x00, 0x35, 0x00, 0x0C, 0x00, 0x00]);
    assert_eq!(r.udp_checksums_zeroed, 1);
}

#[test]
fn network_prefixes_keep_oui_and_slash24() {
    let mut f = ethernet_header(MAC_B, MAC_C, 0x0800);
    f.extend(ipv4_header(17, 32, 0x8E90));
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    let r = Redactor::new(RedactionPolicy::network_prefixes()).ethernet(&mut f);
    assert_eq!(&f[6..12], &[0x06, 0xAB, 0xCD, 0, 0, 0]);
    assert_eq!(&f[26..30], &[192, 0, 2, 0]);
    assert_eq!(&f[30..34], &[198, 51, 100, 0]);
    assert_eq!(r.new_len, 42);
}

#[test]
fn payload_zero_keeps_length() {
    let mut p = RedactionPolicy::strict();
    p.payload = PayloadAction::Zero;
    let mut f = eth_ipv4_udp();
    let r = Redactor::new(p).ethernet(&mut f);
    assert_eq!(r.new_len, 46);
    assert_eq!(&f[42..46], &[0; 4]);
    assert_eq!(r.bytes_zeroed, 4);
}

#[test]
fn keep_everything_leaves_frame_unchanged() {
    let mut p = RedactionPolicy::strict();
    p.mac = MacAction::Keep;
    p.ipv4 = IpAction::Keep;
    p.ipv6 = IpAction::Keep;
    p.payload = PayloadAction::Keep;
    p.recompute_ipv4_checksum = true; // nothing changed, so nothing recomputed
    p.zero_udp_checksum_ipv4 = false;
    let original = eth_ipv4_udp();
    let mut f = original.clone();
    let r = Redactor::new(p).ethernet(&mut f);
    assert_eq!(f, original);
    assert_eq!(r.new_len, 46);
    assert_eq!(r.mac_addresses_masked, 0);
    assert_eq!(r.ip_addresses_masked, 0);
    assert_eq!(r.ipv4_checksums_recomputed, 0);
}

#[test]
fn mac_flag_bits_not_preserved_when_disabled() {
    let mut p = RedactionPolicy::strict();
    p.preserve_mac_flag_bits = false;
    let mut f = eth_ipv4_udp();
    Redactor::new(p).ethernet(&mut f);
    assert_eq!(&f[0..12], &[0; 12]);
}

#[test]
fn broadcast_destination_is_kept() {
    let mut f = ethernet_header(BROADCAST, MAC_A, 0x0800);
    f.extend(ipv4_header(17, 32, 0x8E90));
    f.extend(udp_header());
    let r = strict().ethernet(&mut f);
    assert_eq!(&f[0..6], &BROADCAST);
    assert_eq!(r.mac_addresses_masked, 1);
}

#[test]
fn single_vlan_tag() {
    // dst, src, 81 00 | TCI 00 64 (VID 100) | 08 00, then IPv4/UDP/payload.
    let mut f = ethernet_header(MAC_B, MAC_A, 0x8100);
    f.extend_from_slice(&[0x00, 0x64, 0x08, 0x00]);
    f.extend(ipv4_header(17, 32, 0x8E90));
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 46, "4 tag bytes + 42");
    assert_eq!(&f[14..16], &[0x00, 0x64], "VLAN TCI kept");
    assert_eq!(&f[30..38], &[0; 8], "IPv4 addresses at 18+12..18+20 zeroed");
}

#[test]
fn qinq_tags() {
    // 88 A8 | 00 0A | 81 00 | 00 14 | 08 00
    let mut f = ethernet_header(MAC_B, MAC_A, 0x88A8);
    f.extend_from_slice(&[0x00, 0x0A, 0x81, 0x00, 0x00, 0x14, 0x08, 0x00]);
    f.extend(ipv4_header(17, 32, 0x8E90));
    f.extend(udp_header());
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 22 + 20 + 8);
}

#[test]
fn truncated_vlan_tag() {
    // TPID present but TCI and inner EtherType missing.
    let mut f = ethernet_header(MAC_B, MAC_A, 0x8100);
    f.extend_from_slice(&[0x00]);
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Vlan, UnparsedReason::Truncated, 14));
    assert_eq!(r.new_len, 14);
    // `Unparsed` is `#[non_exhaustive]`: outside the crate it is read via
    // fields or destructured with `..`.
    let embedded_sec_capture_redaction::Unparsed { layer, offset, .. } = u;
    assert_eq!((layer, offset), (Layer::Vlan, 14));
    assert_eq!(std::format!("{u}"), std::format!("{} truncated at offset 14", Layer::Vlan));
}

#[test]
fn tcp_with_options_truncated_after_data_offset() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    f.extend(ipv4_header(6, 20 + 24 + 4, 0));
    // TCP: ports 49152 -> 80, seq 1, ack 0, data offset 6 (0x60), flags ACK,
    // window, checksum, urgent, then 4 option bytes (NOP NOP NOP EOL).
    f.extend_from_slice(&[
        0xC0, 0x00, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x10, 0xFF, 0xFF, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x01, 0x01, 0x00,
    ]);
    f.extend_from_slice(&PAYLOAD);
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 14 + 20 + 24);
    assert_eq!(r.udp_checksums_zeroed, 0);
}

#[test]
fn tcp_bad_data_offset_is_malformed() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    f.extend(ipv4_header(6, 40, 0));
    let mut tcp = [0u8; 20];
    tcp[12] = 0x40; // data offset 4 (< 5)
    f.extend_from_slice(&tcp);
    f.extend_from_slice(&PAYLOAD);
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Tcp, UnparsedReason::Malformed, 54));
    assert_eq!(r.new_len, 54);
}

#[test]
fn ipv4_options_are_zeroed_and_checksum_valid() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    let mut ip = ipv4_header(17, 24 + 8, 0);
    ip[0] = 0x46; // IHL 6: 4 option bytes follow
    // Record Route option skeleton: type 7, length 4, pointer 4, 1 pad byte
    // (format per RFC 791; content irrelevant here).
    ip.extend_from_slice(&[0x07, 0x04, 0x04, 0x00]);
    f.extend(ip);
    f.extend(udp_header());
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(&f[34..38], &[0; 4]);
    assert_eq!(r.bytes_zeroed, 4);
    // ipv4_header_checksum ignores the stored field, so a correct stored
    // checksum equals the recomputed one.
    let stored = u16::from_be_bytes([f[24], f[25]]);
    assert_eq!(ipv4_header_checksum(&f[14..38]), Some(stored));
    assert_eq!(r.new_len, 14 + 24 + 8);
}

#[test]
fn ipv4_ihl_beyond_frame_is_truncated() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    let mut ip = ipv4_header(17, 60, 0);
    ip[0] = 0x4F; // IHL 15 = 60 bytes, but only 20 present
    f.extend(ip);
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Ipv4, UnparsedReason::Truncated, 34));
    assert_eq!(&f[26..34], &[0; 8], "addresses masked even when options are cut");
}

#[test]
fn icmp_is_unsupported() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    f.extend(ipv4_header(1, 28, 0));
    f.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]); // echo request
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Ipv4, UnparsedReason::Unsupported, 34));
    assert_eq!(r.new_len, 34);
}

#[test]
fn non_first_fragment_is_unsupported() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    let mut ip = ipv4_header(17, 28, 0);
    ip[6] = 0x00;
    ip[7] = 0x01; // fragment offset 1 (8 bytes)
    f.extend(ip);
    f.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let r = strict().ethernet(&mut f);
    assert_eq!(r.unparsed.map(|u| u.offset), Some(34));
    assert_eq!(r.new_len, 34);
}

#[test]
fn first_fragment_with_more_fragments_is_walked() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    let mut ip = ipv4_header(17, 32, 0);
    ip[6] = 0x20; // MF set, offset 0
    f.extend(ip);
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 42);
}

#[test]
fn ipv6_udp_strict() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x86DD);
    f.extend(ipv6_header(17, 12));
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 14 + 40 + 8);
    assert_eq!(&f[22..54], &[0; 32]);
    // UDP checksum is mandatory over IPv6: never zeroed.
    assert_eq!(&f[60..62], &[0x12, 0x34]);
    assert_eq!(r.udp_checksums_zeroed, 0);
    assert_eq!(r.ipv4_checksums_recomputed, 0);
}

#[test]
fn ipv6_prefix_48() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x86DD);
    f.extend(ipv6_header(17, 8));
    f.extend(udp_header());
    let r = Redactor::new(RedactionPolicy::network_prefixes()).ethernet(&mut f);
    assert_eq!(&f[22..38], &[0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(r.ip_addresses_masked, 2);
}

#[test]
fn ipv6_hop_by_hop_and_first_fragment_are_walked() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x86DD);
    f.extend(ipv6_header(0, 8 + 8 + 8));
    // Hop-by-Hop: next = 44 (Fragment), len 0 (8 bytes), PadN option filling 6 bytes.
    f.extend_from_slice(&[44, 0, 0x01, 0x04, 0, 0, 0, 0]);
    // Fragment: next = 17 (UDP), reserved, offset 0 with M flag, identification 7.
    f.extend_from_slice(&[17, 0, 0x00, 0x01, 0, 0, 0, 7]);
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 14 + 40 + 8 + 8 + 8);
}

#[test]
fn ipv6_routing_header_is_unsupported() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x86DD);
    f.extend(ipv6_header(43, 8));
    f.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!((u.layer, u.reason, u.offset), (Layer::Ipv6, UnparsedReason::Unsupported, 54));
    assert_eq!(r.new_len, 54);
}

#[test]
fn ipv6_non_first_fragment_is_unsupported() {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x86DD);
    f.extend(ipv6_header(44, 16));
    // Fragment offset 1: bytes 2..4 = 0x0008 (offset in bits 15..3).
    f.extend_from_slice(&[17, 0, 0x00, 0x08, 0, 0, 0, 7]);
    f.extend_from_slice(&[0; 8]);
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!(
        (u.layer, u.reason, u.offset),
        (Layer::Ipv6Extension, UnparsedReason::Unsupported, 62)
    );
}

#[test]
fn arp_request_addresses_masked() {
    let mut f = ethernet_header(BROADCAST, MAC_A, 0x0806);
    f.extend_from_slice(&[
        0x00, 0x01, // htype Ethernet
        0x08, 0x00, // ptype IPv4
        6, 4, // hlen, plen
        0x00, 0x01, // request
    ]);
    f.extend_from_slice(&MAC_A); // sender hardware address
    f.extend_from_slice(&IP4_A); // sender protocol address
    f.extend_from_slice(&[0; 6]); // target hardware address (unknown)
    f.extend_from_slice(&[192, 0, 2, 254]); // target protocol address
    f.extend_from_slice(&[0; 18]); // Ethernet padding to 60 bytes
    let r = strict().ethernet(&mut f);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 42, "padding truncated as payload");
    assert_eq!(&f[22..28], &[0x02, 0, 0, 0, 0, 0]);
    assert_eq!(&f[28..32], &[0; 4]);
    assert_eq!(&f[38..42], &[0; 4]);
    // Ethernet src, ARP sha, ARP tha; the broadcast dst is not counted.
    assert_eq!(r.mac_addresses_masked, 3);
    assert_eq!(r.ip_addresses_masked, 2);
}

#[test]
fn arp_non_ethernet_ipv4_is_unsupported() {
    let mut f = ethernet_header(BROADCAST, MAC_A, 0x0806);
    f.extend_from_slice(&[0x00, 0x06, 0x08, 0x00, 6, 4, 0x00, 0x01]); // htype 6 (IEEE 802)
    f.extend_from_slice(&[0; 20]);
    let r = strict().ethernet(&mut f);
    assert_eq!(r.unparsed.map(|u| (u.layer, u.offset)), Some((Layer::Arp, 22)));
}

#[test]
fn unknown_ethertype_fallbacks() {
    let mut base = ethernet_header(MAC_B, MAC_A, 0x88B5);
    base.extend_from_slice(&PAYLOAD);

    let mut f = base.clone();
    let r = strict().ethernet(&mut f);
    let u = r.unparsed.unwrap();
    assert_eq!(
        (u.layer, u.reason, u.offset),
        (Layer::Ethernet, UnparsedReason::Unsupported, 14)
    );
    assert_eq!(r.new_len, 14);

    let mut p = RedactionPolicy::strict();
    p.unparsed = FallbackAction::Zero;
    let mut f = base.clone();
    let r = Redactor::new(p).ethernet(&mut f);
    assert_eq!(r.new_len, 18);
    assert_eq!(&f[14..18], &[0; 4]);

    p.unparsed = FallbackAction::Drop;
    let mut f = base.clone();
    let r = Redactor::new(p).ethernet(&mut f);
    assert_eq!(r.new_len, 0);
    assert!(f.iter().all(|&b| b == 0));
}

#[test]
fn unknown_ethertype_ignores_payload_keep() {
    // Payload `Keep` never applies to unclassified bytes.
    let mut p = RedactionPolicy::strict();
    p.payload = PayloadAction::Keep;
    let mut f = ethernet_header(MAC_B, MAC_A, 0x88B5);
    f.extend_from_slice(&PAYLOAD);
    let r = Redactor::new(p).ethernet(&mut f);
    assert_eq!(r.new_len, 14);
}

#[test]
fn ieee8023_length_field_is_unsupported() {
    // EtherType field 0x0026 is an 802.3 length (LLC follows).
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0026);
    f.extend_from_slice(&[0x42, 0x42, 0x03]);
    let r = strict().ethernet(&mut f);
    assert_eq!(r.unparsed.map(|u| u.layer), Some(Layer::Ethernet));
}

#[test]
fn every_truncation_of_udp_frame_is_safe() {
    let full = eth_ipv4_udp();
    for len in 0..=full.len() {
        let mut f = full[..len].to_vec();
        let r = strict().ethernet(&mut f);
        assert!(r.new_len <= len, "len {len}");
        assert_eq!(r.original_len, len);
        if len < 14 {
            assert_eq!(r.new_len, 0, "len {len}");
        } else {
            // Source MAC is masked whenever the Ethernet header is complete.
            assert_eq!(&f[6..12], &[0x02, 0, 0, 0, 0, 0], "len {len}");
        }
    }
}

#[test]
fn raw_ip_entry_points() {
    let mut pkt = ipv4_header(17, 32, 0x8E90);
    pkt.extend(udp_header());
    pkt.extend_from_slice(&PAYLOAD);
    let r = strict().raw_ip(&mut pkt);
    assert!(r.is_fully_parsed());
    assert_eq!(r.new_len, 28);
    assert_eq!(&pkt[12..20], &[0; 8]);

    let mut v6 = ipv6_header(17, 8);
    v6.extend(udp_header());
    let r = strict().raw_ip(&mut v6);
    assert_eq!(r.new_len, 48);

    let mut bad = vec![0x50, 0, 0, 0];
    let r = strict().raw_ip(&mut bad);
    assert_eq!(
        r.unparsed.map(|u| (u.layer, u.reason)),
        Some((Layer::Ip, UnparsedReason::Malformed))
    );

    let mut empty: [u8; 0] = [];
    let r = strict().raw_ip(&mut empty);
    assert_eq!(r.new_len, 0);
    assert_eq!(r.unparsed.map(|u| u.reason), Some(UnparsedReason::Truncated));
}
