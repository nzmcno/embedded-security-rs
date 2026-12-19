//! Tests for the optional `etherparse` bridge. Run with
//! `cargo test --features etherparse`.
//!
//! All frames are synthetic: locally administered MACs (02:00:00:00:00:xx),
//! RFC 5737 / RFC 3849 documentation addresses.
//!
//! Assumption to confirm during validation: etherparse slicing does not verify
//! TCP/UDP checksums (they are set to arbitrary values below). The IPv4 header
//! checksum is nevertheless computed correctly by hand.
#![cfg(feature = "etherparse")]

use core::net::{Ipv4Addr, Ipv6Addr};

use embedded_sec_network_flow_summary::{
    extract_from_ethernet, extract_from_ip, ip_protocol, Error, FlowKey, FlowTable,
    FlowTableConfig, RecordOutcome, TcpFlags,
};

/// Ethernet II + IPv4 + TCP SYN, 54 bytes.
#[rustfmt::skip]
const IPV4_TCP_SYN: [u8; 54] = [
    // Ethernet: dst 02:00:00:00:00:02, src 02:00:00:00:00:01, EtherType 0x0800 (IPv4)
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x00,
    // IPv4: version 4 / IHL 5, DSCP 0, total length 40 (20 IP + 20 TCP)
    0x45, 0x00, 0x00, 0x28,
    // identification 1, flags/fragment offset 0
    0x00, 0x01, 0x00, 0x00,
    // TTL 64, protocol 6 (TCP), header checksum 0xF6CB:
    //   0x4500+0x0028+0x0001+0x0000+0x4006+0x0000+0xC000+0x0201+0xC000+0x0202
    //   = 0x20932 -> fold 0x0932+0x2 = 0x0934 -> one's complement 0xF6CB
    0x40, 0x06, 0xF6, 0xCB,
    // source 192.0.2.1, destination 192.0.2.2
    0xC0, 0x00, 0x02, 0x01,
    0xC0, 0x00, 0x02, 0x02,
    // TCP: source port 50000 (0xC350), destination port 80 (0x0050)
    0xC3, 0x50, 0x00, 0x50,
    // sequence number 1, acknowledgment number 0
    0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00,
    // data offset 5 (0x50), flags 0x02 (SYN), window 0xFFFF
    0x50, 0x02, 0xFF, 0xFF,
    // checksum (arbitrary, not verified), urgent pointer 0
    0x00, 0x00, 0x00, 0x00,
];

/// Ethernet II + IPv6 + UDP (8-byte header, no payload), 62 bytes.
#[rustfmt::skip]
const IPV6_UDP: [u8; 62] = [
    // Ethernet: dst 02:00:00:00:00:02, src 02:00:00:00:00:01, EtherType 0x86DD (IPv6)
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x86, 0xDD,
    // IPv6: version 6, traffic class 0, flow label 0
    0x60, 0x00, 0x00, 0x00,
    // payload length 8, next header 17 (UDP), hop limit 64
    0x00, 0x08, 0x11, 0x40,
    // source 2001:db8::1
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    // destination 2001:db8::2
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    // UDP: source port 1234 (0x04D2), destination port 53 (0x0035)
    0x04, 0xD2, 0x00, 0x35,
    // length 8, checksum (arbitrary, not verified)
    0x00, 0x08, 0x12, 0x34,
];

/// Ethernet II + ARP request (RFC 826), 42 bytes.
#[rustfmt::skip]
const ARP_REQUEST: [u8; 42] = [
    // Ethernet: dst broadcast, src 02:00:00:00:00:01, EtherType 0x0806 (ARP)
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06,
    // htype 1 (Ethernet), ptype 0x0800 (IPv4), hlen 6, plen 4, oper 1 (request)
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
    // sender MAC 02:00:00:00:00:01, sender IP 192.0.2.1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x00, 0x02, 0x01,
    // target MAC 00:00:00:00:00:00, target IP 192.0.2.2
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x02, 0x02,
];

#[test]
fn ipv4_tcp_syn_is_extracted() {
    let p = extract_from_ethernet(&IPV4_TCP_SYN).expect("valid frame");
    assert_eq!(
        p.key,
        FlowKey::ipv4(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            50_000,
            80,
            ip_protocol::TCP
        )
    );
    assert_eq!(p.wire_length, 54);
    assert_eq!(p.tcp_flags, Some(TcpFlags::SYN));
}

#[test]
fn raw_ipv4_packet_is_extracted() {
    // Copy the `const` into a local so the borrow does not rely on constant
    // promotion of the method-call autoref.
    let frame = IPV4_TCP_SYN;
    let ip_part = frame.get(14..).expect("frame longer than Ethernet header");
    let p = extract_from_ip(ip_part).expect("valid packet");
    assert_eq!(p.key.src_port(), 50_000);
    assert_eq!(p.wire_length, 40);
}

#[test]
fn ipv6_udp_is_extracted() {
    let p = extract_from_ethernet(&IPV6_UDP).expect("valid frame");
    assert_eq!(
        p.key,
        FlowKey::ipv6(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
            1234,
            53,
            ip_protocol::UDP
        )
    );
    assert_eq!(p.tcp_flags, None);
}

#[test]
fn arp_is_not_ip() {
    assert_eq!(extract_from_ethernet(&ARP_REQUEST), Err(Error::NotIp));
}

#[test]
fn unknown_ethertype_is_not_ip() {
    let mut frame = IPV4_TCP_SYN;
    // 0x88B5: IEEE 802 "local experimental" EtherType.
    frame[12] = 0x88;
    frame[13] = 0xB5;
    assert_eq!(extract_from_ethernet(&frame), Err(Error::NotIp));
}

#[test]
fn truncated_frames_are_malformed_never_panic() {
    let frame = IPV4_TCP_SYN;
    for cut in 0..frame.len() {
        let prefix = frame.get(..cut).expect("cut within bounds");
        // Must not panic; every strict prefix ending inside a header is an error.
        let result = extract_from_ethernet(prefix);
        if cut < 14 + 20 {
            assert_eq!(result, Err(Error::Malformed), "cut at {cut}");
        }
    }
}

#[test]
fn extracted_packets_feed_the_table() {
    let mut table: FlowTable<4> = FlowTable::new(FlowTableConfig::default());
    let p = extract_from_ethernet(&IPV4_TCP_SYN).expect("valid frame");
    assert_eq!(
        table.record(p.key, p.wire_length, p.tcp_flags, 0),
        RecordOutcome::Created
    );
    assert_eq!(table.get(&p.key).map(|f| f.tcp_flags().syn), Some(1));
}
