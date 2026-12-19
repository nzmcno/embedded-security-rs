//! Synthetic frame builders shared by the integration tests.
//!
//! Only locally administered MAC addresses (first octet with bit 1 set) and
//! documentation IP ranges (RFC 5737 192.0.2.0/24, 198.51.100.0/24; RFC 3849
//! 2001:db8::/32) are used.
#![allow(dead_code)]

pub const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
pub const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
/// Locally administered with non-zero "OUI" octets, to tell KeepOui from ZeroAll.
pub const MAC_C: [u8; 6] = [0x06, 0xAB, 0xCD, 0x00, 0x00, 0x03];
pub const BROADCAST: [u8; 6] = [0xFF; 6];

pub const IP4_A: [u8; 4] = [192, 0, 2, 1];
pub const IP4_B: [u8; 4] = [198, 51, 100, 7];
/// 2001:db8:1:2::1
pub const IP6_A: [u8; 16] = [0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
/// 2001:db8:1:2::2
pub const IP6_B: [u8; 16] = [0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2];

pub const PAYLOAD: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

/// Ethernet II header.
pub fn ethernet_header(dst: [u8; 6], src: [u8; 6], ethertype: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&ethertype.to_be_bytes());
    v
}

/// 20-byte IPv4 header 192.0.2.1 -> 198.51.100.7 with the given protocol and
/// total length; checksum field = `checksum`.
///
/// For protocol 17 and total length 32 the correct checksum is 0x8E90
/// (derivation in `src/checksum.rs`).
pub fn ipv4_header(protocol: u8, total_len: u16, checksum: u16) -> Vec<u8> {
    let mut v = vec![
        0x45, 0x00, // version 4, IHL 5; DSCP/ECN 0
    ];
    v.extend_from_slice(&total_len.to_be_bytes());
    v.extend_from_slice(&[0x00, 0x01]); // identification 1
    v.extend_from_slice(&[0x00, 0x00]); // flags 0, fragment offset 0
    v.extend_from_slice(&[0x40, protocol]); // TTL 64, protocol
    v.extend_from_slice(&checksum.to_be_bytes());
    v.extend_from_slice(&IP4_A);
    v.extend_from_slice(&IP4_B);
    v
}

/// 8-byte UDP header 5353 -> 53, length 12, checksum 0x1234 (not a valid
/// checksum; only its zeroing is observed).
pub fn udp_header() -> Vec<u8> {
    vec![0x14, 0xE9, 0x00, 0x35, 0x00, 0x0C, 0x12, 0x34]
}

/// Ethernet / IPv4 / UDP / 4-byte payload, 46 bytes:
/// 0..14 Ethernet, 14..34 IPv4, 34..42 UDP, 42..46 payload.
pub fn eth_ipv4_udp() -> Vec<u8> {
    let mut f = ethernet_header(MAC_B, MAC_A, 0x0800);
    f.extend(ipv4_header(17, 32, 0x8E90));
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    f
}

/// 40-byte IPv6 header 2001:db8:1:2::1 -> ::2 with the given next header and
/// payload length.
pub fn ipv6_header(next_header: u8, payload_len: u16) -> Vec<u8> {
    let mut v = vec![0x60, 0x00, 0x00, 0x00]; // version 6, class 0, flow 0
    v.extend_from_slice(&payload_len.to_be_bytes());
    v.push(next_header);
    v.push(64); // hop limit
    v.extend_from_slice(&IP6_A);
    v.extend_from_slice(&IP6_B);
    v
}

/// 802.11 three-address data frame from the DS (FromDS=1): addr1 = DA,
/// addr2 = BSSID, addr3 = SA, followed by an RFC 1042 LLC/SNAP header for
/// IPv4 and an IPv4/UDP packet with 4-byte payload.
/// Layout: 0..24 MAC header, 24..32 LLC/SNAP, 32..52 IPv4, 52..60 UDP, 60..64 payload.
pub fn wifi_data_ipv4_udp() -> Vec<u8> {
    let mut f = vec![
        0x08, 0x02, // FC: type data (2<<2), subtype 0; flags FromDS
        0x00, 0x00, // duration
    ];
    f.extend_from_slice(&MAC_B); // addr1 (DA)
    f.extend_from_slice(&MAC_C); // addr2 (BSSID)
    f.extend_from_slice(&MAC_A); // addr3 (SA)
    f.extend_from_slice(&[0x10, 0x00]); // sequence control
    f.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]); // LLC/SNAP, IPv4
    f.extend(ipv4_header(17, 32, 0x8E90));
    f.extend(udp_header());
    f.extend_from_slice(&PAYLOAD);
    f
}
