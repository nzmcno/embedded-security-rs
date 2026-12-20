//! Shared synthetic fixtures. Addresses: fe80::/10 and 2001:db8::/32
//! (RFC 3849); MACs: locally administered 02:00:00:00:00:xx.
//! Every fixture below has its checksum field set to zero; `seal` fills it
//! for a given pseudo-header (the checksum function itself is pinned by
//! hand-derived known answers in `src/checksum.rs` and `tests/parse.rs`).
#![allow(dead_code)]

use core::net::Ipv6Addr;

use embedded_sec_ndp_observation::{icmpv6_checksum, Ipv6Meta, MacAddr};

pub const ROUTER: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);
pub const ROUTER2: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 2);
pub const HOST_LL: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0x0A);
pub const HOST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x0A);
pub const DNS: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x53);
pub const REMOTE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 3, 0, 0, 0, 0, 1);
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 2);
/// Solicited-node multicast of HOST (low 24 bits 00:00:0a).
pub const HOST_SNM: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 1, 0xFF00, 0x000A);

pub const ROUTER_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
pub const ROUTER2_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x02]);
pub const MAC_A: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x0A]);
pub const MAC_B: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x0B]);

/// Router Solicitation with SLLA 02:00:00:00:00:0a (16 octets).
pub const RS_SLLA: [u8; 16] = [
    0x85, 0x00, 0x00, 0x00, // type 133, code 0, checksum (sealed later)
    0x00, 0x00, 0x00, 0x00, // reserved
    0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0A, // SLLA, len 1, MAC_A
];

/// Router Advertisement carrying every supported option (176 octets).
///
/// Offsets: header 0..16, SLLA 16..24, MTU 24..32, PIO 32..64, RDNSS 64..88,
/// DNSSL 88..112, RIO 112..128, captive portal 128..152, PREF64 152..168,
/// unknown option 200 at 168..176.
pub const RA_FULL: [u8; 176] = [
    // --- RA header (RFC 4861 §4.2) ---
    0x86, 0x00, 0x00, 0x00, // type 134, code 0, checksum
    0x40, // cur hop limit 64
    0x08, // flags: M=0 O=0 H=0 Prf=01 (high) P=0
    0x07, 0x08, // router lifetime 1800 s
    0x00, 0x00, 0x00, 0x00, // reachable time: unspecified
    0x00, 0x00, 0x00, 0x00, // retrans timer: unspecified
    // --- SLLA (type 1, length 1) @16 ---
    0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // ROUTER_MAC
    // --- MTU (type 5, length 1) @24 ---
    0x05, 0x01, 0x00, 0x00, // type, length, reserved
    0x00, 0x00, 0x05, 0xDC, // MTU 1500
    // --- Prefix Information (type 3, length 4) @32 ---
    0x03, 0x04, // type, length
    0x40, // prefix length 64
    0xC0, // L=1 A=1 R=0
    0x00, 0x27, 0x8D, 0x00, // valid lifetime 2_592_000 s (30 d)
    0x00, 0x09, 0x3A, 0x80, // preferred lifetime 604_800 s (7 d)
    0x00, 0x00, 0x00, 0x00, // reserved2
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, // 2001:db8:1::
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //   /64
    // --- RDNSS (type 25, length 3) @64 ---
    0x19, 0x03, 0x00, 0x00, // type, length, reserved
    0x00, 0x00, 0x0E, 0x10, // lifetime 3600 s
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, // 2001:db8:1::53
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x53, //
    // --- DNSSL (type 31, length 3) @88 ---
    0x1F, 0x03, 0x00, 0x00, // type, length, reserved
    0x00, 0x00, 0x0E, 0x10, // lifetime 3600 s
    0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', // label "example"
    0x03, b'o', b'r', b'g', 0x00, // label "org", root
    0x00, 0x00, 0x00, // zero padding to 8-octet boundary
    // --- Route Information (type 24, length 2) @112 ---
    0x18, 0x02, // type, length
    0x30, // prefix length 48
    0x08, // Prf=01 (high)
    0x00, 0x00, 0x07, 0x08, // route lifetime 1800 s
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x02, 0x00, 0x00, // 2001:db8:2:: (8 prefix octets)
    // --- Captive Portal (type 37, length 3) @128 ---
    0x25, 0x03, // type, length
    b'h', b't', b't', b'p', b's', b':', b'/', b'/', // "https://"
    b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', // "example."
    b'o', b'r', b'g', b'/', // "org/" (URI length 20)
    0x00, 0x00, // NUL padding
    // --- PREF64 (type 38, length 2) @152 ---
    0x26, 0x02, // type, length
    0x07, 0x08, // scaled lifetime 225 (<< 3) | PLC 0 -> 1800 s, /96
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x64, 0x00, 0x00, // 2001:db8:64::
    0x00, 0x00, 0x00, 0x00, //   (96 bits)
    // --- unknown option type 200 (length 1) @168 ---
    0xC8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Neighbor Solicitation for HOST with SLLA MAC_A (32 octets).
pub const NS_SLLA: [u8; 32] = [
    0x87, 0x00, 0x00, 0x00, // type 135, code 0, checksum
    0x00, 0x00, 0x00, 0x00, // reserved
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, // target 2001:db8:1::a
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, //
    0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0A, // SLLA MAC_A
];

/// DAD probe: Neighbor Solicitation for HOST without options (24 octets).
pub const NS_DAD: [u8; 24] = [
    0x87, 0x00, 0x00, 0x00, // type 135, code 0, checksum
    0x00, 0x00, 0x00, 0x00, // reserved
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, // target 2001:db8:1::a
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, //
];

/// Unsolicited Neighbor Advertisement for HOST, O=1, TLLA MAC_A (32 octets).
pub const NA_OVERRIDE: [u8; 32] = [
    0x88, 0x00, 0x00, 0x00, // type 136, code 0, checksum
    0x20, 0x00, 0x00, 0x00, // R=0 S=0 O=1, reserved
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, 0x00, // target 2001:db8:1::a
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, //
    0x02, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0A, // TLLA MAC_A
];

/// Redirect: use fe80::2 for 2001:db8:3::1 (40 octets, no options).
pub const REDIRECT: [u8; 40] = [
    0x89, 0x00, 0x00, 0x00, // type 137, code 0, checksum
    0x00, 0x00, 0x00, 0x00, // reserved
    0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // target fe80::2
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, //
    0x20, 0x01, 0x0D, 0xB8, 0x00, 0x03, 0x00, 0x00, // destination 2001:db8:3::1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, //
];

/// Copies `msg` and writes the correct checksum for the pseudo-header.
pub fn seal(source: Ipv6Addr, destination: Ipv6Addr, msg: &[u8]) -> Vec<u8> {
    let mut v = msg.to_vec();
    let sum = icmpv6_checksum(source, destination, &v).expect("fixture has >= 4 octets");
    v[2..4].copy_from_slice(&sum.to_be_bytes());
    v
}

/// Metadata with hop limit 255 and a link-layer source.
pub fn meta(source: Ipv6Addr, destination: Ipv6Addr, mac: MacAddr) -> Ipv6Meta {
    Ipv6Meta::new(source, destination, 255).with_link_source(mac)
}

/// RA header (16 octets) followed by `options`.
pub fn ra(cur_hop_limit: u8, flags: u8, lifetime_s: u16, options: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0x86, 0x00, 0x00, 0x00, cur_hop_limit, flags];
    v.extend_from_slice(&lifetime_s.to_be_bytes());
    v.extend_from_slice(&[0; 8]); // reachable time, retrans timer
    for o in options {
        v.extend_from_slice(o);
    }
    v
}

/// NA for `target` with `flags` (R=0x80, S=0x40, O=0x20) and optional TLLA.
pub fn na(flags: u8, target: Ipv6Addr, tlla: Option<MacAddr>) -> Vec<u8> {
    let mut v = vec![0x88, 0x00, 0x00, 0x00, flags, 0, 0, 0];
    v.extend_from_slice(&target.octets());
    if let Some(mac) = tlla {
        v.extend_from_slice(&[0x02, 0x01]);
        v.extend_from_slice(&mac.octets());
    }
    v
}

/// NS for `target` with optional SLLA.
pub fn ns(target: Ipv6Addr, slla: Option<MacAddr>) -> Vec<u8> {
    let mut v = vec![0x87, 0x00, 0x00, 0x00, 0, 0, 0, 0];
    v.extend_from_slice(&target.octets());
    if let Some(mac) = slla {
        v.extend_from_slice(&[0x01, 0x01]);
        v.extend_from_slice(&mac.octets());
    }
    v
}

/// SLLA option (8 octets).
pub fn slla(mac: MacAddr) -> Vec<u8> {
    let mut v = vec![0x01, 0x01];
    v.extend_from_slice(&mac.octets());
    v
}

/// MTU option (8 octets).
pub fn mtu(value: u32) -> Vec<u8> {
    let mut v = vec![0x05, 0x01, 0x00, 0x00];
    v.extend_from_slice(&value.to_be_bytes());
    v
}

/// Prefix Information option (32 octets).
pub fn pio(prefix: Ipv6Addr, len: u8, flags: u8, valid: u32, preferred: u32) -> Vec<u8> {
    let mut v = vec![0x03, 0x04, len, flags];
    v.extend_from_slice(&valid.to_be_bytes());
    v.extend_from_slice(&preferred.to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&prefix.octets());
    v
}

/// RDNSS option with the given servers (length 1 + 2n).
pub fn rdnss(lifetime: u32, servers: &[Ipv6Addr]) -> Vec<u8> {
    let len = u8::try_from(1 + 2 * servers.len()).expect("small fixture");
    let mut v = vec![0x19, len, 0x00, 0x00];
    v.extend_from_slice(&lifetime.to_be_bytes());
    for s in servers {
        v.extend_from_slice(&s.octets());
    }
    v
}

/// DNSSL option from wire-format names, zero padded to 8 octets.
pub fn dnssl(lifetime: u32, names_wire: &[u8]) -> Vec<u8> {
    let mut v = vec![0x1F, 0x00, 0x00, 0x00];
    v.extend_from_slice(&lifetime.to_be_bytes());
    v.extend_from_slice(names_wire);
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v[1] = u8::try_from(v.len() / 8).expect("small fixture");
    v
}

/// Captive-portal option, NUL padded to 8 octets.
pub fn captive(uri: &[u8]) -> Vec<u8> {
    let mut v = vec![0x25, 0x00];
    v.extend_from_slice(uri);
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v[1] = u8::try_from(v.len() / 8).expect("small fixture");
    v
}

/// PREF64 option for a /96 with the given 96-bit prefix head and lifetime.
pub fn pref64(top96: [u8; 12], lifetime_s: u16) -> Vec<u8> {
    let word = (lifetime_s / 8) << 3; // PLC 0
    let mut v = vec![0x26, 0x02];
    v.extend_from_slice(&word.to_be_bytes());
    v.extend_from_slice(&top96);
    v
}
