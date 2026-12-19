//! Synthetic partition table builder shared by integration tests.
#![allow(dead_code)]

use md5::{Digest, Md5};

pub const MIB: u32 = 1024 * 1024;

/// One 32-byte entry.
pub fn entry(ptype: u8, subtype: u8, offset: u32, size: u32, label: &[u8], flags: u32) -> [u8; 32] {
    assert!(label.len() <= 16);
    let mut r = [0u8; 32];
    r[0] = 0xAA;
    r[1] = 0x50;
    r[2] = ptype;
    r[3] = subtype;
    r[4..8].copy_from_slice(&offset.to_le_bytes());
    r[8..12].copy_from_slice(&size.to_le_bytes());
    r[12..12 + label.len()].copy_from_slice(label);
    r[28..32].copy_from_slice(&flags.to_le_bytes());
    r
}

/// MD5 record over `covered` (computed with RustCrypto md-5 at test time).
pub fn md5_record(covered: &[u8]) -> [u8; 32] {
    let mut r = [0xFFu8; 32];
    r[0] = 0xEB;
    r[1] = 0xEB;
    let digest = Md5::digest(covered);
    r[16..32].copy_from_slice(digest.as_slice());
    r
}

/// Serialises entries, optionally followed by an MD5 record, padded with 0xFF to 0xC00.
pub fn table(entries: &[[u8; 32]], with_md5: bool) -> Vec<u8> {
    let mut v = Vec::new();
    for e in entries {
        v.extend_from_slice(e);
    }
    if with_md5 {
        let rec = md5_record(&v);
        v.extend_from_slice(&rec);
    }
    v.resize(0xC00, 0xFF);
    v
}

/// ESP-IDF's documented "single factory app, no OTA" layout.
pub fn single_factory() -> Vec<[u8; 32]> {
    vec![
        entry(0x01, 0x02, 0x9000, 0x6000, b"nvs", 0),
        entry(0x01, 0x01, 0xF000, 0x1000, b"phy_init", 0),
        entry(0x00, 0x00, 0x10000, MIB, b"factory", 0),
    ]
}

/// ESP-IDF's documented "factory app, two OTA definitions" layout.
pub fn two_ota() -> Vec<[u8; 32]> {
    vec![
        entry(0x01, 0x02, 0x9000, 0x4000, b"nvs", 0),
        entry(0x01, 0x00, 0xD000, 0x2000, b"otadata", 0),
        entry(0x01, 0x01, 0xF000, 0x1000, b"phy_init", 0),
        entry(0x00, 0x00, 0x10000, MIB, b"factory", 0),
        entry(0x00, 0x10, 0x110000, MIB, b"ota_0", 0),
        entry(0x00, 0x11, 0x210000, MIB, b"ota_1", 0),
    ]
}
