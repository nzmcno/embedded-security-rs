//! Synthetic fixture builder (public API only). The field contents are
//! arbitrary patterns — not a real key, digest or signature.

#![allow(dead_code)]

use embedded_sec_secure_boot_block::{crc32_iso_hdlc, BLOCK_LEN, CRC_COVERED_LEN, SECTOR_LEN};

pub fn block(fill: u8) -> [u8; BLOCK_LEN] {
    let mut b = [0u8; BLOCK_LEN];
    b[0] = 0xE7;
    b[1] = 0x02;
    b[4..36].fill(fill); // image digest
    b[36..420].fill(fill.wrapping_add(1)); // modulus
    b[420..424].copy_from_slice(&65_537u32.to_le_bytes());
    b[424..808].fill(fill.wrapping_add(2)); // R^-1
    b[808..812].copy_from_slice(&7u32.to_le_bytes()); // M'
    b[812..1196].fill(fill.wrapping_add(3)); // signature
    seal(&mut b);
    b
}

pub fn seal(b: &mut [u8; BLOCK_LEN]) {
    let crc = crc32_iso_hdlc(&b[..CRC_COVERED_LEN]);
    b[1196..1200].copy_from_slice(&crc.to_le_bytes());
}

pub fn sector(slots: [Option<[u8; BLOCK_LEN]>; 3]) -> Vec<u8> {
    let mut s = vec![0xFFu8; SECTOR_LEN];
    for (i, b) in slots.iter().enumerate() {
        if let Some(b) = b {
            s[i * BLOCK_LEN..(i + 1) * BLOCK_LEN].copy_from_slice(b);
        }
    }
    s
}
