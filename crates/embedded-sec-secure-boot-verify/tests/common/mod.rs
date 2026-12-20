//! Shared helpers for integration tests (public API only).

#![allow(dead_code)]

pub mod wycheproof;

use embedded_sec_secure_boot_verify::{crc32_iso_hdlc, BLOCK_LEN};

/// Decodes lowercase/uppercase hex; panics on malformed input (test data only).
pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Decodes hex into a fixed-size array; panics if the length differs.
pub fn hex_array<const N: usize>(s: &str) -> [u8; N] {
    let v = hex(s);
    <[u8; N]>::try_from(v.as_slice()).expect("hex length")
}

/// Recomputes and stores the block CRC after a test modified covered bytes.
pub fn reseal(block: &mut [u8; BLOCK_LEN]) {
    let crc = crc32_iso_hdlc(&block[..1196]);
    block[1196..1200].copy_from_slice(&crc.to_le_bytes());
}

/// Places `block` into an otherwise erased 4096-byte signature sector at `slot`.
pub fn sector_with(slot: usize, block: &[u8; BLOCK_LEN]) -> Vec<u8> {
    let mut s = vec![0xFFu8; 4096];
    s[slot * BLOCK_LEN..(slot + 1) * BLOCK_LEN].copy_from_slice(block);
    s
}
