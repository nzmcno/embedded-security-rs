//! Builds synthetic frames. No bytes come from real meters or from the example
//! telegrams of a specification.
#![allow(dead_code)] // Each test file uses a part of it.

use embedded_sec_wmbus_metadata::crc16;

/// Sender in link order: manufacturer AAA, number 1, version 1, water meter.
pub const METER: [u8; 8] = [0x21, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07];
/// An adapter: manufacturer AAA, number 99, version 1, wired adapter.
pub const ADAPTER: [u8; 8] = [0x21, 0x04, 0x99, 0x00, 0x00, 0x00, 0x01, 0x38];
/// `METER` in the order of the transport header.
pub const METER_IN_HEADER: [u8; 8] = [0x01, 0x00, 0x00, 0x00, 0x21, 0x04, 0x01, 0x07];

pub const SND_NR: u8 = 0x44;
pub const RSP_UD: u8 = 0x08;

/// A frame without CRCs.
pub fn frame(control: u8, sender: [u8; 8], upper: &[u8]) -> Vec<u8> {
    let mut out = vec![0, control];
    out.extend_from_slice(&sender);
    out.extend_from_slice(upper);
    out[0] = u8::try_from(out.len() - 1).expect("short test frame");
    out
}

/// A frame that `METER` sends by itself.
pub fn sent(upper: &[u8]) -> Vec<u8> {
    frame(SND_NR, METER, upper)
}

fn block(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    out.extend_from_slice(&crc16(data).to_be_bytes());
}

/// Adds the CRCs of format A.
pub fn format_a(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    block(&mut out, &plain[..10]);
    for data in plain[10..].chunks(16) {
        block(&mut out, data);
    }
    out
}

/// Adds the CRCs of format B, which the length byte counts.
pub fn format_b(plain: &[u8]) -> Vec<u8> {
    let mut data = plain.to_vec();
    let crcs = if data.len() > 126 { 4 } else { 2 };
    data[0] = u8::try_from(data.len() + crcs - 1).expect("short test frame");
    let mut out = Vec::new();
    block(&mut out, &data[..data.len().min(126)]);
    if data.len() > 126 {
        block(&mut out, &data[126..]);
    }
    out
}

/// Short header (CI 7A) with status 0, then `data`.
pub fn short_header(access: u8, configuration: u16, data: &[u8]) -> Vec<u8> {
    let [low, high] = configuration.to_le_bytes();
    let mut out = vec![0x7A, access, 0x00, low, high];
    out.extend_from_slice(data);
    out
}

/// Authentication layer: unfragmented, counter, code of eight bytes.
pub fn authentication_layer(counter: u32) -> Vec<u8> {
    let mut out = vec![0x90, 15, 0x00, 0x2C, 0x25];
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&[0xC0; 8]);
    out
}

/// Stands for ciphertext. No byte is `2F`, and the first bytes depend on
/// `seed`.
pub fn cipher(len: usize, seed: u8) -> Vec<u8> {
    vec![0x80 | (seed & 0x7F); len]
}

/// Mode 7 with everything encrypted, counter and code.
pub fn mode_7(counter: u32, seed: u8) -> Vec<u8> {
    let mut upper = authentication_layer(counter);
    let mut data = vec![0x10];
    data.extend(cipher(16, seed));
    upper.extend(short_header(1, 0x0710, &data));
    sent(&upper)
}
