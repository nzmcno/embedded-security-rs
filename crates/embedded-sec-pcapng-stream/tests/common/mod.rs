//! Hand-built synthetic pcapng blocks for integration tests (either byte
//! order). Layouts follow draft-ietf-opsawg-pcapng-06 sections 3.1, 3.5, 4.x.
#![allow(dead_code)]

use embedded_sec_pcapng_stream::Endianness;

pub fn u16b(e: Endianness, v: u16) -> [u8; 2] {
    match e {
        Endianness::Little => v.to_le_bytes(),
        Endianness::Big => v.to_be_bytes(),
    }
}

pub fn u32b(e: Endianness, v: u32) -> [u8; 4] {
    match e {
        Endianness::Little => v.to_le_bytes(),
        Endianness::Big => v.to_be_bytes(),
    }
}

pub fn u64b(e: Endianness, v: u64) -> [u8; 8] {
    match e {
        Endianness::Little => v.to_le_bytes(),
        Endianness::Big => v.to_be_bytes(),
    }
}

fn pad(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

/// Generic block: type, total length, body padded to 4, trailing length.
pub fn block(e: Endianness, block_type: u32, body: &[u8]) -> Vec<u8> {
    let mut b = body.to_vec();
    pad(&mut b);
    let total = u32::try_from(b.len() + 12).unwrap();
    let mut v = Vec::new();
    v.extend_from_slice(&u32b(e, block_type));
    v.extend_from_slice(&u32b(e, total));
    v.extend_from_slice(&b);
    v.extend_from_slice(&u32b(e, total));
    v
}

/// One option TLV with padding.
pub fn opt(e: Endianness, code: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&u16b(e, code));
    v.extend_from_slice(&u16b(e, u16::try_from(value.len()).unwrap()));
    v.extend_from_slice(value);
    pad(&mut v);
    v
}

pub fn end_of_opt() -> Vec<u8> {
    vec![0, 0, 0, 0]
}

/// SHB version major.minor with section length and options.
pub fn shb_with(e: Endianness, major: u16, minor: u16, section_len: u64, options: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u32b(e, 0x1A2B_3C4D));
    body.extend_from_slice(&u16b(e, major));
    body.extend_from_slice(&u16b(e, minor));
    body.extend_from_slice(&u64b(e, section_len));
    body.extend_from_slice(options);
    block(e, 0x0A0D_0D0A, &body)
}

/// SHB 1.0, unspecified length, no options.
pub fn shb(e: Endianness) -> Vec<u8> {
    shb_with(e, 1, 0, u64::MAX, &[])
}

pub fn idb(e: Endianness, link_type: u16, snap_len: u32, options: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u16b(e, link_type));
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&u32b(e, snap_len));
    body.extend_from_slice(options);
    block(e, 1, &body)
}

/// EPB with captured data `data` (padded) and options.
pub fn epb(e: Endianness, interface_id: u32, ts: u64, original_len: u32, data: &[u8], options: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u32b(e, interface_id));
    body.extend_from_slice(&u32b(e, (ts >> 32) as u32));
    body.extend_from_slice(&u32b(e, ts as u32));
    body.extend_from_slice(&u32b(e, u32::try_from(data.len()).unwrap()));
    body.extend_from_slice(&u32b(e, original_len));
    body.extend_from_slice(data);
    pad(&mut body);
    body.extend_from_slice(options);
    block(e, 6, &body)
}

pub fn spb(e: Endianness, original_len: u32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u32b(e, original_len));
    body.extend_from_slice(data);
    block(e, 3, &body)
}

pub fn isb(e: Endianness, interface_id: u32, ts: u64, options: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u32b(e, interface_id));
    body.extend_from_slice(&u32b(e, (ts >> 32) as u32));
    body.extend_from_slice(&u32b(e, ts as u32));
    body.extend_from_slice(options);
    block(e, 5, &body)
}

pub fn dsb(e: Endianness, secrets_type: u32, secrets: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u32b(e, secrets_type));
    body.extend_from_slice(&u32b(e, u32::try_from(secrets.len()).unwrap()));
    body.extend_from_slice(secrets);
    pad(&mut body);
    block(e, 0x0A, &body)
}

/// NRB from already-encoded records (each via [`opt`]-style TLV), an
/// automatically appended `nrb_record_end`, then options.
pub fn nrb(e: Endianness, records: &[u8], options: &[u8]) -> Vec<u8> {
    let mut body = records.to_vec();
    body.extend_from_slice(&[0, 0, 0, 0]);
    body.extend_from_slice(options);
    block(e, 4, &body)
}

/// Concatenates block encodings.
pub fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
