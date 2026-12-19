//! Test-only BER encoder for building synthetic SNMP messages.
//!
//! Lengths are computed by the encoder, so fixtures do not depend on
//! hand-counted length octets (one hand-derived vector lives in
//! `messages.rs`).
#![allow(dead_code)]

pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const SEQUENCE: u8 = 0x30;

pub const GET: u8 = 0xA0;
pub const GET_NEXT: u8 = 0xA1;
pub const RESPONSE: u8 = 0xA2;
pub const SET: u8 = 0xA3;
pub const TRAP_V1: u8 = 0xA4;
pub const GET_BULK: u8 = 0xA5;
pub const TRAP_V2: u8 = 0xA7;
pub const REPORT: u8 = 0xA8;

/// IANA PEN 32473 (reserved for documentation, RFC 5612) with the high bit
/// set, format 4 (text) "lab".
pub const ENGINE_ID: [u8; 8] = [0x80, 0x00, 0x7E, 0xD9, 0x04, b'l', b'a', b'b'];

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        assert!(len <= 0xFFFF, "test encoder supports up to 65535 octets");
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Minimal two's complement content octets (X.690 §8.3.2).
pub fn encode_i64(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let b = bytes[start];
        let next = bytes[start + 1];
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xFF && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

/// Minimal content octets for a non-negative application integer.
pub fn encode_u64(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut out = Vec::new();
    if bytes[first_nonzero] & 0x80 != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(&bytes[first_nonzero..]);
    out
}

/// OID content octets from arcs (first two arcs combined as 40*x+y).
pub fn encode_oid(arcs: &[u32]) -> Vec<u8> {
    assert!(arcs.len() >= 2);
    let mut out = Vec::new();
    encode_subid(arcs[0] * 40 + arcs[1], &mut out);
    for &arc in &arcs[2..] {
        encode_subid(arc, &mut out);
    }
    out
}

pub fn encode_subid(value: u32, out: &mut Vec<u8>) {
    let mut groups = [0u8; 5];
    let mut n = 0;
    let mut x = value;
    loop {
        groups[n] = (x & 0x7F) as u8;
        n += 1;
        x >>= 7;
        if x == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        let mut b = groups[i];
        if i != 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

pub fn int(value: i64) -> Vec<u8> {
    tlv(INTEGER, &encode_i64(value))
}

pub fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(OCTET_STRING, bytes)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn oid(arcs: &[u32]) -> Vec<u8> {
    tlv(0x06, &encode_oid(arcs))
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

pub fn varbind(name: &[u32], value: Vec<u8>) -> Vec<u8> {
    seq(&[oid(name), value])
}

/// Standard or bulk PDU: tag { request-id, a, b, varbinds }.
pub fn pdu(tag: u8, request_id: i64, a: i64, b: i64, varbinds: &[Vec<u8>]) -> Vec<u8> {
    tlv(tag, &[int(request_id), int(a), int(b), seq(varbinds)].concat())
}

pub fn community_message(version: i64, community: &[u8], pdu: Vec<u8>) -> Vec<u8> {
    seq(&[int(version), octets(community), pdu])
}

pub fn usm(engine_id: &[u8], user: &[u8], auth: &[u8], privacy: &[u8]) -> Vec<u8> {
    seq(&[
        octets(engine_id),
        int(7),
        int(1234),
        octets(user),
        octets(auth),
        octets(privacy),
    ])
}

pub fn scoped(context_engine_id: &[u8], context_name: &[u8], pdu: Vec<u8>) -> Vec<u8> {
    seq(&[octets(context_engine_id), octets(context_name), pdu])
}

/// v3 message; `security_parameters` is the raw OCTET STRING content and
/// `data` is a complete ScopedPDU SEQUENCE or encryptedPDU OCTET STRING TLV.
pub fn v3_message(flags: &[u8], model: i64, security_parameters: &[u8], data: Vec<u8>) -> Vec<u8> {
    seq(&[
        int(3),
        seq(&[int(42), int(65_507), octets(flags), int(model)]),
        octets(security_parameters),
        data,
    ])
}

/// A v2c GetRequest for sysDescr.0 with the given community.
pub fn v2c_get(community: &[u8]) -> Vec<u8> {
    community_message(
        1,
        community,
        pdu(GET, 1, 0, 0, &[varbind(&[1, 3, 6, 1, 2, 1, 1, 1, 0], null())]),
    )
}
