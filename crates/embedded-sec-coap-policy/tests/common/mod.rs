//! Synthetic CoAP message builders for tests (test-only, std).
#![allow(dead_code)]

pub const CON: u8 = 0;
pub const NON: u8 = 1;
pub const ACK: u8 = 2;
pub const RST: u8 = 3;

/// One option (number, value).
pub fn opt(number: u16, value: &[u8]) -> (u16, Vec<u8>) {
    (number, value.to_vec())
}

/// Nibble plus extended bytes for an option delta or length (RFC 7252 §3.1).
fn nibble(v: u32) -> (u8, Vec<u8>) {
    if v < 13 {
        (u8::try_from(v).unwrap(), Vec::new())
    } else if v < 269 {
        (13, vec![u8::try_from(v - 13).unwrap()])
    } else {
        (14, u16::try_from(v - 269).unwrap().to_be_bytes().to_vec())
    }
}

/// Encodes options; `options` must be sorted by number.
pub fn encode_options(options: &[(u16, Vec<u8>)], out: &mut Vec<u8>) {
    let mut previous = 0u16;
    for (number, value) in options {
        let delta = u32::from(*number - previous);
        previous = *number;
        let (dn, dext) = nibble(delta);
        let (ln, lext) = nibble(u32::try_from(value.len()).unwrap());
        out.push((dn << 4) | ln);
        out.extend_from_slice(&dext);
        out.extend_from_slice(&lext);
        out.extend_from_slice(value);
    }
}

/// Builds a version-1 message. `payload` empty means no marker.
pub fn message(
    message_type: u8,
    code: u8,
    message_id: u16,
    token: &[u8],
    options: &[(u16, Vec<u8>)],
    payload: &[u8],
) -> Vec<u8> {
    let tkl = u8::try_from(token.len()).unwrap();
    let mut out = vec![0x40 | (message_type << 4) | tkl, code];
    out.extend_from_slice(&message_id.to_be_bytes());
    out.extend_from_slice(token);
    encode_options(options, &mut out);
    if !payload.is_empty() {
        out.push(0xFF);
        out.extend_from_slice(payload);
    }
    out
}
