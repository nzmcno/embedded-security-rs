//! Builders for synthetic packets. Not every test file uses all of them.
#![allow(dead_code)]

use embedded_sec_eap_policy::{assess, EapPolicy, Exchange, Finding};

pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;

pub const IDENTITY: u8 = 1;
pub const NOTIFICATION: u8 = 2;
pub const NAK: u8 = 3;
pub const MD5: u8 = 4;
pub const GTC: u8 = 6;
pub const TLS: u8 = 13;
pub const LEAP: u8 = 17;
pub const SIM: u8 = 18;
pub const TTLS: u8 = 21;
pub const AKA: u8 = 23;
pub const PEAP: u8 = 25;
pub const MSCHAPV2: u8 = 26;
pub const FAST: u8 = 43;
pub const PWD: u8 = 52;
pub const TEAP: u8 = 55;

/// An EAP packet with a correct length.
pub fn eap(code: u8, identifier: u8, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 4).unwrap();
    let mut packet = vec![code, identifier];
    packet.extend(length.to_be_bytes());
    packet.extend(data);
    packet
}

/// An EAP packet with a one-byte type.
pub fn typed(code: u8, identifier: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    eap(code, identifier, &[&[kind][..], data].concat())
}

/// An expanded type: 254, vendor, type.
pub fn expanded_type(vendor: u32, kind: u32) -> Vec<u8> {
    let mut bytes = vec![254];
    bytes.extend(&vendor.to_be_bytes()[1..]);
    bytes.extend(kind.to_be_bytes());
    bytes
}

/// An EAP packet with an expanded type.
pub fn expanded(code: u8, identifier: u8, vendor: u32, kind: u32, data: &[u8]) -> Vec<u8> {
    eap(
        code,
        identifier,
        &[expanded_type(vendor, kind).as_slice(), data].concat(),
    )
}

/// An EAPOL frame of version 2.
pub fn eapol(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut frame = vec![2, kind];
    frame.extend(length.to_be_bytes());
    frame.extend(body);
    frame
}

fn handshake_record(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut record = vec![22, 3, 1];
    record.extend((length + 4).to_be_bytes());
    record.extend([kind, 0]);
    record.extend(length.to_be_bytes());
    record.extend(body);
    record
}

/// A ClientHello with a `supported_versions` list, or without extensions if the
/// list is empty.
pub fn client_hello(legacy: u16, versions: &[u16]) -> Vec<u8> {
    let mut body = legacy.to_be_bytes().to_vec();
    body.extend([0x55; 32]);
    body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
    if !versions.is_empty() {
        let list = u8::try_from(versions.len() * 2).unwrap();
        body.extend([0, list + 5, 0, 43, 0, list + 1, list]);
        body.extend(versions.iter().flat_map(|version| version.to_be_bytes()));
    }
    handshake_record(1, &body)
}

/// A ServerHello. TLS 1.3 is announced in the extension.
pub fn server_hello(version: u16) -> Vec<u8> {
    let mut body = version.min(0x0303).to_be_bytes().to_vec();
    body.extend([0x66; 32]);
    body.extend([0, 0x13, 0x01, 0]);
    if version == 0x0304 {
        body.extend([0, 6, 0, 43, 0, 2, 3, 4]);
    }
    handshake_record(2, &body)
}

/// Flags octet and TLS data.
pub fn framed(flags: u8, tls: &[u8]) -> Vec<u8> {
    [&[flags][..], tls].concat()
}

/// A whole session of a TLS-based method with the given hello messages.
pub fn tls_session(method: u8, identity: &[u8], client: &[u8], server: &[u8]) -> Vec<Vec<u8>> {
    vec![
        typed(REQUEST, 1, IDENTITY, b""),
        typed(RESPONSE, 1, IDENTITY, identity),
        typed(REQUEST, 2, method, &[0x20]),
        typed(RESPONSE, 2, method, &framed(0, client)),
        typed(REQUEST, 3, method, &framed(0, server)),
        typed(RESPONSE, 3, method, &framed(0, &[23, 3, 3, 0, 1, 0x77])),
        eap(SUCCESS, 3, b""),
    ]
}

/// Feeds packets of which some may be unreadable.
pub fn observe_any(packets: &[Vec<u8>]) -> Exchange {
    let mut exchange = Exchange::new();
    for packet in packets {
        let _ = exchange.observe_eap(packet);
    }
    exchange
}

/// Feeds packets that all must be readable.
pub fn observe(packets: &[Vec<u8>]) -> Exchange {
    let mut exchange = Exchange::new();
    for packet in packets {
        exchange.observe_eap(packet).unwrap();
    }
    exchange
}

pub fn findings(exchange: &Exchange, policy: &EapPolicy<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    assess(exchange, policy, |finding| findings.push(finding));
    findings
}

/// The codes of all findings under the default policy.
pub fn codes(exchange: &Exchange) -> Vec<&'static str> {
    findings(exchange, &EapPolicy::new())
        .iter()
        .map(Finding::code)
        .collect()
}
