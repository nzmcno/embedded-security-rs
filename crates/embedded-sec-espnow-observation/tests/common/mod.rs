//! Synthetic frames for the tests. All addresses are locally administered and
//! belong to no device.
#![allow(dead_code)] // not every test file uses every helper

use embedded_sec_espnow_observation::{Fcs, FindingKind, Findings, MacAddr, RxMeta};

pub const A: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x0a]);
pub const B: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x0b]);
pub const C: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x0c]);
pub const ALL: MacAddr = MacAddr::BROADCAST;

/// Frame Control flags, second octet.
pub const RETRY: u8 = 0x08;
pub const PROTECTED: u8 = 0x40;

/// 24-octet header of an action frame (subtype 13 gives `0xd0`), fragment 0.
pub fn header(sender: MacAddr, receiver: MacAddr, flags: u8, sequence: u16) -> Vec<u8> {
    let mut frame = vec![0xd0, flags, 0, 0];
    frame.extend(receiver.octets());
    frame.extend(sender.octets());
    frame.extend(ALL.octets());
    frame.extend((sequence << 4).to_le_bytes());
    frame
}

/// Vendor element with OUI `18:fe:34` and type 4.
pub fn element(version_octet: u8, body_len: usize) -> Vec<u8> {
    let length = u8::try_from(5 + body_len).expect("an element holds at most 250 body octets");
    let mut element = vec![221, length, 0x18, 0xfe, 0x34, 4, version_octet];
    element.extend(std::iter::repeat(0x5a).take(body_len));
    element
}

/// Readable frame with the given elements.
pub fn with_elements(
    sender: MacAddr,
    receiver: MacAddr,
    flags: u8,
    sequence: u16,
    random: u32,
    elements: &[Vec<u8>],
) -> Vec<u8> {
    let mut frame = header(sender, receiver, flags, sequence);
    frame.extend([127, 0x18, 0xfe, 0x34]);
    frame.extend(random.to_be_bytes());
    for element in elements {
        frame.extend(element);
    }
    frame
}

/// Readable version 1.0 frame with 5 body octets.
pub fn plain(sender: MacAddr, receiver: MacAddr, sequence: u16, random: u32) -> Vec<u8> {
    with_elements(sender, receiver, 0, sequence, random, &[element(1, 5)])
}

/// The same with the retry bit.
pub fn plain_retry(sender: MacAddr, receiver: MacAddr, sequence: u16, random: u32) -> Vec<u8> {
    with_elements(sender, receiver, RETRY, sequence, random, &[element(1, 5)])
}

/// CCMP-like frame: 8-octet header, `content_len` octets, 8-octet MIC. The
/// content is filler, nothing is encrypted.
pub fn protected_with(
    sender: MacAddr,
    receiver: MacAddr,
    flags: u8,
    sequence: u16,
    packet_number: u64,
    key_id: u8,
    content_len: usize,
) -> Vec<u8> {
    let mut frame = header(sender, receiver, PROTECTED | flags, sequence);
    let pn = packet_number.to_le_bytes();
    frame.extend([pn[0], pn[1], 0, 0x20 | (key_id << 6), pn[2], pn[3], pn[4], pn[5]]);
    frame.extend(std::iter::repeat(0xa5).take(content_len + 8));
    frame
}

/// Protected frame that matches ESP-NOW: key ID 3, one element with 5 body
/// octets (content 15 + 5).
pub fn protected(sender: MacAddr, receiver: MacAddr, sequence: u16, packet_number: u64) -> Vec<u8> {
    protected_with(sender, receiver, 0, sequence, packet_number, 3, 20)
}

pub fn at(now_ms: u64) -> RxMeta {
    RxMeta::new(now_ms, Fcs::Absent)
}

/// Codes of all findings; empties the buffer. Fails if findings were lost.
pub fn codes<const M: usize>(findings: &mut Findings<M>) -> Vec<&'static str> {
    assert_eq!(findings.dropped(), 0);
    let codes = findings.iter().map(|finding| finding.code()).collect();
    findings.clear();
    codes
}

/// First finding with this code.
pub fn kind<const M: usize>(findings: &Findings<M>, code: &str) -> Option<FindingKind> {
    findings
        .iter()
        .find(|finding| finding.code() == code)
        .map(|finding| finding.kind)
}
