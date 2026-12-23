//! Test-only dataset encoder.
//!
//! Shared by the unit tests, `tests/` and `fuzz/` through `#[path]`. It uses
//! nothing from the crate and works differently from the decoder (one shifted
//! integer per timestamp, one loop per channel mask), so that a decoder error
//! is not mirrored in the test data.
#![allow(dead_code)]

use std::vec::Vec;

/// Invented secrets. They are printable, so that a leak as text is found, and
/// no four neighbouring characters occur in a message or type name.
pub(crate) const NETWORK_KEY: [u8; 16] = *b"Hj5Rn8Wc3Yp6Gd1F";
pub(crate) const PSKC: [u8; 16] = *b"qv7Zw2Xk9Lm4Tb8R";

/// Channels 11 to 26, bit `k` for channel `k`.
pub(crate) const ALL_CHANNELS: u32 = 0x07FF_F800;

/// One TLV in the short form.
pub(crate) fn tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 0xFF, "too long for the short form");
    let mut bytes = Vec::from([tlv_type, value.len() as u8]);
    bytes.extend_from_slice(value);
    bytes
}

/// One TLV in the extended form.
pub(crate) fn extended_tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut bytes = Vec::from([tlv_type, 0xFF, (len / 256) as u8, (len % 256) as u8]);
    bytes.extend_from_slice(value);
    bytes
}

/// Lowercase hexadecimal text.
pub(crate) fn hex(bytes: &[u8]) -> std::string::String {
    bytes.iter().map(|byte| std::format!("{byte:02x}")).collect()
}

/// A channel mask entry for page 0.
pub(crate) fn mask_entry(channels: u32) -> [u8; 6] {
    let mut entry = [0, 4, 0, 0, 0, 0];
    for channel in 0..32 {
        if channels & (1 << channel) != 0 {
            entry[2 + channel / 8] |= 0x80 >> (channel % 8);
        }
    }
    entry
}

/// Seconds, ticks and the authoritative flag of a timestamp.
pub(crate) type Time = (u64, u16, bool);

/// The contents of a dataset. `None` leaves an element out.
#[derive(Clone, Copy)]
pub(crate) struct Fields<'a> {
    pub(crate) active_timestamp: Option<Time>,
    pub(crate) pending_timestamp: Option<Time>,
    pub(crate) delay_ms: Option<u32>,
    pub(crate) channel: Option<(u8, u16)>,
    pub(crate) channels: Option<u32>,
    pub(crate) pan_id: Option<u16>,
    pub(crate) extended_pan_id: Option<[u8; 8]>,
    pub(crate) name: Option<&'a [u8]>,
    pub(crate) prefix: Option<[u8; 8]>,
    pub(crate) network_key: Option<[u8; 16]>,
    pub(crate) pskc: Option<[u8; 16]>,
    /// Rotation time in hours and the flag bytes.
    pub(crate) policy: Option<(u16, &'a [u8])>,
    /// Raw bytes appended to the dataset.
    pub(crate) extra: &'a [u8],
}

impl<'a> Fields<'a> {
    /// A complete active dataset without findings. The policy allows nothing
    /// that is reported: bits `o`, `n`, `r`, `c` are 0, the inverted ones 1.
    pub(crate) const CLEAN: Self = Self {
        active_timestamp: Some((1_700_000_000, 12, true)),
        pending_timestamp: None,
        delay_ms: None,
        channel: Some((0, 20)),
        channels: Some(ALL_CHANNELS),
        pan_id: Some(0x9AB3),
        extended_pan_id: Some([0x02, 0xC4, 0x5E, 0x11, 0x90, 0x7B, 0xD8, 0x36]),
        name: Some(b"Example Lab Net"),
        prefix: Some([0xFD, 0x3E, 0x81, 0xD0, 0xA7, 0x4C, 0x00, 0x05]),
        network_key: Some(NETWORK_KEY),
        pskc: Some(PSKC),
        policy: Some((672, &[0x07, 0xF8])),
        extra: &[],
    };

    /// A complete pending dataset without findings.
    pub(crate) const PENDING: Self = Self {
        pending_timestamp: Some((1_700_000_100, 0, false)),
        delay_ms: Some(300_000),
        ..Self::CLEAN
    };

    /// The TLV bytes. The secrets are neither first nor last.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tlv_type, time) in [(14, self.active_timestamp), (51, self.pending_timestamp)] {
            if let Some((seconds, ticks, authoritative)) = time {
                let packed = (seconds << 16) | (u64::from(ticks) << 1) | u64::from(authoritative);
                bytes.extend(tlv(tlv_type, &packed.to_be_bytes()));
            }
        }
        if let Some(delay) = self.delay_ms {
            bytes.extend(tlv(52, &delay.to_be_bytes()));
        }
        if let Some((page, number)) = self.channel {
            bytes.extend(tlv(0, &[page, (number / 256) as u8, (number % 256) as u8]));
        }
        if let Some(channels) = self.channels {
            bytes.extend(tlv(53, &mask_entry(channels)));
        }
        if let Some(id) = self.extended_pan_id {
            bytes.extend(tlv(2, &id));
        }
        if let Some(key) = self.network_key {
            bytes.extend(tlv(5, &key));
        }
        if let Some(name) = self.name {
            bytes.extend(tlv(3, name));
        }
        if let Some(prefix) = self.prefix {
            bytes.extend(tlv(7, &prefix));
        }
        if let Some(pskc) = self.pskc {
            bytes.extend(tlv(4, &pskc));
        }
        if let Some(id) = self.pan_id {
            bytes.extend(tlv(1, &id.to_be_bytes()));
        }
        if let Some((rotation_hours, flags)) = self.policy {
            let mut value = Vec::from(rotation_hours.to_be_bytes());
            value.extend_from_slice(flags);
            bytes.extend(tlv(12, &value));
        }
        bytes.extend_from_slice(self.extra);
        bytes
    }
}
