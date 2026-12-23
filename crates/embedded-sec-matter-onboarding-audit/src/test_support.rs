//! Test-only encoder for onboarding payloads.
//!
//! Compiled into the unit tests, and into the integration tests and the fuzz
//! target through `#[path]`. It is never part of the library. It shares no code
//! or tables with the decoder, so that a mistake in one is not repeated in the
//! other.
#![allow(dead_code)]

use std::string::String;

/// Field values of a QR payload (Matter Core 1.0 §5.1.3.1, Table 35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fields {
    pub(crate) version: u8,
    pub(crate) vendor_id: u16,
    pub(crate) product_id: u16,
    pub(crate) flow: u8,
    pub(crate) discovery: u8,
    pub(crate) discriminator: u16,
    pub(crate) passcode: u32,
    pub(crate) padding: u8,
}

impl Fields {
    /// A synthetic payload that a production audit has nothing to say about.
    pub(crate) const CLEAN: Self = Self {
        version: 0,
        vendor_id: 0x1234,
        product_id: 0x5678,
        flow: 0,
        discovery: 0x04,
        discriminator: 0x5A5,
        passcode: 58_374_261,
        padding: 0,
    };

    /// Packs the fields into the 11-byte structure, least significant bit first.
    pub(crate) fn pack(&self) -> [u8; 11] {
        let mut packed = 0u128;
        let mut used = 0u32;
        for (value, bits) in [
            (u32::from(self.version), 3u32),
            (u32::from(self.vendor_id), 16),
            (u32::from(self.product_id), 16),
            (u32::from(self.flow), 2),
            (u32::from(self.discovery), 8),
            (u32::from(self.discriminator), 12),
            (self.passcode, 27),
            (u32::from(self.padding), 4),
        ] {
            assert_eq!(value >> bits, 0, "test fixture field does not fit");
            packed |= u128::from(value) << used;
            used += bits;
        }
        assert_eq!(used, 88);
        let mut bytes = [0u8; 11];
        bytes.copy_from_slice(&packed.to_le_bytes()[..11]);
        bytes
    }

    /// Base-38 content without the `MT:` prefix.
    pub(crate) fn content(&self, tlv: &[u8]) -> String {
        let mut bytes = self.pack().to_vec();
        bytes.extend_from_slice(tlv);
        base38_encode(&bytes)
    }

    /// Complete QR text.
    pub(crate) fn qr_text(&self, tlv: &[u8]) -> String {
        std::format!("MT:{}", self.content(tlv))
    }

    /// 11-digit manual code for the same device.
    pub(crate) fn short_code(&self) -> String {
        manual_code(self.discriminator, self.passcode, None)
    }

    /// 21-digit manual code for the same device.
    pub(crate) fn long_code(&self) -> String {
        let ids = Some((self.vendor_id, self.product_id));
        manual_code(self.discriminator, self.passcode, ids)
    }
}

/// Base-38 encoding (§5.1.3.1, "Method").
pub(crate) fn base38_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 38] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let mut value = 0usize;
        for &byte in group.iter().rev() {
            value = value * 256 + usize::from(byte);
        }
        for _ in 0..[2, 4, 5][group.len() - 1] {
            text.push(char::from(ALPHABET[value % 38]));
            value /= 38;
        }
        assert_eq!(value, 0);
    }
    text
}

/// Manual pairing code (§5.1.4.1, Tables 39 and 40).
pub(crate) fn manual_code(discriminator: u16, passcode: u32, ids: Option<(u16, u16)>) -> String {
    let discriminator = u32::from(discriminator);
    let first = (u32::from(ids.is_some()) << 2) | (discriminator >> 10);
    let second = ((discriminator & 0x300) << 6) | (passcode & 0x3FFF);
    let third = passcode >> 14;
    let mut body = std::format!("{first}{second:05}{third:04}");
    if let Some((vendor_id, product_id)) = ids {
        body.push_str(&std::format!("{vendor_id:05}{product_id:05}"));
    }
    with_check_digit(&body)
}

/// Appends the Verhoeff check digit to a string of ASCII digits.
pub(crate) fn with_check_digit(body: &str) -> String {
    const STEP: [usize; 10] = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4];
    let mut product = 0usize;
    for (index, byte) in body.bytes().rev().enumerate() {
        let mut digit = usize::from(byte - b'0');
        for _ in 0..(index + 1) % 8 {
            digit = STEP[digit];
        }
        product = dihedral(product, digit);
    }
    let check = if product < 5 {
        (5 - product) % 5
    } else {
        product
    };
    std::format!("{body}{check}")
}

/// Multiplication in the dihedral group D5: 0–4 are rotations, 5–9 reflections.
pub(crate) fn dihedral(a: usize, b: usize) -> usize {
    match (a < 5, b < 5) {
        (true, true) => (a + b) % 5,
        (true, false) => 5 + (a + b - 5) % 5,
        (false, true) => 5 + (a - b) % 5,
        (false, false) => (a + 5 - b) % 5,
    }
}
