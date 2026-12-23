//! Classification of keys.

use core::fmt;

const KEY_LEN: usize = 32;
/// Base64 digits of a key: 256 bits need 43 digits, which hold 258.
const KEY_DIGITS: usize = 43;

/// Private, preshared and public keys that public documentation prints.
///
/// Read on 2026-12-23. Line numbers of web pages are those of the HTML source.
const PUBLISHED_KEYS: [[u8; KEY_LEN]; 22] = [
    // Private keys. wg(8) and wg-quick(8) at man7.org, examples;
    // https://www.wireguard.com/ :205 (its public key is HIgo...).
    from_text("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="),
    // https://www.wireguard.com/ :223 (its public key is gN65...).
    from_text("gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE="),
    // wg-quick(8), first example.
    from_text("oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM="),
    // https://www.wireguard.com/xplatform/ :201, :226.
    from_hex("e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a"),
    // trombik/esp_wireguard 9217c5b, examples/demo/main/Kconfig.projbuild:24.
    from_text("IsvT72MAXzA8EtV0FSD1QT59B4x0oe6Uea5rd/dDzhE="),
    // smartalock/wireguard-lwip cfba916, README.md:101.
    from_text("8BU1giso23adjCk93dnpLJnK788bRAtpZxs8d+Jo+Vg="),
    // docs.rs, wireguard-conf 2.0.0, struct PrivateKey.
    from_text("sJkP2oorqrq49P6Ln25MWo3X04PxhB8k+RnJJnZ4gEo="),
    // docs.rs, defguard_wireguard_rs 0.12.7, crate page.
    from_text("AAECAwQFBgcICQoLDA0OD/Dh0sO0pZaHeGlaSzwtHg8="),
    // Preshared keys. wg-quick(8), first example.
    from_text("/UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak="),
    // https://www.wireguard.com/xplatform/ :204, :231.
    from_hex("188515093e952f5f22e865cef3012e72f8b5f0b598ac0309d5dacce3b70fcf52"),
    // trombik/esp_wireguard 9217c5b, examples/demo/main/Kconfig.projbuild:54.
    from_text("0/2H97Sd5EJ9LAAAYUglVjPYv7ihNIm/ziuv6BtSI50="),
    // Public keys. wg(8), wg-quick(8), https://www.wireguard.com/ :209-217.
    from_text("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="),
    from_text("TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="),
    from_text("gN65BkIKy1eCE9pP1wdc8ROUtkHLF2PfAqYdyYBz6EA="),
    // https://www.wireguard.com/ :227.
    from_text("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="),
    // wg-quick(8), first example.
    from_text("GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU="),
    // https://www.wireguard.com/xplatform/ :203, :207, :213, :245.
    from_hex("b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33"),
    from_hex("58402e695ba1772b1cc9309755f043251ea77fdcf10fbe63989ceb7e19321376"),
    from_hex("662e14fd594556f522604703340351258903b64f35553763f19426ab2a515c58"),
    from_hex("e818b58db5274087fcc1be5dc728cf53d3b5726b4cef6b9bab8f8f8c2452c25c"),
    // trombik/esp_wireguard 9217c5b, examples/demo/main/Kconfig.projbuild:48.
    from_text("FjrsQ/HD1Q8fUlFILIasDlOuajMeZov4NGqMJpkswiw="),
    // smartalock/wireguard-lwip cfba916, README.md:74.
    from_text("cDfetaDFWnbxts2Pbz4vFYreikPEEVhTlV/sniIEBjo="),
];

/// Everything this crate says about a key.
///
/// It does not say which published example was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyStatus {
    /// There is no key.
    Missing,
    /// All 32 bytes are zero, which means "no key" to WireGuard.
    AllZero,
    /// Not 32 bytes in base64.
    Malformed,
    /// Equal to a key printed in public documentation.
    PublishedExample,
    /// None of the above. This says nothing about how the key was generated.
    Set,
}

impl KeyStatus {
    /// Classifies a key in base64, the form that `wg genkey` prints. Empty text
    /// is [`Missing`](Self::Missing).
    ///
    /// Makes no copy of the key. No claim of constant time.
    #[must_use]
    pub fn from_base64(text: &[u8]) -> Self {
        if text.is_empty() {
            return Self::Missing;
        }
        let digits = text.strip_suffix(b"=").unwrap_or(text);
        if digits.len() != KEY_DIGITS {
            return Self::Malformed;
        }
        match classify(|index| decoded_byte(digits, index)) {
            None => Self::Malformed,
            // A tolerant reader would accept the text, so a zero or published key
            // is reported as such even without "=" or with stray bits.
            Some(Self::Set) if digits.len() == text.len() || has_stray_bits(digits) => {
                Self::Malformed
            }
            Some(status) => status,
        }
    }

    /// Classifies a key given as bytes.
    #[must_use]
    pub fn from_bytes(key: &[u8; KEY_LEN]) -> Self {
        classify(|index| key.get(index).copied()).unwrap_or(Self::Malformed)
    }
}

/// Compares a key with zero and with all published keys. `None` if a byte cannot
/// be read.
fn classify(byte_at: impl Fn(usize) -> Option<u8>) -> Option<KeyStatus> {
    let mut any_bit = 0u8;
    let mut differences = [0u8; PUBLISHED_KEYS.len()];
    for index in 0..KEY_LEN {
        let byte = byte_at(index)?;
        any_bit |= byte;
        for (difference, published) in differences.iter_mut().zip(&PUBLISHED_KEYS) {
            *difference |= byte ^ published[index];
        }
    }
    Some(if any_bit == 0 {
        KeyStatus::AllZero
    } else if differences.contains(&0) {
        KeyStatus::PublishedExample
    } else {
        KeyStatus::Set
    })
}

/// `true` if the last digit has bits that do not belong to the key.
fn has_stray_bits(digits: &[u8]) -> bool {
    digits
        .last()
        .and_then(|digit| base64_value(*digit))
        .is_some_and(|value| value & 0b11 != 0)
}

const fn base64_value(digit: u8) -> Option<u8> {
    match digit {
        b'A'..=b'Z' => Some(digit - b'A'),
        b'a'..=b'z' => Some(digit - b'a' + 26),
        b'0'..=b'9' => Some(digit - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Byte `index` of the decoded text. It always lies within two digits.
const fn decoded_byte(digits: &[u8], index: usize) -> Option<u8> {
    let bit = index * 8;
    let first = bit / 6;
    if first + 1 >= digits.len() {
        return None;
    }
    match (base64_value(digits[first]), base64_value(digits[first + 1])) {
        (Some(high), Some(low)) => {
            let pair = ((high as u16) << 6) | low as u16;
            // `bit % 6` is 0, 2 or 4. The cast drops the bits before the byte.
            Some((pair >> (4 - bit % 6)) as u8)
        }
        _ => None,
    }
}

/// Decodes a constant. A mistake in it stops the compilation.
const fn from_text(text: &str) -> [u8; KEY_LEN] {
    let text = text.as_bytes();
    assert!(text.len() == KEY_DIGITS + 1 && text[KEY_DIGITS] == b'=');
    let mut key = [0; KEY_LEN];
    let mut index = 0;
    while index < KEY_LEN {
        key[index] = match decoded_byte(text, index) {
            Some(byte) => byte,
            None => panic!("not base64"),
        };
        index += 1;
    }
    key
}

/// Decodes a constant. A mistake in it stops the compilation.
const fn from_hex(text: &str) -> [u8; KEY_LEN] {
    const fn value(digit: u8) -> u8 {
        match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            _ => panic!("not a hexadecimal digit"),
        }
    }
    let text = text.as_bytes();
    assert!(text.len() == 2 * KEY_LEN);
    let mut key = [0; KEY_LEN];
    let mut index = 0;
    while index < KEY_LEN {
        key[index] = (value(text[2 * index]) << 4) | value(text[2 * index + 1]);
        index += 1;
    }
    key
}

/// The public key of a peer.
///
/// It identifies the peer, so `Debug` shows only its status, and there is no
/// function that returns it.
#[derive(Clone, Copy)]
pub struct PublicKey {
    status: KeyStatus,
    bytes: [u8; KEY_LEN],
}

impl PublicKey {
    /// No key.
    pub const MISSING: Self = Self {
        status: KeyStatus::Missing,
        bytes: [0; KEY_LEN],
    };

    /// Reads a key in base64. Text that is not a key is noted in the
    /// [`status`](Self::status).
    #[must_use]
    pub fn from_base64(text: &[u8]) -> Self {
        let mut key = Self::MISSING;
        key.status = KeyStatus::from_base64(text);
        if key.is_readable() {
            for (index, byte) in key.bytes.iter_mut().enumerate() {
                *byte = decoded_byte(text, index).unwrap_or(0);
            }
        }
        key
    }

    /// Takes a key given as bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            status: KeyStatus::from_bytes(&bytes),
            bytes,
        }
    }

    /// What is known about the key.
    #[must_use]
    pub const fn status(&self) -> KeyStatus {
        self.status
    }

    const fn is_readable(&self) -> bool {
        !matches!(self.status, KeyStatus::Missing | KeyStatus::Malformed)
    }

    /// `true` if both are keys and equal.
    pub(crate) fn is_same_key(&self, other: &Self) -> bool {
        self.is_readable() && other.is_readable() && self.bytes == other.bytes
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;

    /// Visibly artificial: letters only.
    const SYNTHETIC: &str = "SYNTHETICSYNTHETICSYNTHETICSYNTHETIC+++KEY0=";

    /// Straightforward encoder, to check the decoder against.
    fn encode(key: &[u8; 32]) -> String {
        const DIGITS: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for byte in key {
            buffer = (buffer << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                text.push(char::from(DIGITS[(buffer >> bits) as usize & 63]));
            }
        }
        // 256 bits leave 4, padded with two zero bits.
        text.push(char::from(DIGITS[(buffer << 2) as usize & 63]));
        text.push('=');
        text
    }

    #[test]
    fn bytes_and_text_agree() {
        let mut key = [0; 32];
        for (byte, value) in key.iter_mut().zip(1..) {
            *byte = value;
        }
        for changed in 0..32 {
            key[changed] ^= 0xFF;
            let text = encode(&key);
            assert_eq!(text.len(), 44);
            assert_eq!(from_text(&text), key);
            let read = PublicKey::from_base64(text.as_bytes());
            assert_eq!(read.status(), KeyStatus::Set);
            assert!(read.is_same_key(&PublicKey::from_bytes(key)));
        }
    }

    #[test]
    fn zero_needs_every_bit() {
        assert_eq!(KeyStatus::from_bytes(&[0; 32]), KeyStatus::AllZero);
        let zero = encode(&[0; 32]);
        assert_eq!(zero, format!("{}=", "A".repeat(43)));
        assert_eq!(KeyStatus::from_base64(zero.as_bytes()), KeyStatus::AllZero);
        for index in 0..32 {
            let mut key = [0; 32];
            key[index] = 1;
            assert_eq!(KeyStatus::from_bytes(&key), KeyStatus::Set);
            let text = encode(&key);
            assert_eq!(KeyStatus::from_base64(text.as_bytes()), KeyStatus::Set);
        }
    }

    #[test]
    fn published_keys_are_recognised_and_their_neighbours_are_not() {
        for published in PUBLISHED_KEYS {
            let expected = KeyStatus::PublishedExample;
            assert_eq!(KeyStatus::from_bytes(&published), expected);
            let text = encode(&published);
            assert_eq!(KeyStatus::from_base64(text.as_bytes()), expected);
            for index in 0..32 {
                let mut changed = published;
                changed[index] ^= 0x80;
                assert_eq!(KeyStatus::from_bytes(&changed), KeyStatus::Set);
            }
        }
    }

    #[test]
    fn published_keys_are_distinct() {
        let mut keys = PUBLISHED_KEYS.to_vec();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), PUBLISHED_KEYS.len());
        assert!(!keys.contains(&[0; 32]));
    }

    #[test]
    fn malformed_text() {
        // 'K' 'E' 'Y' '0': the value of '0' is 52, so its two low bits are 0.
        assert_eq!(SYNTHETIC.len(), 44);
        assert_eq!(
            KeyStatus::from_base64(SYNTHETIC.as_bytes()),
            KeyStatus::Set
        );
        assert_eq!(KeyStatus::from_base64(b""), KeyStatus::Missing);
        for text in [
            &SYNTHETIC[..43],              // no "="
            &SYNTHETIC[..42],              // too short
            &SYNTHETIC[1..],               // too short
            "=",                           // no digits
            "SYNTHETIC",                   // too short
            "\"SYNTHETICSYNTHETICSYNTHETICSYNTHETIC++KEY0\"", // quoted
            "SYNTHETICSYNTHETICSYNTHETICSYNTHETIC++ KEY0=", // space
            "SYNTHETICSYNTHETICSYNTHETICSYNTHETIC+++KEY1=", // stray bit
            "SYNTHETICSYNTHETICSYNTHETICSYNTHETIC++-KEY0=", // URL alphabet
            "SYNTHETICSYNTHETICSYNTHETICSYNTHETIC+++KEY==", // 42 digits
        ] {
            assert_eq!(
                KeyStatus::from_base64(text.as_bytes()),
                KeyStatus::Malformed,
                "{text}"
            );
        }
    }

    #[test]
    fn a_loose_spelling_does_not_hide_a_zero_or_published_key() {
        let zero = "A".repeat(43);
        assert_eq!(KeyStatus::from_base64(zero.as_bytes()), KeyStatus::AllZero);
        // The last digit B only sets a bit that is not part of the key.
        let stray = format!("{}B=", "A".repeat(42));
        assert_eq!(KeyStatus::from_base64(stray.as_bytes()), KeyStatus::AllZero);
        for published in PUBLISHED_KEYS {
            let text = encode(&published);
            assert_eq!(
                KeyStatus::from_base64(&text.as_bytes()[..43]),
                KeyStatus::PublishedExample
            );
        }
    }

    #[test]
    fn unreadable_keys_equal_nothing() {
        let malformed = PublicKey::from_base64(b"SYNTHETIC");
        assert!(!malformed.is_same_key(&malformed));
        assert!(!PublicKey::MISSING.is_same_key(&PublicKey::MISSING));
        let zero = PublicKey::from_bytes([0; 32]);
        assert!(!zero.is_same_key(&PublicKey::MISSING));
        assert!(zero.is_same_key(&zero));
    }

    #[test]
    fn debug_shows_the_status_only() {
        let key = PublicKey::from_base64(SYNTHETIC.as_bytes());
        assert_eq!(format!("{key:?}"), "PublicKey { status: Set, .. }");
    }
}
