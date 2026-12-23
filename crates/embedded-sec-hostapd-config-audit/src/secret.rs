//! Rating of secrets. A rating is all that leaves this module.

use crate::field::Field;
use crate::finding::FindingKind;

/// Example passphrases, passwords and RADIUS secrets. All were read on 2026-12-23
/// in `hostapd.conf` and `wpa_supplicant.conf` of hostap commit 6eb51e8f, except
/// the last two: `clients.conf` of FreeRADIUS 3.2 and the softAP example of ESP-IDF
/// 5.3.
const EXAMPLES: [&[u8]; 14] = [
    b"secret passphrase",
    b"very secret passphrase",
    b"not so secure passphrase",
    b"example secret",
    b"really secret",
    b"0123456789",
    b"12345678",
    b"secret",
    b"secret2",
    b"radsec",
    b"password",
    b"foobar",
    b"testing123",
    b"mypassword",
];

/// Example keys of 64 hexadecimal digits, from the same two files of hostap.
const EXAMPLE_KEYS: [&[u8]; 3] = [
    b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    b"06b4be19da289f475aa46a33cb793029d4ab3db7a23ee92382eb0106c72ac7bb",
    b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
];

/// Example PIN of `hostapd.conf`, also the one that many documents use.
const EXAMPLE_PIN: &[u8] = b"12345670";

/// What the crate tells about a secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Rating {
    Example,
    Weak,
    /// None of the simple rules applies. This does not make it a good secret.
    NoRemark,
}

impl Rating {
    pub(crate) const fn finding(self, field: Field) -> Option<FindingKind> {
        match self {
            Self::Example => Some(FindingKind::SecretExample(field)),
            Self::Weak => Some(FindingKind::SecretWeak(field)),
            Self::NoRemark => None,
        }
    }
}

/// Rates a passphrase, password or shared secret.
pub(crate) fn rate(secret: &[u8]) -> Rating {
    if is_one_of(&EXAMPLES, secret) {
        return Rating::Example;
    }
    let only_digits = secret.iter().all(u8::is_ascii_digit);
    if secret.len() < 12 || (only_digits && secret.len() < 20) || has_few_values(secret) {
        Rating::Weak
    } else {
        Rating::NoRemark
    }
}

/// Rates a key. `None` if it is not one of 64 hexadecimal digits.
pub(crate) fn rate_key(key: &[u8]) -> Option<Rating> {
    if key.len() != 64 || !key.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    Some(if is_one_of(&EXAMPLE_KEYS, key) {
        Rating::Example
    } else if has_few_values(key) {
        Rating::Weak
    } else {
        Rating::NoRemark
    })
}

pub(crate) fn is_example_pin(pin: &[u8]) -> bool {
    pin == EXAMPLE_PIN
}

fn is_one_of(examples: &[&[u8]], secret: &[u8]) -> bool {
    examples
        .iter()
        .any(|example| example.eq_ignore_ascii_case(secret))
}

/// Whether there are fewer than five different characters.
fn has_few_values(secret: &[u8]) -> bool {
    let mut seen = [false; 256];
    for byte in secret {
        if let Some(value) = seen.get_mut(usize::from(byte.to_ascii_lowercase())) {
            *value = true;
        }
    }
    seen.iter().filter(|value| **value).count() < 5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrases() {
        for (secret, expected) in [
            (&b"Secret Passphrase"[..], Rating::Example),
            (b"", Rating::Weak),
            (b"abcdefghijk", Rating::Weak),
            (b"abcdefghijkl", Rating::NoRemark),
            (b"1234567890123456789", Rating::Weak),
            (b"12345678901234567890", Rating::NoRemark),
            (b"abcdabcdabcdabcd", Rating::Weak),
            (b"ABCDabcdABCDabcd", Rating::Weak),
            (b"abcdeabcdeabcde", Rating::NoRemark),
        ] {
            assert_eq!(rate(secret), expected, "{secret:?}");
        }
        for example in EXAMPLES {
            assert_eq!(rate(example), Rating::Example);
        }
    }

    #[test]
    fn keys() {
        for example in EXAMPLE_KEYS {
            assert_eq!(rate_key(example), Some(Rating::Example));
        }
        assert_eq!(rate_key(&[b'0'; 64]), Some(Rating::Weak));
        assert_eq!(rate_key(&[b'0'; 63]), None);
        assert_eq!(rate_key(&[b'g'; 64]), None);
        assert_eq!(rate_key(&b"0011223344".repeat(7)[..64]), Some(Rating::NoRemark));
    }

    #[test]
    fn pin() {
        assert!(is_example_pin(b"12345670"));
        assert!(!is_example_pin(b"12345671"));
    }
}
