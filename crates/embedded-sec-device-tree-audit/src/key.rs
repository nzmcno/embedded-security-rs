//! Public keys below `/signature` of a control tree.

use crate::text::{Name, Text};
use crate::tree::{be32, Node};

/// Shortest RSA modulus that is not reported as weak, in bits.
const MIN_RSA_BITS: u32 = 2048;

/// What a key is required for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Required<'a> {
    /// No `required` property. U-Boot does not insist on the key.
    No,
    /// `conf`: the chosen configuration must be signed.
    Configuration,
    /// `image`: every image must be signed.
    Image,
    /// Another value. U-Boot treats the key like one that is not required.
    Unrecognised(Text<'a>),
}

impl<'a> Required<'a> {
    pub(crate) fn from_text(text: Text<'a>) -> Self {
        if text == Text::Missing {
            Self::No
        } else if text.is("conf") {
            Self::Configuration
        } else if text.is("image") {
            Self::Image
        } else {
            Self::Unrecognised(text)
        }
    }
}

/// A public key. The numbers of the key are not checked.
#[derive(Debug, Clone, Copy)]
pub struct Key<'a>(Node<'a>);

/// Judgement of a key, without `required`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyState {
    /// The algorithm is known and every part of the key is there.
    pub(crate) usable: bool,
    /// The hash is weak or the modulus is short.
    pub(crate) weak: bool,
}

impl<'a> Key<'a> {
    pub(crate) const fn new(node: Node<'a>) -> Self {
        Self(node)
    }

    /// The node.
    #[must_use]
    pub const fn node(&self) -> Node<'a> {
        self.0
    }

    /// Name of the node, usually `key-` and the name of the key.
    #[must_use]
    pub const fn name(&self) -> Name<'a> {
        self.0.name()
    }

    /// `algo` as it is written, such as `sha256,rsa2048`.
    #[must_use]
    pub fn algorithm(&self) -> Text<'a> {
        Text::from_property(self.0.property("algo"))
    }

    /// `required`.
    #[must_use]
    pub fn required(&self) -> Required<'a> {
        Required::from_text(Text::from_property(self.0.property("required")))
    }

    /// `rsa,num-bits`. `None` if it is missing or not four bytes long.
    #[must_use]
    pub fn rsa_bits(&self) -> Option<u32> {
        let value = self.0.property("rsa,num-bits")?;
        if value.len() == 4 {
            be32(value, 0)
        } else {
            None
        }
    }

    pub(crate) fn state(&self) -> KeyState {
        const RSA: [&str; 4] = ["rsa,modulus", "rsa,exponent", "rsa,r-squared", "rsa,n0-inverse"];
        const ECDSA: [&str; 3] = ["ecdsa,curve", "ecdsa,x-point", "ecdsa,y-point"];
        const UNKNOWN: KeyState = KeyState { usable: false, weak: false };

        let present = |names: &[&str]| {
            names
                .iter()
                .all(|name| self.0.property(name).is_some_and(|value| !value.is_empty()))
        };
        let Some(algorithm) = self.algorithm().value() else {
            return UNKNOWN;
        };
        let mut parts = algorithm.as_bytes().splitn(2, |byte| *byte == b',');
        let (Some(hash), Some(public_key)) = (parts.next(), parts.next()) else {
            return UNKNOWN;
        };
        let (known_hash, weak_hash) = match hash {
            b"sha256" | b"sha384" | b"sha512" => (true, false),
            b"md5" | b"sha1" | b"crc8" | b"crc16-ccitt" | b"crc32" => (true, true),
            _ => (false, false),
        };
        let (complete, short) = match public_key {
            b"ecdsa256" | b"ecdsa384" | b"ecdsa521" | b"secp521r1" => (present(&ECDSA), false),
            other => match other.strip_prefix(b"rsa").and_then(modulus_bits) {
                Some(bits) => {
                    (self.rsa_bits() == Some(bits) && present(&RSA), bits < MIN_RSA_BITS)
                }
                None => (false, false),
            },
        };
        KeyState { usable: known_hash && complete, weak: weak_hash || short }
    }
}

/// One to five digits without a leading zero.
fn modulus_bits(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.len() > 5 || digits.first() == Some(&b'0') {
        return None;
    }
    digits.iter().try_fold(0u32, |value, digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + u32::from(*digit - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modulus_lengths_are_strict() {
        assert_eq!(modulus_bits(b"2048"), Some(2048));
        assert_eq!(modulus_bits(b"99999"), Some(99_999));
        for text in [&b""[..], b"02048", b"2048 ", b"123456", b"2k"] {
            assert_eq!(modulus_bits(text), None);
        }
    }

    #[test]
    fn required_is_compared_exactly() {
        let required = |bytes: &'static [u8]| Required::from_text(Text::from_property(Some(bytes)));
        assert_eq!(required(b"conf\0"), Required::Configuration);
        assert_eq!(required(b"image\0"), Required::Image);
        assert_eq!(Required::from_text(Text::Missing), Required::No);
        for bytes in [&b"Conf\0"[..], b"conf", b"config\0", b"\0", b""] {
            assert!(matches!(required(bytes), Required::Unrecognised(_)));
        }
    }
}
