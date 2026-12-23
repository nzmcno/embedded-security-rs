//! Canonical INTEGER values (certificate serials, CRL numbers).

use core::cmp::Ordering;
use core::fmt;

use crate::Error;

/// An arbitrary-size INTEGER in canonical form.
///
/// Two values compare equal exactly when they are the same mathematical
/// integer, whatever padding their encodings used: DER content `00 80`, the
/// over-long `00 00 80` and the unsigned magnitude `80` are all 128, while
/// DER content `80` is -128.
///
/// `Debug` hides the value (certificate serials identify devices and people);
/// `Display` prints it as hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Integer<'a> {
    negative: bool,
    /// Non-negative: big-endian magnitude without leading zeros (empty = 0).
    /// Negative: shortest two's-complement form.
    octets: &'a [u8],
}

impl<'a> Integer<'a> {
    /// Reads DER INTEGER *content* octets (two's complement, no tag/length).
    ///
    /// Use this for the serial number field of a certificate. Redundant
    /// leading octets are accepted and removed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInteger`] if `content` is empty.
    pub fn from_der_content(content: &'a [u8]) -> Result<Self, Error> {
        let first = content.first().ok_or(Error::InvalidInteger)?;
        if first & 0x80 == 0 {
            return Ok(Self::from_unsigned_be(content));
        }
        let mut octets = content;
        while let [0xFF, tail @ ..] = octets {
            if tail.first().is_some_and(|b| b & 0x80 != 0) {
                octets = tail;
            } else {
                break;
            }
        }
        Ok(Self {
            negative: true,
            octets,
        })
    }

    /// Reads an unsigned big-endian magnitude, as printed by most certificate
    /// tools. `80` means 128 here, and an empty slice means zero.
    ///
    /// A serial that a tool prints with a minus sign is not a magnitude. Use
    /// [`Self::from_der_content`] with the octets of the certificate instead.
    #[must_use]
    pub fn from_unsigned_be(magnitude: &'a [u8]) -> Self {
        let mut octets = magnitude;
        while let [0x00, tail @ ..] = octets {
            octets = tail;
        }
        Self {
            negative: false,
            octets,
        }
    }

    /// `true` for values below zero.
    #[must_use]
    pub const fn is_negative(&self) -> bool {
        self.negative
    }

    /// `true` for zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        !self.negative && self.octets.is_empty()
    }

    /// Canonical octets: for non-negative values the big-endian magnitude
    /// without leading zeros (empty for zero), for negative values the
    /// shortest two's-complement form.
    #[must_use]
    pub const fn canonical_octets(&self) -> &'a [u8] {
        self.octets
    }

    /// The negative value these octets turn into when an encoder forgets the
    /// leading `00` of a positive INTEGER, or `None` if this value does not
    /// need that octet. 128 (`00 80`) becomes -128 (`80`).
    ///
    /// The result is canonical, so it equals the forgetful encoding even when
    /// that looks like an over-long negative number: 65408 (`00 FF 80`) is
    /// written `FF 80`, which is -128 too.
    pub(crate) fn without_sign_octet(&self) -> Option<Self> {
        let misread = Self::from_der_content(self.octets).ok()?;
        (!self.negative && misread.negative).then_some(misread)
    }

    /// The value as `u64`, or `None` if it is negative or too large.
    #[must_use]
    pub fn to_u64(&self) -> Option<u64> {
        if self.negative || self.octets.len() > 8 {
            return None;
        }
        Some(
            self.octets
                .iter()
                .fold(0u64, |acc, &b| (acc << 8) | u64::from(b)),
        )
    }
}

impl Ord for Integer<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        let by_len = self.octets.len().cmp(&other.octets.len());
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => by_len.then_with(|| self.octets.cmp(other.octets)),
            // A longer shortest-form negative number is further below zero;
            // equal lengths order like the unsigned octets.
            (true, true) => by_len
                .reverse()
                .then_with(|| self.octets.cmp(other.octets)),
        }
    }
}

impl PartialOrd for Integer<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Integer<'_> {
    /// Lowercase hex of the canonical octets (`00` for zero). Negative values
    /// are written as `negative:` followed by their two's-complement octets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negative {
            f.write_str("negative:")?;
        } else if self.octets.is_empty() {
            return f.write_str("00");
        }
        for b in self.octets {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Integer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Integer")
            .field("negative", &self.negative)
            .field("octets", &self.octets.len())
            .finish_non_exhaustive()
    }
}

/// `true` if DER INTEGER content is minimal (X.690 §8.3.2: the first nine
/// bits are neither all zero nor all one).
pub(crate) fn is_minimal(content: &[u8]) -> bool {
    match content {
        [] => false,
        [0x00, next, ..] => next & 0x80 != 0,
        [0xFF, next, ..] => next & 0x80 == 0,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn der(content: &[u8]) -> Integer<'_> {
        Integer::from_der_content(content).unwrap()
    }

    #[test]
    fn equal_values_with_different_padding_are_equal() {
        assert_eq!(der(&[0x00, 0x80]), Integer::from_unsigned_be(&[0x80]));
        assert_eq!(der(&[0x00, 0x00, 0x80]), der(&[0x00, 0x80]));
        assert_eq!(der(&[0x05]), Integer::from_unsigned_be(&[0x00, 0x05]));
        assert_eq!(der(&[0x00]), Integer::from_unsigned_be(&[]));
        assert_eq!(der(&[0xFF, 0xFF, 0x80]), der(&[0x80]));
    }

    #[test]
    fn sign_is_significant() {
        // DER 80 is -128; the magnitude 80 is +128.
        assert_ne!(der(&[0x80]), Integer::from_unsigned_be(&[0x80]));
        assert!(der(&[0x80]).is_negative());
        assert!(!der(&[0x00, 0x80]).is_negative());
        // FF 7F is -129 and must not collapse to 7F.
        assert_eq!(der(&[0xFF, 0x7F]).canonical_octets(), &[0xFF, 0x7F]);
        // FF is -1.
        assert_eq!(der(&[0xFF, 0xFF, 0xFF]).canonical_octets(), &[0xFF]);
    }

    #[test]
    fn forgotten_sign_octet() {
        let unsigned = Integer::from_unsigned_be;
        assert_eq!(unsigned(&[0x80]).without_sign_octet(), Some(der(&[0x80])));
        // FF 80 and FF FF 80 lose their redundant octets as negative numbers.
        assert_eq!(unsigned(&[0xFF, 0x80]).without_sign_octet(), Some(der(&[0x80])));
        assert_eq!(
            unsigned(&[0xFF, 0xFF, 0x80]).without_sign_octet(),
            Some(der(&[0x80]))
        );
        assert_eq!(
            unsigned(&[0xFF, 0x7F]).without_sign_octet(),
            Some(der(&[0xFF, 0x7F]))
        );
        // Positive without a sign octet, zero, and already negative.
        assert_eq!(unsigned(&[0x7F]).without_sign_octet(), None);
        assert_eq!(unsigned(&[]).without_sign_octet(), None);
        assert_eq!(der(&[0x80]).without_sign_octet(), None);
    }

    #[test]
    fn empty_content_is_an_error() {
        assert_eq!(Integer::from_der_content(&[]), Err(Error::InvalidInteger));
    }

    #[test]
    fn u64_conversion_bounds() {
        assert_eq!(der(&[0x00]).to_u64(), Some(0));
        assert_eq!(der(&[0x01, 0x00]).to_u64(), Some(256));
        assert_eq!(Integer::from_unsigned_be(&[0xFF; 8]).to_u64(), Some(u64::MAX));
        assert_eq!(Integer::from_unsigned_be(&[0x01; 9]).to_u64(), None);
        assert_eq!(der(&[0xFF]).to_u64(), None);
        assert!(der(&[0x00]).is_zero());
        assert!(!der(&[0x01]).is_zero());
    }

    #[test]
    fn ordering_is_numeric() {
        // -129 < -128 < -1 < 0 < 1 < 127 < 128 < 256
        let ascending: [&[u8]; 8] = [
            &[0xFF, 0x7F],
            &[0x80],
            &[0xFF],
            &[0x00],
            &[0x01],
            &[0x7F],
            &[0x00, 0x80],
            &[0x01, 0x00],
        ];
        for pair in ascending.windows(2) {
            assert!(der(pair[0]) < der(pair[1]));
        }
        assert_eq!(der(&[0x00, 0x01]).cmp(&der(&[0x01])), Ordering::Equal);
    }

    #[test]
    fn minimal_encoding_rule() {
        assert!(is_minimal(&[0x00]));
        assert!(is_minimal(&[0x7F]));
        assert!(is_minimal(&[0x80]));
        assert!(is_minimal(&[0xFF]));
        assert!(is_minimal(&[0x00, 0x80]));
        assert!(is_minimal(&[0xFF, 0x7F]));
        assert!(!is_minimal(&[]));
        assert!(!is_minimal(&[0x00, 0x7F]));
        assert!(!is_minimal(&[0x00, 0x00]));
        assert!(!is_minimal(&[0xFF, 0x80]));
    }

    #[test]
    fn display_shows_and_debug_hides_the_value() {
        let serial = der(&[0x00, 0xAB, 0xCD]);
        assert_eq!(format!("{serial}"), "abcd");
        assert_eq!(format!("{}", der(&[0x00])), "00");
        assert_eq!(format!("{}", der(&[0xFF])), "negative:ff");
        let debug = format!("{serial:?}").to_lowercase();
        assert!(!debug.contains("ab") && !debug.contains("171"));
    }
}
