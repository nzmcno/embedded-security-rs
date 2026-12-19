//! Fixed-size digest values with constant-time equality and strict hex handling.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};

use crate::Error;

/// A digest of `N` bytes.
///
/// Equality ([`PartialEq`] and [`ConstantTimeEq`]) runs in time independent of the
/// contents (via `subtle`), so comparing against an expected digest does not reveal how
/// many leading bytes matched.
#[derive(Clone, Copy)]
pub struct DigestValue<const N: usize>([u8; N]);

/// SHA-256 digest.
pub type Digest256 = DigestValue<32>;
/// SHA-512 digest.
pub type Digest512 = DigestValue<64>;
/// SHA-1 digest. Legacy interoperability only: SHA-1 is collision-broken.
pub type LegacySha1Digest = DigestValue<20>;

impl<const N: usize> DigestValue<N> {
    /// Digest length in bytes.
    pub const LEN: usize = N;
    /// Length of the hex encoding in characters.
    pub const HEX_LEN: usize = N * 2;

    /// Wraps raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Copies a digest from a slice of exactly `N` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidDigestLength`] when `bytes.len() != N`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        <[u8; N]>::try_from(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidDigestLength { expected: N, found: bytes.len() })
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Consumes the value and returns the raw bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; N] {
        self.0
    }

    /// Writes the lowercase hex encoding into `out` and returns it as `&str`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] when `out` is shorter than [`Self::HEX_LEN`].
    pub fn encode_hex<'b>(&self, out: &'b mut [u8]) -> Result<&'b str, Error> {
        let needed = Self::HEX_LEN;
        let Some(dst) = out.get_mut(..needed) else {
            return Err(Error::BufferTooSmall { needed });
        };
        for (pair, byte) in dst.chunks_exact_mut(2).zip(self.0.iter()) {
            if let [hi, lo] = pair {
                *hi = nibble_to_hex(byte >> 4);
                *lo = nibble_to_hex(byte & 0x0F);
            }
        }
        let dst: &'b [u8] = dst;
        core::str::from_utf8(dst).map_err(|_| Error::BufferTooSmall { needed })
    }

    /// Parses exactly [`Self::HEX_LEN`] ASCII hex digits (either case). No prefix,
    /// whitespace or separators are accepted.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidHexLength`] or [`Error::InvalidHexDigit`].
    pub fn parse_hex(s: &str) -> Result<Self, Error> {
        let b = s.as_bytes();
        if b.len() != Self::HEX_LEN {
            return Err(Error::InvalidHexLength { expected: Self::HEX_LEN, found: b.len() });
        }
        let mut out = [0u8; N];
        for (i, (o, pair)) in out.iter_mut().zip(b.chunks_exact(2)).enumerate() {
            let pos = i.saturating_mul(2);
            let (Some(&h), Some(&l)) = (pair.first(), pair.get(1)) else {
                return Err(Error::InvalidHexDigit { position: pos });
            };
            let hi = hex_value(h).ok_or(Error::InvalidHexDigit { position: pos })?;
            let lo = hex_value(l).ok_or(Error::InvalidHexDigit { position: pos.saturating_add(1) })?;
            *o = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Lowercase hex encoding as an owned string.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn to_hex_string(&self) -> alloc::string::String {
        use core::fmt::Write as _;
        let mut s = alloc::string::String::with_capacity(Self::HEX_LEN);
        // Writing to a String cannot fail.
        let _ = write!(s, "{self}");
        s
    }
}

const fn nibble_to_hex(n: u8) -> u8 {
    let n = n & 0x0F;
    if n < 10 {
        b'0' + n
    } else {
        b'a' + (n - 10)
    }
}

const fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl<const N: usize> ConstantTimeEq for DigestValue<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl<const N: usize> PartialEq for DigestValue<N> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl<const N: usize> Eq for DigestValue<N> {}

impl<const N: usize> fmt::Display for DigestValue<N> {
    /// Lowercase hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl<const N: usize> fmt::Debug for DigestValue<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DigestValue(")?;
        fmt::Display::fmt(self, f)?;
        f.write_str(")")
    }
}

impl<const N: usize> From<[u8; N]> for DigestValue<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> AsRef<[u8]> for DigestValue<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_case() {
        let d = Digest256::from_bytes([0xAB; 32]);
        let mut buf = [0u8; 64];
        let s = d.encode_hex(&mut buf).unwrap();
        assert_eq!(s, "ab".repeat(32));
        assert_eq!(Digest256::parse_hex(s).unwrap(), d);
        assert_eq!(Digest256::parse_hex(&"AB".repeat(32)).unwrap(), d);
        assert_eq!(std::format!("{d}"), "ab".repeat(32));
    }

    #[test]
    fn hex_errors() {
        let mut small = [0u8; 63];
        assert_eq!(
            Digest256::from_bytes([0; 32]).encode_hex(&mut small).err(),
            Some(Error::BufferTooSmall { needed: 64 })
        );
        assert_eq!(
            Digest256::parse_hex("00").err(),
            Some(Error::InvalidHexLength { expected: 64, found: 2 })
        );
        let mut s = "0".repeat(64);
        s.replace_range(5..6, "g");
        assert_eq!(Digest256::parse_hex(&s).err(), Some(Error::InvalidHexDigit { position: 5 }));
        let prefixed = std::format!("0x{}", "0".repeat(62));
        assert_eq!(
            Digest256::parse_hex(&prefixed).err(),
            Some(Error::InvalidHexDigit { position: 1 })
        );
        // Multi-byte UTF-8 of the right byte length is rejected, not panicking.
        let utf8 = std::format!("{}é", "0".repeat(62));
        assert_eq!(utf8.len(), 64);
        assert!(Digest256::parse_hex(&utf8).is_err());
    }

    #[test]
    fn larger_buffer_is_fine() {
        let d = LegacySha1Digest::from_bytes([0x01; 20]);
        let mut buf = [0xFFu8; 100];
        assert_eq!(d.encode_hex(&mut buf).unwrap().len(), 40);
        assert_eq!(buf[40], 0xFF);
    }

    #[test]
    fn equality_and_slices() {
        let a = Digest256::from_bytes([1; 32]);
        let mut raw = [1u8; 32];
        raw[31] = 2;
        let b = Digest256::from_bytes(raw);
        assert_ne!(a, b);
        assert!(bool::from(a.ct_eq(&a)));
        assert_eq!(Digest256::from_slice(&[1; 32]).unwrap(), a);
        assert_eq!(
            Digest256::from_slice(&[1; 31]).err(),
            Some(Error::InvalidDigestLength { expected: 32, found: 31 })
        );
    }

    #[test]
    fn nibbles() {
        for n in 0..16u8 {
            assert_eq!(hex_value(nibble_to_hex(n)), Some(n));
        }
        assert_eq!(hex_value(b'g'), None);
    }
}
