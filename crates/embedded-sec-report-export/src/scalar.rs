use core::fmt;

/// A single scalar report value, shared by the JSON, CBOR and text writers.
///
/// | Variant | JSON | CBOR (RFC 8949) | `Display` |
/// |---|---|---|---|
/// | `Null` | `null` | `0xf6` | `null` |
/// | `Bool` | `true`/`false` | `0xf5`/`0xf4` | `true`/`false` |
/// | `U64` | decimal | major type 0 | decimal |
/// | `I64` | decimal | major type 0 or 1 | decimal |
/// | `Str` | escaped string | major type 3 | text as is |
/// | `Bytes` | lowercase hex string | major type 2 | lowercase hex |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scalar<'a> {
    /// Absent value.
    Null,
    /// Boolean.
    Bool(bool),
    /// Unsigned integer.
    U64(u64),
    /// Signed integer.
    I64(i64),
    /// UTF-8 text.
    Str(&'a str),
    /// Raw bytes (identifiers, digests).
    Bytes(&'a [u8]),
}

impl fmt::Display for Scalar<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(true) => f.write_str("true"),
            Self::Bool(false) => f.write_str("false"),
            Self::U64(v) => write!(f, "{v}"),
            Self::I64(v) => write!(f, "{v}"),
            Self::Str(s) => f.write_str(s),
            Self::Bytes(b) => write_hex(f, b),
        }
    }
}

impl From<bool> for Scalar<'_> {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<u64> for Scalar<'_> {
    fn from(v: u64) -> Self {
        Self::U64(v)
    }
}

impl From<u32> for Scalar<'_> {
    fn from(v: u32) -> Self {
        Self::U64(u64::from(v))
    }
}

impl From<i64> for Scalar<'_> {
    fn from(v: i64) -> Self {
        Self::I64(v)
    }
}

impl From<i32> for Scalar<'_> {
    fn from(v: i32) -> Self {
        Self::I64(i64::from(v))
    }
}

impl<'a> From<&'a str> for Scalar<'a> {
    fn from(v: &'a str) -> Self {
        Self::Str(v)
    }
}

impl<'a> From<&'a [u8]> for Scalar<'a> {
    fn from(v: &'a [u8]) -> Self {
        Self::Bytes(v)
    }
}

/// Lowercase hexadecimal digit for the low nibble of `n`.
pub(crate) fn hex_digit(n: u8) -> char {
    let n = n & 0x0f;
    if n < 10 {
        char::from(b'0' + n)
    } else {
        char::from(b'a' + (n - 10))
    }
}

/// Writes `bytes` as lowercase hexadecimal (two digits per byte, no separator).
///
/// # Errors
///
/// Propagates the sink's `fmt::Error`.
pub fn write_hex<W: fmt::Write + ?Sized>(out: &mut W, bytes: &[u8]) -> fmt::Result {
    for &b in bytes {
        out.write_char(hex_digit(b >> 4))?;
        out.write_char(hex_digit(b))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};

    #[test]
    fn hex_digits_cover_all_nibbles() {
        let s: String = (0u8..16).map(hex_digit).collect();
        assert_eq!(s, "0123456789abcdef");
        assert_eq!(hex_digit(0xf3), '3');
    }

    #[test]
    fn write_hex_formats_bytes() {
        let mut s = String::new();
        write_hex(&mut s, &[0x00, 0x0f, 0xa5, 0xff]).unwrap();
        assert_eq!(s, "000fa5ff");
        let mut e = String::new();
        write_hex(&mut e, &[]).unwrap();
        assert_eq!(e, "");
    }

    #[test]
    fn display_of_every_variant() {
        assert_eq!(Scalar::Null.to_string(), "null");
        assert_eq!(Scalar::Bool(true).to_string(), "true");
        assert_eq!(Scalar::Bool(false).to_string(), "false");
        assert_eq!(Scalar::U64(u64::MAX).to_string(), "18446744073709551615");
        assert_eq!(Scalar::I64(i64::MIN).to_string(), "-9223372036854775808");
        assert_eq!(Scalar::Str("a b").to_string(), "a b");
        assert_eq!(Scalar::Bytes(&[0xde, 0xad]).to_string(), "dead");
    }

    #[test]
    fn conversions() {
        assert_eq!(Scalar::from(7u32), Scalar::U64(7));
        assert_eq!(Scalar::from(-7i32), Scalar::I64(-7));
        assert_eq!(Scalar::from("x"), Scalar::Str("x"));
        let b: &[u8] = &[1];
        assert_eq!(Scalar::from(b), Scalar::Bytes(&[1]));
        assert_eq!(Scalar::from(true), Scalar::Bool(true));
    }
}
