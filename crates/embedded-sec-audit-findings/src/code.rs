//! Stable, bounded finding codes such as `WIFI-SEC-001`.

use core::cmp::Ordering;
use core::fmt;

use crate::Error;

/// Maximum length of a [`FindingCode`] in bytes.
pub const MAX_CODE_LEN: usize = 24;

/// A stable identifier for a class of finding, e.g. `WIFI-SEC-001`.
///
/// Charset: the first byte is `A-Z` or `0-9`; following bytes are `A-Z`,
/// `0-9`, `-`, `_` or `.`. Length is `1..=MAX_CODE_LEN` bytes. Lowercase is
/// rejected so that codes compare and sort byte-wise without case folding.
///
/// Codes are usually built in a `const` context so that an invalid code is a
/// compile-time error in the caller's crate:
///
/// ```rust
/// use embedded_sec_audit_findings::FindingCode;
/// const WEAK_CIPHER: FindingCode = match FindingCode::new("WIFI-SEC-001") {
///     Ok(code) => code,
///     Err(_) => panic!("invalid finding code literal"),
/// };
/// assert_eq!(WEAK_CIPHER.as_str(), "WIFI-SEC-001");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FindingCode {
    // Invariant: `len` is in 1..=MAX_CODE_LEN, `bytes[..len]` is valid per the
    // charset and `bytes[len..]` is all zero (so derived Eq/Hash are canonical).
    len: u8,
    bytes: [u8; MAX_CODE_LEN],
}

const fn is_first_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'0'..=b'9')
}

const fn is_rest_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.')
}

impl FindingCode {
    /// Validates and copies `code`.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyCode`], [`Error::CodeTooLong`] or
    /// [`Error::InvalidCodeChar`] (with the first offending byte position).
    pub const fn new(code: &str) -> Result<Self, Error> {
        let src = code.as_bytes();
        if src.is_empty() {
            return Err(Error::EmptyCode);
        }
        if src.len() > MAX_CODE_LEN {
            return Err(Error::CodeTooLong);
        }
        let mut bytes = [0u8; MAX_CODE_LEN];
        let mut i = 0;
        while i < src.len() {
            let b = src[i];
            let ok = if i == 0 {
                is_first_byte(b)
            } else {
                is_rest_byte(b)
            };
            if !ok {
                // `i < MAX_CODE_LEN (24)`, so the narrowing cast is lossless.
                return Err(Error::InvalidCodeChar { position: i as u8 });
            }
            bytes[i] = b;
            i += 1;
        }
        // `src.len() <= MAX_CODE_LEN (24)`, so the narrowing cast is lossless.
        Ok(Self {
            len: src.len() as u8,
            bytes,
        })
    }

    /// The code as bytes (never empty).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The code as a string slice (never empty for a validated code).
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Always ASCII by construction; the fallback is unreachable in practice.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always `false` for a validated code; provided for API symmetry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl PartialOrd for FindingCode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FindingCode {
    /// Byte-wise lexicographic order of the code text.
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl fmt::Debug for FindingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FindingCode").field(&self.as_str()).finish()
    }
}

impl fmt::Display for FindingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for FindingCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_typical_codes() {
        for s in ["WIFI-SEC-001", "A", "0", "BLE.GATT_7", "TLS-001.2"] {
            let c = FindingCode::new(s).unwrap();
            assert_eq!(c.as_str(), s);
            assert_eq!(c.len(), s.len());
            assert!(!c.is_empty());
        }
    }

    #[test]
    fn length_boundaries() {
        assert_eq!(FindingCode::new(""), Err(Error::EmptyCode));
        let max = "A".repeat(MAX_CODE_LEN);
        assert_eq!(FindingCode::new(&max).unwrap().len(), MAX_CODE_LEN);
        let max_minus_one = "A".repeat(MAX_CODE_LEN - 1);
        assert!(FindingCode::new(&max_minus_one).is_ok());
        let too_long = "A".repeat(MAX_CODE_LEN + 1);
        assert_eq!(FindingCode::new(&too_long), Err(Error::CodeTooLong));
    }

    #[test]
    fn rejects_bad_characters() {
        assert_eq!(
            FindingCode::new("wifi-001"),
            Err(Error::InvalidCodeChar { position: 0 })
        );
        assert_eq!(
            FindingCode::new("-A"),
            Err(Error::InvalidCodeChar { position: 0 })
        );
        assert_eq!(
            FindingCode::new("A B"),
            Err(Error::InvalidCodeChar { position: 1 })
        );
        assert_eq!(
            FindingCode::new("AB\"C"),
            Err(Error::InvalidCodeChar { position: 2 })
        );
        assert_eq!(
            FindingCode::new("AÉ"),
            Err(Error::InvalidCodeChar { position: 1 })
        );
        assert_eq!(
            FindingCode::new("A\n"),
            Err(Error::InvalidCodeChar { position: 1 })
        );
    }

    #[test]
    fn ordering_is_lexicographic_not_by_length() {
        let a = FindingCode::new("B").unwrap();
        let b = FindingCode::new("AAAA").unwrap();
        assert!(b < a);
        assert_eq!(a.cmp(&a), Ordering::Equal);
    }

    #[test]
    fn const_construction_works() {
        const CODE: FindingCode = match FindingCode::new("X-1") {
            Ok(c) => c,
            Err(_) => panic!("bad literal"),
        };
        assert_eq!(CODE.as_str(), "X-1");
    }
}
