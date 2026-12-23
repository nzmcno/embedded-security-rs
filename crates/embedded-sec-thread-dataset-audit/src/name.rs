//! The network name.

use core::fmt;

use crate::source::Value;

/// Longest network name in bytes.
const MAX_LEN: usize = 16;

/// A network name of 0 to 16 bytes, as found in the dataset.
///
/// Anyone who can write the dataset chooses this text. `Display` and `Debug`
/// escape control characters, invisible characters and bytes that are not
/// UTF-8. [`as_str`](Self::as_str) and [`as_bytes`](Self::as_bytes) do not.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NetworkName {
    /// Bytes after `len` are zero.
    bytes: [u8; MAX_LEN],
    len: usize,
}

impl NetworkName {
    /// Copies the name. `None` if it is longer than 16 bytes.
    pub(crate) fn from_value(value: &Value<'_>) -> Option<Self> {
        let len = value.len();
        let mut bytes = [0; MAX_LEN];
        for (index, slot) in bytes.get_mut(..len)?.iter_mut().enumerate() {
            *slot = value.byte(index)?;
        }
        Some(Self { bytes, len })
    }

    /// The name as raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// The name as text, or `None` if it is not UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_bytes()).ok()
    }

    /// Whether the name is 1 to 16 bytes of UTF-8 without ASCII control
    /// characters.
    ///
    /// OpenThread refuses most other names (v2026.12.0,
    /// `src/core/meshcop/meshcop_tlvs.cpp:61-78`), but not all: its UTF-8 check
    /// (`src/core/common/string.cpp:382-439`) looks only at the pattern of
    /// leading and continuation bytes. It accepts overlong forms, surrogates
    /// and values above U+10FFFF, for which this returns `false`. A build option
    /// allows the empty name.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.as_str().is_some_and(|name| {
            !name.is_empty() && !name.chars().any(|character| character.is_ascii_control())
        })
    }
}

impl fmt::Display for NetworkName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.as_bytes().utf8_chunks() {
            for character in chunk.valid().chars() {
                write!(f, "{}", character.escape_debug())?;
            }
            for byte in chunk.invalid() {
                write!(f, "\\x{byte:02x}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for NetworkName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::Source;
    use std::format;
    use std::string::ToString;
    use std::vec::Vec;

    fn name(text: &[u8]) -> Option<NetworkName> {
        let mut bytes = Vec::from([3, u8::try_from(text.len()).unwrap()]);
        bytes.extend_from_slice(text);
        let tlv = Source::Bytes(&bytes).tlv(0).unwrap();
        NetworkName::from_value(&tlv.value)
    }

    #[test]
    fn length_limits() {
        assert_eq!(name(b"").unwrap().as_bytes(), b"");
        assert_eq!(name(b"a").unwrap().as_str(), Some("a"));
        assert_eq!(name(&[b'a'; 16]).unwrap().as_bytes(), &[b'a'; 16]);
        assert_eq!(name(&[b'a'; 17]), None);
    }

    #[test]
    fn validity() {
        for valid in [&b"a"[..], b"Example Lab Net", "Küche".as_bytes(), &[b'~'; 16]] {
            assert!(name(valid).unwrap().is_valid(), "{valid:?}");
        }
        for invalid in [
            &b""[..],
            b"a\0",
            b"\n",
            b"\x1F",
            b"\x7F",
            // A continuation byte alone, and a cut-off two-byte character.
            b"\x80",
            b"a\xC3",
            // OpenThread accepts these: an overlong form, a surrogate, and a
            // value above U+10FFFF.
            b"\xC0\x80",
            b"\xED\xA0\x80",
            b"\xF5\x80\x80\x80",
        ] {
            assert!(!name(invalid).unwrap().is_valid(), "{invalid:?}");
        }
    }

    #[test]
    fn output_is_escaped() {
        let terminal = name(b"a\x1B[2J\xFF").unwrap();
        assert_eq!(terminal.to_string(), "a\\u{1b}[2J\\xff");
        assert_eq!(terminal.as_str(), None);
        // U+202E RIGHT-TO-LEFT OVERRIDE
        assert_eq!(name("a\u{202E}b".as_bytes()).unwrap().to_string(), "a\\u{202e}b");
        assert_eq!(format!("{:?}", name(b"Lab").unwrap()), "\"Lab\"");
    }
}
