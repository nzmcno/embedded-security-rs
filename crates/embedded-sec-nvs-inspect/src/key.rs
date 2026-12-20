//! Key names and their redaction.
//!
//! Key names are metadata and may be printed, but they can themselves be sensitive
//! (for example a key named after a customer or a device secret's purpose). Use
//! [`KeyName::display`] or [`Finding::display`](crate::Finding::display) with a
//! [`KeyRedaction`] before exporting reports.

use core::fmt::{self, Write as _};

/// Size of the key field in an NVS entry, including the NUL terminator.
pub const KEY_FIELD_LEN: usize = 16;

/// Longest key name ESP-IDF accepts, excluding the NUL terminator.
pub const MAX_KEY_LEN: usize = 15;

/// Problem with a key field (ESP-IDF requires 1..=15 ASCII characters plus NUL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyIssue {
    /// The key is empty (first byte is NUL).
    Empty,
    /// No NUL terminator within the 16-byte field.
    NotTerminated,
    /// The key contains bytes outside printable ASCII (0x20..=0x7E).
    NonPrintable,
}

impl fmt::Display for KeyIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "empty key",
            Self::NotTerminated => "key not nul-terminated within 16 bytes",
            Self::NonPrintable => "key contains non-printable bytes",
        })
    }
}

/// How key names are rendered in human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum KeyRedaction {
    /// Print the key (non-printable bytes escaped as `\xNN`).
    #[default]
    Full,
    /// Print only the key length, e.g. `<key: 8 bytes>`.
    LengthOnly,
    /// Print `<key>`.
    Hidden,
}

/// A key name copied from an entry's key field: the bytes before the first NUL
/// (at most 16 when the field is not terminated). Bytes after the NUL are not kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyName {
    bytes: [u8; KEY_FIELD_LEN],
    len: u8,
}

impl KeyName {
    /// Builds a key from 1..=15 printable ASCII bytes; `None` otherwise.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let raw = name.as_bytes();
        if raw.is_empty() || raw.len() > MAX_KEY_LEN || !raw.iter().all(|&b| is_printable(b)) {
            return None;
        }
        let mut bytes = [0u8; KEY_FIELD_LEN];
        for (dst, &src) in bytes.iter_mut().zip(raw) {
            *dst = src;
        }
        Some(Self {
            bytes,
            len: u8::try_from(raw.len()).ok()?,
        })
    }

    /// Decodes a 16-byte key field; reports a [`KeyIssue`] when ESP-IDF rules are broken.
    pub(crate) fn from_field(field: &[u8; KEY_FIELD_LEN]) -> (Self, Option<KeyIssue>) {
        let nul = field.iter().position(|&b| b == 0);
        let len = nul.unwrap_or(KEY_FIELD_LEN);
        let mut bytes = [0u8; KEY_FIELD_LEN];
        for (dst, &src) in bytes.iter_mut().zip(field.iter()).take(len) {
            *dst = src;
        }
        let issue = if nul.is_none() {
            Some(KeyIssue::NotTerminated)
        } else if len == 0 {
            Some(KeyIssue::Empty)
        } else if field.iter().take(len).any(|&b| !is_printable(b)) {
            Some(KeyIssue::NonPrintable)
        } else {
            None
        };
        let key = Self {
            bytes,
            len: u8::try_from(len).unwrap_or(16),
        };
        (key, issue)
    }

    /// Key bytes (without NUL).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Key as `&str` when it is valid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_bytes()).ok()
    }

    /// Key length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// `true` when the key is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` when the key equals `name` byte for byte.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        self.as_bytes() == name.as_bytes()
    }

    /// Renders the key under the given redaction.
    #[must_use]
    pub const fn display(&self, redaction: KeyRedaction) -> KeyDisplay<'_> {
        KeyDisplay {
            key: self,
            redaction,
        }
    }
}

/// `Display` adapter returned by [`KeyName::display`].
#[derive(Debug, Clone, Copy)]
pub struct KeyDisplay<'k> {
    key: &'k KeyName,
    redaction: KeyRedaction,
}

impl fmt::Display for KeyDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.redaction {
            KeyRedaction::Full => write_escaped(f, self.key.as_bytes()),
            KeyRedaction::LengthOnly => write!(f, "<key: {} bytes>", self.key.len()),
            KeyRedaction::Hidden => f.write_str("<key>"),
        }
    }
}

impl fmt::Display for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_escaped(f, self.as_bytes())
    }
}

impl fmt::Debug for KeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyName(\"")?;
        write_escaped(f, self.as_bytes())?;
        f.write_str("\")")
    }
}

const fn is_printable(b: u8) -> bool {
    matches!(b, 0x20..=0x7E)
}

fn write_escaped(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for &b in bytes {
        if is_printable(b) && b != b'\\' && b != b'"' {
            f.write_char(char::from(b))?;
        } else {
            write!(f, "\\x{b:02x}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn field(s: &[u8]) -> [u8; KEY_FIELD_LEN] {
        let mut f = [0u8; KEY_FIELD_LEN];
        for (d, &b) in f.iter_mut().zip(s) {
            *d = b;
        }
        f
    }

    #[test]
    fn decodes_terminated_key() {
        let (k, issue) = KeyName::from_field(&field(b"sta.pswd"));
        assert_eq!(issue, None);
        assert_eq!(k.as_str(), Some("sta.pswd"));
        assert_eq!(k.len(), 8);
        assert!(k.matches("sta.pswd"));
        assert!(!k.matches("sta.pswd2"));
    }

    #[test]
    fn bytes_after_nul_are_ignored() {
        let mut f = field(b"abc");
        f[5] = 0x41; // garbage after the terminator
        let (k, issue) = KeyName::from_field(&f);
        assert_eq!(issue, None);
        assert_eq!(k, KeyName::new("abc").unwrap());
    }

    #[test]
    fn issues() {
        assert_eq!(KeyName::from_field(&[0u8; 16]).1, Some(KeyIssue::Empty));
        assert_eq!(KeyName::from_field(&[b'a'; 16]).1, Some(KeyIssue::NotTerminated));
        assert_eq!(KeyName::from_field(&[b'a'; 16]).0.len(), 16);
        assert_eq!(
            KeyName::from_field(&field(&[b'a', 0x07])).1,
            Some(KeyIssue::NonPrintable)
        );
        // 15 characters + NUL is the documented maximum and is fine.
        assert_eq!(KeyName::from_field(&field(&[b'k'; 15])).1, None);
    }

    #[test]
    fn new_enforces_rules() {
        assert!(KeyName::new("").is_none());
        assert!(KeyName::new("0123456789abcde").is_some()); // 15
        assert!(KeyName::new("0123456789abcdef").is_none()); // 16
        assert!(KeyName::new("tab\there").is_none());
    }

    #[test]
    fn redaction_and_escaping() {
        let k = KeyName::new("sta.pswd").unwrap();
        assert_eq!(format!("{}", k.display(KeyRedaction::Full)), "sta.pswd");
        assert_eq!(format!("{}", k.display(KeyRedaction::LengthOnly)), "<key: 8 bytes>");
        assert_eq!(format!("{}", k.display(KeyRedaction::Hidden)), "<key>");
        assert_eq!(format!("{k:?}"), "KeyName(\"sta.pswd\")");
        let (odd, _) = KeyName::from_field(&field(&[b'a', b'"', 0xFF]));
        assert_eq!(format!("{odd}"), "a\\x22\\xff");
    }
}
