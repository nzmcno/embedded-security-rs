//! Names and text values, read the way C code reads them, and searches in byte strings.

use core::fmt::{self, Write as _};

/// Most bytes of a name that `Display` prints.
const MAX_SHOWN: usize = 64;

/// A name or text from the input: bytes without a NUL, not necessarily UTF-8.
///
/// `Display` and `Debug` escape everything that is not printable ASCII and stop after 64 bytes, so a
/// hostile name cannot disturb a terminal or a log.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name<'a>(&'a [u8]);

impl<'a> Name<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The bytes, unchanged.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// The text, if it is UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.0).ok()
    }
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.iter().take(MAX_SHOWN) {
            for escaped in core::ascii::escape_default(*byte) {
                f.write_char(char::from(escaped))?;
            }
        }
        if self.0.len() > MAX_SHOWN {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// A property that holds one text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Text<'a> {
    /// The property does not exist.
    Missing,
    /// The property has no NUL. C code can read on into the bytes after it, or ignore the property.
    Unterminated,
    /// The text up to the first NUL. Bytes after it are ignored, as `strcmp` does.
    Value(Name<'a>),
}

impl<'a> Text<'a> {
    pub(crate) fn from_property(value: Option<&'a [u8]>) -> Self {
        let Some(bytes) = value else {
            return Self::Missing;
        };
        match until_nul(bytes) {
            Some(text) => Self::Value(Name::new(text)),
            None => Self::Unterminated,
        }
    }

    /// The text, if there is a readable one.
    #[must_use]
    pub const fn value(&self) -> Option<Name<'a>> {
        match self {
            Self::Value(name) => Some(*name),
            Self::Missing | Self::Unterminated => None,
        }
    }

    pub(crate) fn is(&self, wanted: &str) -> bool {
        matches!(self, Self::Value(name) if name.0 == wanted.as_bytes())
    }
}

/// The bytes before the first NUL, if there is one.
pub(crate) fn until_nul(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    bytes.get(..end)
}

/// Whether `needle` occurs, without regard to ASCII case. `false` for an empty needle.
pub(crate) fn contains_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn names_are_escaped_and_cut() {
        assert_eq!(Name::new(b"a\x1b[0m\n").to_string(), "a\\x1b[0m\\n");
        let long = [b'x'; 65];
        let shown = Name::new(&long).to_string();
        assert_eq!(shown.len(), 64 + 3);
        assert!(shown.ends_with("..."));
        assert!(!Name::new(&long[..64]).to_string().ends_with("..."));
        assert_eq!(Name::new(b"\xff").as_str(), None);
    }

    #[test]
    fn text_ends_at_the_first_nul() {
        assert_eq!(Text::from_property(None), Text::Missing);
        assert_eq!(Text::from_property(Some(b"conf")), Text::Unterminated);
        assert_eq!(Text::from_property(Some(b"")), Text::Unterminated);
        let text = Text::from_property(Some(b"conf\0image\0"));
        assert_eq!(text, Text::Value(Name::new(b"conf")));
        assert!(text.is("conf"));
        assert!(!text.is("con"));
        assert!(!Text::Unterminated.is(""));
    }

    #[test]
    fn searches_ignore_case() {
        assert!(contains_ignore_case(b"arm,CoreSight-etm", b"coresight"));
        assert!(!contains_ignore_case(b"core", b"coresight"));
        assert!(!contains_ignore_case(b"core", b""));
    }
}
