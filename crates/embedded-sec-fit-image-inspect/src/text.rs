//! Names, text values and string lists, read the way C code reads them.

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

impl PartialEq<str> for Name<'_> {
    fn eq(&self, other: &str) -> bool {
        self.0 == other.as_bytes()
    }
}

impl PartialEq<&str> for Name<'_> {
    fn eq(&self, other: &&str) -> bool {
        self.0 == other.as_bytes()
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
    /// The property has no NUL. C code would read on into the bytes after it.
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
}

/// A property that holds a list of texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List<'a> {
    /// The property does not exist.
    Missing,
    /// The property is empty or does not end with a NUL. libfdt does not count or search such a list, but its
    /// lookup by index still returns the entries in front of the damage.
    Malformed,
    /// The entries.
    Strings(Strings<'a>),
}

impl<'a> List<'a> {
    pub(crate) fn from_property(value: Option<&'a [u8]>) -> Self {
        match value {
            None => Self::Missing,
            Some(bytes) if bytes.last() == Some(&0) => Self::Strings(Strings { rest: bytes }),
            Some(_) => Self::Malformed,
        }
    }

    /// Whether the list has the entry. `None` if there is no readable list.
    #[must_use]
    pub fn contains(&self, entry: &[u8]) -> Option<bool> {
        let Self::Strings(mut strings) = *self else {
            return None;
        };
        Some(strings.any(|name| name.as_bytes() == entry))
    }
}

/// Iterator over the entries of a [`List`]. The entries can be empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strings<'a> {
    /// Empty, or ends with a NUL.
    rest: &'a [u8],
}

impl Strings<'_> {
    /// Bytes that are left to read.
    pub(crate) const fn byte_len(&self) -> usize {
        self.rest.len()
    }
}

impl<'a> Iterator for Strings<'a> {
    type Item = Name<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let text = until_nul(self.rest)?;
        self.rest = self.rest.get(text.len().saturating_add(1)..).unwrap_or(&[]);
        Some(Name::new(text))
    }
}

/// The bytes before the first NUL, if there is one.
pub(crate) fn until_nul(bytes: &[u8]) -> Option<&[u8]> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    bytes.get(..end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn names_are_escaped_and_cut() {
        assert_eq!(Name::new(b"a\x1b[0m\n").to_string(), "a\\x1b[0m\\n");
        let long = [b'x'; 65];
        let shown = Name::new(&long).to_string();
        assert_eq!(shown.len(), 64 + 3);
        assert!(shown.ends_with("..."));
        assert!(!Name::new(&long[..64]).to_string().ends_with("..."));
    }

    #[test]
    fn text_ends_at_the_first_nul() {
        assert_eq!(Text::from_property(None), Text::Missing);
        assert_eq!(Text::from_property(Some(b"conf")), Text::Unterminated);
        assert_eq!(Text::from_property(Some(b"")), Text::Unterminated);
        assert_eq!(
            Text::from_property(Some(b"conf\0image\0")),
            Text::Value(Name::new(b"conf"))
        );
    }

    #[test]
    fn lists_need_a_final_nul() {
        assert_eq!(List::from_property(None), List::Missing);
        assert_eq!(List::from_property(Some(b"")), List::Malformed);
        assert_eq!(List::from_property(Some(b"a\0b")), List::Malformed);
        let List::Strings(strings) = List::from_property(Some(b"a\0\0bc\0")) else {
            panic!("a list");
        };
        let entries: Vec<_> = strings.map(|name| name.as_bytes().to_vec()).collect();
        assert_eq!(entries, [b"a".to_vec(), b"".to_vec(), b"bc".to_vec()]);
    }

    #[test]
    fn contains_does_not_answer_without_a_list() {
        assert_eq!(List::Missing.contains(b"a"), None);
        assert_eq!(List::Malformed.contains(b"a"), None);
        let list = List::from_property(Some(b"ab\0"));
        assert_eq!(list.contains(b"ab"), Some(true));
        assert_eq!(list.contains(b"a"), Some(false));
    }
}
