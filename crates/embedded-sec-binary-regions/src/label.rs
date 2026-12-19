//! Bounded region labels and region kinds.

use core::fmt;

use crate::Error;

/// Maximum label length in bytes; public as [`Label::MAX_LEN`].
///
/// Kept at module level so the field type of [`Label`] does not refer to the
/// struct's own associated constant (followup-03, reviewer-13).
const LABEL_MAX_LEN: usize = 16;

/// Short ASCII label attached to a [`Region`](crate::Region), e.g. `"app0"`.
///
/// At most [`Label::MAX_LEN`] bytes from `[A-Za-z0-9._-]`. The empty label is
/// allowed and is the default. Stored inline (no heap); unused bytes are
/// always zero so derived equality and hashing are consistent.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Label {
    bytes: [u8; LABEL_MAX_LEN],
    len: u8,
}

impl Label {
    /// Maximum label length in bytes (16).
    pub const MAX_LEN: usize = LABEL_MAX_LEN;

    /// The empty label.
    pub const EMPTY: Self = Self {
        bytes: [0; LABEL_MAX_LEN],
        len: 0,
    };

    /// Validates and copies `text` into a label.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] if `text` is longer than [`Label::MAX_LEN`]
    /// bytes or contains a byte outside `[A-Za-z0-9._-]`.
    pub const fn new(text: &str) -> Result<Self, Error> {
        let src = text.as_bytes();
        if src.len() > Self::MAX_LEN {
            return Err(Error::InvalidLabel);
        }
        let mut bytes = [0u8; LABEL_MAX_LEN];
        let mut i = 0;
        while i < src.len() {
            let b = src[i];
            if !is_label_byte(b) {
                return Err(Error::InvalidLabel);
            }
            bytes[i] = b;
            i += 1;
        }
        // `src.len() <= MAX_LEN = 16`, so the narrowing cannot truncate.
        #[allow(clippy::cast_possible_truncation)]
        let len = src.len() as u8;
        Ok(Self { bytes, len })
    }

    /// Label bytes (ASCII).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Construction guarantees ASCII, so this never falls back.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Returns `true` for the empty label.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Label length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }
}

impl Default for Label {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl fmt::Debug for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Label").field(&self.as_str()).finish()
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-'
}

/// Coarse classification of a region's content, supplied by the caller.
///
/// The crate never infers kinds except [`RegionKind::Fill`], which the
/// fill-run scanner assigns to the runs it emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub enum RegionKind {
    /// Not classified.
    #[default]
    Unknown,
    /// Image or container header.
    Header,
    /// Executable code.
    Code,
    /// Initialised data.
    Data,
    /// Metadata (descriptors, tables, manifests).
    Metadata,
    /// Alignment padding declared by a format.
    Padding,
    /// A run of a single fill byte (for example erased flash `0xFF`).
    Fill,
    /// Signature, digest or certificate block.
    Signature,
    /// A partition or sub-image.
    Partition,
    /// Caller-defined kind code.
    Other(u8),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn label_accepts_charset_and_max_len() {
        let l = Label::new("app0.bin-A_1").unwrap();
        assert_eq!(l.as_str(), "app0.bin-A_1");
        assert_eq!(l.len(), 12);
        let max = Label::new("abcdefghijklmnop").unwrap();
        assert_eq!(max.len(), Label::MAX_LEN);
    }

    #[test]
    fn max_len_alias_matches_module_const() {
        assert_eq!(Label::MAX_LEN, LABEL_MAX_LEN);
        assert_eq!(Label::MAX_LEN, 16);
        assert_eq!(Label::EMPTY.len(), 0);
    }

    #[test]
    fn label_rejects_too_long_and_bad_chars() {
        assert_eq!(Label::new("abcdefghijklmnopq"), Err(Error::InvalidLabel));
        assert_eq!(Label::new("a b"), Err(Error::InvalidLabel));
        assert_eq!(Label::new("a/b"), Err(Error::InvalidLabel));
        assert_eq!(Label::new("\u{e9}"), Err(Error::InvalidLabel));
        assert_eq!(Label::new("a\nb"), Err(Error::InvalidLabel));
    }

    #[test]
    fn empty_label_is_default() {
        let l = Label::new("").unwrap();
        assert!(l.is_empty());
        assert_eq!(l, Label::default());
        assert_eq!(l, Label::EMPTY);
        assert_eq!(l.as_str(), "");
    }

    #[test]
    fn debug_and_display_show_text() {
        let l = Label::new("nvs").unwrap();
        assert_eq!(format!("{l}"), "nvs");
        assert_eq!(format!("{l:?}"), "Label(\"nvs\")");
    }

    #[test]
    fn const_construction() {
        const L: Label = match Label::new("boot") {
            Ok(l) => l,
            Err(_) => Label::EMPTY,
        };
        assert_eq!(L.as_str(), "boot");
    }
}
