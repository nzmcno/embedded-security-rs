//! Bounded, sanitized text taken from a log line.

use core::fmt;

/// Up to `N` bytes of printable ASCII copied from a log line (`N` at most 255 is useful).
///
/// Bytes outside `0x20..=0x7E` are replaced by `?`, so the content is safe to print. It is
/// still **untrusted**: whoever controls the firmware chooses it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Text<const N: usize> {
    bytes: [u8; N],
    len: u8,
    truncated: bool,
}

impl<const N: usize> Text<N> {
    /// Copies and sanitizes `source`, keeping at most `N` bytes.
    #[must_use]
    pub fn new(source: &[u8]) -> Self {
        let mut bytes = [0u8; N];
        let mut len: u8 = 0;
        for (slot, &b) in bytes.iter_mut().zip(source).take(usize::from(u8::MAX)) {
            *slot = if matches!(b, 0x20..=0x7E) { b } else { b'?' };
            len = len.saturating_add(1);
        }
        Self {
            bytes,
            len,
            truncated: source.len() > usize::from(len),
        }
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// `true` when the source was longer than `N` bytes.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl<const N: usize> fmt::Debug for Text<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for Text<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn capacity_boundaries() {
        for (source, kept, truncated) in [
            (&b""[..], "", false),
            (&b"abc"[..], "abc", false),
            (&b"abcd"[..], "abcd", false),
            (&b"abcde"[..], "abcd", true),
        ] {
            let text = Text::<4>::new(source);
            assert_eq!(text.as_str(), kept);
            assert_eq!(text.is_truncated(), truncated);
        }
        let none = Text::<0>::new(b"a");
        assert_eq!(none.as_str(), "");
        assert!(none.is_truncated());
    }

    #[test]
    fn replaces_unprintable_bytes() {
        let text = Text::<8>::new(b"a\x1b\x00\xffz");
        assert_eq!(text.as_str(), "a???z");
        assert_eq!(format!("{text}"), "a???z");
        assert_eq!(format!("{text:?}"), "\"a???z\"");
    }

    #[test]
    fn more_than_255_bytes_is_marked_truncated() {
        let text = Text::<300>::new(&[b'x'; 300]);
        assert_eq!(text.as_str().len(), 255);
        assert!(text.is_truncated());
    }
}
