//! Fixed-capacity byte buffer used for every variable-length field.

use core::fmt;
use core::hash::{Hash, Hasher};

/// A copy of at most `N` bytes taken from the input, with a truncation flag.
///
/// The bytes may be identifiers (serial numbers, names, host names), so the
/// `Debug` implementation prints only the length and truncation flag. Use
/// [`BoundedBytes::as_slice`] or [`BoundedBytes::as_str`] to access content
/// explicitly.
#[derive(Clone, Copy)]
pub struct BoundedBytes<const N: usize> {
    buf: [u8; N],
    len: usize,
    truncated: bool,
}

impl<const N: usize> BoundedBytes<N> {
    /// Maximum number of bytes stored.
    pub const CAPACITY: usize = N;

    /// Returns an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
            truncated: false,
        }
    }

    /// Copies up to `N` bytes of `src`. If `src` is longer, the first `N`
    /// bytes are kept and [`BoundedBytes::is_truncated`] returns `true`.
    #[must_use]
    pub fn from_slice(src: &[u8]) -> Self {
        let mut out = Self::new();
        let n = if src.len() < N { src.len() } else { N };
        if let (Some(dst), Some(head)) = (out.buf.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(head);
            out.len = n;
        }
        out.truncated = src.len() > N;
        out
    }

    /// Stored bytes (at most `N`).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Stored bytes as UTF-8, or `None` if they are not valid UTF-8 (which
    /// can also happen when truncation split a multi-byte character).
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_slice()).ok()
    }

    /// Number of stored bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the source was longer than `N` bytes.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl<const N: usize> Default for BoundedBytes<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PartialEq for BoundedBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        self.truncated == other.truncated && self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for BoundedBytes<N> {}

impl<const N: usize> Hash for BoundedBytes<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
        self.truncated.hash(state);
    }
}

impl<const N: usize> fmt::Debug for BoundedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedBytes")
            .field("len", &self.len)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::BoundedBytes;
    use std::format;

    #[test]
    fn copies_short_input() {
        let b = BoundedBytes::<4>::from_slice(b"ab");
        assert_eq!(b.as_slice(), b"ab");
        assert_eq!(b.as_str(), Some("ab"));
        assert_eq!(b.len(), 2);
        assert!(!b.is_truncated());
    }

    #[test]
    fn exact_capacity_is_not_truncated() {
        let b = BoundedBytes::<4>::from_slice(b"abcd");
        assert_eq!(b.as_slice(), b"abcd");
        assert!(!b.is_truncated());
    }

    #[test]
    fn long_input_is_truncated() {
        let b = BoundedBytes::<4>::from_slice(b"abcde");
        assert_eq!(b.as_slice(), b"abcd");
        assert!(b.is_truncated());
    }

    #[test]
    fn zero_capacity() {
        let b = BoundedBytes::<0>::from_slice(b"x");
        assert!(b.is_empty());
        assert!(b.is_truncated());
        let e = BoundedBytes::<0>::from_slice(b"");
        assert!(!e.is_truncated());
    }

    #[test]
    fn debug_redacts_content() {
        let b = BoundedBytes::<8>::from_slice(b"secret");
        let s = format!("{b:?}");
        assert!(!s.contains("secret"));
        assert!(s.contains("len: 6"));
    }

    #[test]
    fn invalid_utf8_as_str_is_none() {
        let b = BoundedBytes::<4>::from_slice(&[0xFF, 0xFE]);
        assert_eq!(b.as_str(), None);
    }
}
