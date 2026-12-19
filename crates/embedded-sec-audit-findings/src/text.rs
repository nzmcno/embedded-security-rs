//! Fixed-capacity inline UTF-8 text.

use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use crate::Error;

/// UTF-8 text stored inline with a fixed capacity of `N` bytes.
///
/// Equality, ordering and hashing consider only the stored text.
#[derive(Clone, Copy)]
pub struct BoundedText<const N: usize> {
    // Invariant: `len <= N` and `bytes[..len]` is valid UTF-8 copied from a `&str`.
    len: usize,
    bytes: [u8; N],
}

impl<const N: usize> BoundedText<N> {
    /// Capacity in bytes.
    pub const CAPACITY: usize = N;

    /// Copies `text`.
    ///
    /// # Errors
    ///
    /// [`Error::TextTooLong`] if `text.len() > N`.
    pub fn new(text: &str) -> Result<Self, Error> {
        let src = text.as_bytes();
        let mut bytes = [0u8; N];
        let dst = bytes.get_mut(..src.len()).ok_or(Error::TextTooLong)?;
        dst.copy_from_slice(src);
        Ok(Self {
            len: src.len(),
            bytes,
        })
    }

    /// The empty text.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0u8; N],
        }
    }

    /// The stored bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// The stored text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Valid by construction (copied from a `&str`); fallback unreachable.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when no text is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for BoundedText<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> PartialEq for BoundedText<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl<const N: usize> Eq for BoundedText<N> {}

impl<const N: usize> PartialOrd for BoundedText<N> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const N: usize> Ord for BoundedText<N> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl<const N: usize> Hash for BoundedText<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl<const N: usize> fmt::Debug for BoundedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for BoundedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_boundaries() {
        assert!(BoundedText::<4>::new("").unwrap().is_empty());
        assert_eq!(BoundedText::<4>::new("a").unwrap().len(), 1);
        assert_eq!(BoundedText::<4>::new("abc").unwrap().as_str(), "abc");
        assert_eq!(BoundedText::<4>::new("abcd").unwrap().as_str(), "abcd");
        assert_eq!(BoundedText::<4>::new("abcde"), Err(Error::TextTooLong));
        assert_eq!(BoundedText::<0>::new("").unwrap().len(), 0);
        assert_eq!(BoundedText::<0>::new("a"), Err(Error::TextTooLong));
    }

    #[test]
    fn multibyte_counts_bytes() {
        // "é" is two bytes in UTF-8 (U+00E9 -> 0xC3 0xA9).
        assert_eq!(BoundedText::<2>::new("é").unwrap().as_str(), "é");
        assert_eq!(BoundedText::<2>::new("éa"), Err(Error::TextTooLong));
    }

    #[test]
    fn equality_ignores_capacity_tail() {
        let a = BoundedText::<8>::new("ab").unwrap();
        let b = BoundedText::<8>::new("ab").unwrap();
        assert_eq!(a, b);
        assert!(BoundedText::<8>::new("aa").unwrap() < a);
        assert_eq!(BoundedText::<8>::default(), BoundedText::<8>::empty());
    }
}
