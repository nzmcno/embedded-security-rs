//! A supplied NVS partition: a non-empty sequence of 4096-byte pages.

use core::fmt;

use crate::error::Error;
use crate::page::{Page, PAGE_SIZE};

/// Borrowed NVS partition bytes, validated to be a non-zero multiple of 4096 bytes.
#[derive(Clone, Copy)]
pub struct Partition<'a> {
    bytes: &'a [u8],
}

/// Validates the partition length and returns a borrowed view. No page is decoded yet.
///
/// # Errors
///
/// [`Error::Empty`], [`Error::NotPageAligned`] or [`Error::TooManyPages`].
pub fn parse_partition(bytes: &[u8]) -> Result<Partition<'_>, Error> {
    if bytes.is_empty() {
        return Err(Error::Empty);
    }
    if bytes.len() % PAGE_SIZE != 0 {
        return Err(Error::NotPageAligned { len: bytes.len() });
    }
    if u32::try_from(bytes.len() / PAGE_SIZE).is_err() {
        return Err(Error::TooManyPages);
    }
    Ok(Partition { bytes })
}

impl<'a> Partition<'a> {
    /// Number of pages.
    #[must_use]
    pub const fn page_count(&self) -> usize {
        self.bytes.len() / PAGE_SIZE
    }

    /// Page `index`, or `None` when out of range.
    #[must_use]
    pub fn page(&self, index: usize) -> Option<Page<'a>> {
        let bytes: &'a [u8] = self.bytes;
        let start = index.checked_mul(PAGE_SIZE)?;
        let end = start.checked_add(PAGE_SIZE)?;
        let page_index = u32::try_from(index).ok()?;
        Page::new(bytes.get(start..end)?, page_index).ok()
    }

    /// Lazy iterator over all pages in flash order.
    #[must_use]
    pub fn pages(&self) -> Pages<'a> {
        let bytes: &'a [u8] = self.bytes;
        Pages {
            chunks: bytes.chunks_exact(PAGE_SIZE),
            next_index: 0,
        }
    }
}

impl fmt::Debug for Partition<'_> {
    /// Prints the page count only; partition bytes are never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Partition")
            .field("pages", &self.page_count())
            .finish_non_exhaustive()
    }
}

/// Iterator over a partition's pages; see [`Partition::pages`].
#[derive(Clone)]
pub struct Pages<'a> {
    chunks: core::slice::ChunksExact<'a, u8>,
    next_index: u32,
}

impl<'a> Iterator for Pages<'a> {
    type Item = Page<'a>;

    fn next(&mut self) -> Option<Page<'a>> {
        let bytes = self.chunks.next()?;
        let index = self.next_index;
        self.next_index = self.next_index.saturating_add(1);
        Page::new(bytes, index).ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.chunks.size_hint()
    }
}

impl fmt::Debug for Pages<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pages")
            .field("next_index", &self.next_index)
            .field("remaining", &self.chunks.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn length_rules() {
        assert_eq!(parse_partition(&[]).err(), Some(Error::Empty));
        assert_eq!(
            parse_partition(&[0xFF; 100]).err(),
            Some(Error::NotPageAligned { len: 100 })
        );
        let two = vec![0xFFu8; 2 * PAGE_SIZE];
        let p = parse_partition(&two).unwrap();
        assert_eq!(p.page_count(), 2);
        assert_eq!(p.pages().count(), 2);
        assert_eq!(p.page(1).map(|pg| pg.index()), Some(1));
        assert!(p.page(2).is_none());
        assert!(p.page(usize::MAX).is_none());
        assert_eq!(std::format!("{p:?}"), "Partition { pages: 2, .. }");
    }
}
