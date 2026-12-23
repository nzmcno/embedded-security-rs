//! Finds device trees inside a larger file.

use crate::tree::{plausible_size, FDT_MAGIC};

/// A place in the input that looks like a device tree.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FoundTree<'a> {
    /// Offset in the input.
    pub offset: usize,
    /// The bytes from there, up to the total size in the header or the end of the input.
    pub bytes: &'a [u8],
}

impl core::fmt::Debug for FoundTree<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FoundTree")
            .field("offset", &self.offset)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Finds every device tree in a firmware image, such as the control tree behind the code of an SPL, or the
/// trees inside a FIT.
///
/// A place counts if it has the magic number and a possible header. The tree itself is not read, so
/// [`audit`](crate::audit()) can still refuse it. Trees inside a compressed or encrypted part are not found.
///
/// Which of several trees has which [`Purpose`](crate::Purpose) is for the caller to say.
#[must_use]
pub const fn find_trees(data: &[u8]) -> FoundTrees<'_> {
    FoundTrees { data, offset: 0 }
}

/// Iterator returned by [`find_trees`].
#[derive(Clone)]
pub struct FoundTrees<'a> {
    data: &'a [u8],
    offset: usize,
}

impl core::fmt::Debug for FoundTrees<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FoundTrees").field("offset", &self.offset).finish_non_exhaustive()
    }
}

impl<'a> Iterator for FoundTrees<'a> {
    type Item = FoundTree<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let magic = FDT_MAGIC.to_be_bytes();
        loop {
            let rest = self.data.get(self.offset..)?;
            let Some(at) = rest.windows(magic.len()).position(|window| window == magic) else {
                self.offset = self.data.len();
                return None;
            };
            let offset = self.offset.saturating_add(at);
            self.offset = offset.saturating_add(magic.len());
            let tail = self.data.get(offset..)?;
            if let Some(size) = plausible_size(tail) {
                let bytes = tail.get(..size).unwrap_or(tail);
                return Some(FoundTree { offset, bytes });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// An empty root node.
    fn small_tree() -> Vec<u8> {
        let words = [FDT_MAGIC, 56, 40, 56, 40, 17, 16, 0, 0, 16, 1, 0, 2, 9];
        words.iter().flat_map(|word| word.to_be_bytes()).collect()
    }

    #[test]
    fn trees_are_found_at_any_offset() {
        let tree = small_tree();
        let mut image = Vec::from(&b"code"[..]);
        image.extend_from_slice(&tree);
        image.push(0xff);
        image.extend_from_slice(&tree);
        image.extend_from_slice(&FDT_MAGIC.to_be_bytes());
        let found: Vec<_> = find_trees(&image).collect();
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].offset, found[1].offset), (4, 61));
        assert!(found.iter().all(|place| place.bytes == tree));
    }

    #[test]
    fn a_header_without_its_blocks_is_shown_and_a_bad_one_is_not() {
        let tree = small_tree();
        let found: Vec<_> = find_trees(&tree[..40]).collect();
        assert_eq!((found.len(), found[0].bytes.len()), (1, 40));
        let mut old = tree.clone();
        old[23] = 3; // version
        assert_eq!(find_trees(&old).count(), 0);
        assert_eq!(find_trees(&[]).count(), 0);
        assert_eq!(find_trees(&tree[..39]).count(), 0);
    }
}
