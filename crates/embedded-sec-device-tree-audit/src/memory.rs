//! Checks of `/reserved-memory`, by the rules of Linux.

use crate::audit::{Auditor, Paid};
use crate::finding::FindingKind;
use crate::linux::{status, Status};
use crate::text::Text;
use crate::tree::{be32, Node};

/// Walks through the regions, except for the comparison of all pairs.
const REGION_LOOKUPS: u64 = 8;

/// 32-bit cells of an address and of a size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cells {
    address: usize,
    size: usize,
}

impl Cells {
    /// `None` for counts that no region of 64-bit addresses has.
    fn new(address: u32, size: u32) -> Option<Self> {
        let count = |cells: u32| match cells {
            1 => Some(1),
            2 => Some(2),
            _ => None,
        };
        Some(Self { address: count(address)?, size: count(size)? })
    }

    const fn entry_len(self) -> usize {
        (self.address + self.size) * 4
    }
}

/// A region. The size is not zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Region {
    base: u64,
    size: u64,
}

impl Region {
    /// The first entry of `reg`.
    fn first(reg: &[u8], cells: Cells) -> Option<Self> {
        let base = number(reg, 0, cells.address)?;
        let size = number(reg, cells.address, cells.size)?;
        (size > 0).then_some(Self { base, size })
    }

    fn overlaps(self, other: Self) -> bool {
        let end = |region: Self| u128::from(region.base) + u128::from(region.size);
        u128::from(self.base) < end(other) && u128::from(other.base) < end(self)
    }
}

/// `count` cells from the cell `first` on. At most two cells.
fn number(reg: &[u8], first: usize, count: usize) -> Option<u64> {
    let mut value = 0u64;
    for index in first..first.saturating_add(count) {
        value = (value << 32) | u64::from(be32(reg, index.saturating_mul(4))?);
    }
    Some(value)
}

/// The region of a subnode that is in use and has a fixed place.
fn region_of(node: &Node<'_>, cells: Cells) -> Option<Region> {
    if status(Text::from_property(node.property("status"))) != Status::On {
        return None;
    }
    Region::first(node.property("reg")?, cells)
}

impl Auditor<'_> {
    /// Judges `/reserved-memory`.
    pub(crate) fn reserved_memory(&mut self) -> Paid<()> {
        let (root, root_place) = self.root();
        let Some((parent, place)) = self.find_node(&root, root_place, "reserved-memory")? else {
            return Ok(());
        };
        self.pay(REGION_LOOKUPS, place)?;

        // Linux ignores the node unless its cells are those of the root node.
        let address = self.number(&root, root_place, "#address-cells");
        let size = self.number(&root, root_place, "#size-cells");
        let same = self.number(&parent, place, "#address-cells") == address
            && self.number(&parent, place, "#size-cells") == size;
        let cells = match (address, size) {
            (Some(address), Some(size)) if same => Cells::new(address, size),
            _ => None,
        };
        let has_ranges = self.value(&parent, place, "ranges").is_some();
        let Some(cells) = cells.filter(|_| has_ranges) else {
            self.add(FindingKind::ReservedMemoryUnusable, place);
            return Ok(());
        };

        let mut regions = 0u64;
        for node in parent.children() {
            let here = place.node(&node);
            // The walk over all devices reports an unclear `status`.
            if status(Text::from_property(node.property("status"))) != Status::On {
                continue;
            }
            // Without `reg`, Linux chooses the place.
            let Some(reg) = self.value(&node, here, "reg") else {
                continue;
            };
            regions = regions.saturating_add(1);
            // Newer kernels reserve only the first of several entries.
            if reg.len() != cells.entry_len() || Region::first(reg, cells).is_none() {
                self.add(FindingKind::ReservedMemoryUnusable, here.with("reg"));
            }
        }

        // For each region, all nodes after it.
        self.pay_units(regions.saturating_mul(parent.tokens()), place)?;
        let mut rest = parent.children();
        while let Some(node) = rest.next() {
            let Some(region) = region_of(&node, cells) else {
                continue;
            };
            let overlaps = rest
                .clone()
                .filter_map(|other| region_of(&other, cells))
                .filter(|other| region.overlaps(*other))
                .count();
            let overlaps = u32::try_from(overlaps).unwrap_or(u32::MAX);
            self.add_many(FindingKind::ReservedMemoryOverlap, overlaps, place.node(&node));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_are_read_with_their_cells() {
        let reg = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4];
        let first = |address, size| Region::first(&reg, Cells::new(address, size).unwrap());
        assert_eq!(first(1, 1), Some(Region { base: 1, size: 2 }));
        assert_eq!(
            first(2, 2),
            Some(Region { base: 0x1_0000_0002, size: 0x3_0000_0004 })
        );
        assert_eq!(Cells::new(2, 2).unwrap().entry_len(), 16);
        for (address, size) in [(0, 1), (3, 1), (1, 0), (u32::MAX, 1)] {
            assert_eq!(Cells::new(address, size), None);
        }
        let cells = Cells::new(1, 1).unwrap();
        assert_eq!(Region::first(&[0; 8], cells), None);
        assert_eq!(Region::first(&reg[..7], cells), None);
    }

    #[test]
    fn neighbours_do_not_overlap() {
        let region = |base, size| Region { base, size };
        assert!(!region(0, 16).overlaps(region(16, 16)));
        assert!(region(0, 17).overlaps(region(16, 16)));
        assert!(region(16, 1).overlaps(region(0, 64)));
        assert!(region(u64::MAX, u64::MAX).overlaps(region(u64::MAX, 1)));
        assert!(!region(0, 1).overlaps(region(u64::MAX, 1)));
    }
}
