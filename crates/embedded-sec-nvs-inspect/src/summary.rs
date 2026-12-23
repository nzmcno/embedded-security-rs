//! Per-namespace key counts and types (no values).

use crate::bytes::bump;
use crate::item::{Item, ItemType};
use crate::key::KeyName;
use crate::page::EntryRecord;
use crate::partition::Partition;

const TYPE_SLOTS: usize = 15;

const fn type_slot(t: ItemType) -> usize {
    match t {
        ItemType::U8 => 0,
        ItemType::I8 => 1,
        ItemType::U16 => 2,
        ItemType::I16 => 3,
        ItemType::U32 => 4,
        ItemType::I32 => 5,
        ItemType::U64 => 6,
        ItemType::I64 => 7,
        ItemType::Float => 8,
        ItemType::Double => 9,
        ItemType::Str => 10,
        ItemType::BlobV1 => 11,
        ItemType::BlobData => 12,
        ItemType::BlobIndex => 13,
        ItemType::Unknown(_) => 14,
    }
}

/// Item counts by type within one namespace (saturating `u16` counters).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TypeCounts {
    counts: [u16; TYPE_SLOTS],
}

impl TypeCounts {
    /// Items of type `t`. All `Unknown(_)` codes share one counter.
    #[must_use]
    pub fn get(&self, t: ItemType) -> u16 {
        self.counts.get(type_slot(t)).copied().unwrap_or(0)
    }

    fn add(&mut self, t: ItemType) {
        if let Some(c) = self.counts.get_mut(type_slot(t)) {
            *c = c.saturating_add(1);
        }
    }

    /// All items, including blob data chunks.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.counts.iter().map(|&c| u32::from(c)).sum()
    }

    /// Keys: every item except blob data chunks (a format-2 blob counts once, through
    /// its blob index).
    #[must_use]
    pub fn keys(&self) -> u32 {
        self.total().saturating_sub(u32::from(self.get(ItemType::BlobData)))
    }

    /// Blob data chunks.
    #[must_use]
    pub fn blob_chunks(&self) -> u16 {
        self.get(ItemType::BlobData)
    }
}

/// Summary of one namespace index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NamespaceSummary {
    index: u8,
    name: Option<KeyName>,
    counts: TypeCounts,
}

impl NamespaceSummary {
    const fn new(index: u8) -> Self {
        Self {
            index,
            name: None,
            counts: TypeCounts {
                counts: [0; TYPE_SLOTS],
            },
        }
    }

    /// Namespace index (1..=254 in practice).
    #[must_use]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Name from the namespace table; `None` when no definition was found.
    #[must_use]
    pub const fn name(&self) -> Option<KeyName> {
        self.name
    }

    /// Item counts by type.
    #[must_use]
    pub const fn counts(&self) -> &TypeCounts {
        &self.counts
    }
}

/// Fixed-capacity summary of up to `N` namespaces (about `48 * N` bytes; estimate).
#[derive(Debug, Clone)]
pub struct Summary<const N: usize> {
    namespaces: [Option<NamespaceSummary>; N],
    len: usize,
    overflow: u32,
    items: u32,
    inconsistent: u32,
    unverified: u32,
    withheld: u32,
    item_pages: u32,
}

impl<const N: usize> Summary<N> {
    const fn new() -> Self {
        Self {
            namespaces: [None; N],
            len: 0,
            overflow: 0,
            items: 0,
            inconsistent: 0,
            unverified: 0,
            withheld: 0,
            item_pages: 0,
        }
    }

    /// Namespaces in first-seen order.
    pub fn namespaces(&self) -> impl Iterator<Item = &NamespaceSummary> {
        self.namespaces.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Summary for namespace `index`.
    #[must_use]
    pub fn namespace(&self, index: u8) -> Option<&NamespaceSummary> {
        self.namespaces().find(|ns| ns.index == index)
    }

    /// Items (and namespace definitions) not attributed because all `N` slots were used.
    #[must_use]
    pub const fn overflow(&self) -> u32 {
        self.overflow
    }

    /// Consistent items counted (including namespace-table entries).
    #[must_use]
    pub const fn items(&self) -> u32 {
        self.items
    }

    /// CRC-valid but inconsistent items (not counted per namespace).
    #[must_use]
    pub const fn inconsistent_items(&self) -> u32 {
        self.inconsistent
    }

    /// Written entries whose header CRC did not verify.
    #[must_use]
    pub const fn unverified_entries(&self) -> u32 {
        self.unverified
    }

    /// Written entries withheld because an inconsistent header claims them (see
    /// [`EntryRecord::Withheld`]); they are not counted anywhere else.
    #[must_use]
    pub const fn withheld_entries(&self) -> u32 {
        self.withheld
    }

    /// Pages whose entries were read.
    #[must_use]
    pub const fn item_pages(&self) -> u32 {
        self.item_pages
    }

    fn slot_mut(&mut self, index: u8) -> Option<&mut NamespaceSummary> {
        let len = self.len;
        let existing = self
            .namespaces
            .iter()
            .take(len)
            .position(|s| s.is_some_and(|ns| ns.index == index));
        match existing {
            Some(pos) => self.namespaces.get_mut(pos).and_then(Option::as_mut),
            None => {
                let slot = self.namespaces.get_mut(len)?;
                *slot = Some(NamespaceSummary::new(index));
                self.len = len.saturating_add(1);
                slot.as_mut()
            }
        }
    }

    fn add(&mut self, item: &Item) {
        bump(&mut self.items);
        if item.namespace() == 0 {
            if let Some(index) = item.namespace_definition() {
                match self.slot_mut(index) {
                    Some(slot) => {
                        if slot.name.is_none() {
                            slot.name = Some(item.key());
                        }
                    }
                    None => bump(&mut self.overflow),
                }
            }
            return;
        }
        match self.slot_mut(item.namespace()) {
            Some(slot) => slot.counts.add(item.item_type()),
            None => bump(&mut self.overflow),
        }
    }
}

/// Counts consistent items per namespace and type over at most `max_pages` pages whose
/// entries ESP-IDF would read. Items in `FREEING` pages are included, so a key being
/// moved may be counted twice (see `Finding::DuplicateKey` from `assess`).
#[must_use]
pub fn summarize<const N: usize>(partition: &Partition<'_>, max_pages: usize) -> Summary<N> {
    let mut summary = Summary::<N>::new();
    for page in partition.pages().take(max_pages) {
        if !page.holds_items() {
            continue;
        }
        bump(&mut summary.item_pages);
        for record in page.entries() {
            match record {
                EntryRecord::Item(item) if item.is_consistent() => summary.add(&item),
                EntryRecord::Item(_) => bump(&mut summary.inconsistent),
                EntryRecord::Unverified { .. } => bump(&mut summary.unverified),
                EntryRecord::Withheld { .. } => bump(&mut summary.withheld),
                _ => {}
            }
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_counts() {
        let mut c = TypeCounts::default();
        c.add(ItemType::U8);
        c.add(ItemType::BlobIndex);
        c.add(ItemType::BlobData);
        c.add(ItemType::BlobData);
        c.add(ItemType::Unknown(0x99));
        assert_eq!(c.get(ItemType::U8), 1);
        assert_eq!(c.get(ItemType::Unknown(0x01)), 1);
        assert_eq!(c.total(), 5);
        assert_eq!(c.keys(), 3);
        assert_eq!(c.blob_chunks(), 2);
    }

    #[test]
    fn counters_saturate() {
        let mut c = TypeCounts::default();
        for _ in 0..70_000u32 {
            c.add(ItemType::U8);
        }
        assert_eq!(c.get(ItemType::U8), u16::MAX);
    }

    #[test]
    fn slots_are_bounded() {
        let mut s = Summary::<2>::new();
        assert!(s.slot_mut(1).is_some());
        assert!(s.slot_mut(2).is_some());
        assert!(s.slot_mut(1).is_some()); // existing
        assert!(s.slot_mut(3).is_none()); // full
        assert_eq!(s.namespaces().count(), 2);
        let mut z = Summary::<0>::new();
        assert!(z.slot_mut(1).is_none());
    }
}
