//! Optional cross-check data: the app partitions of the partition table.

use crate::boot::{BootContext, BootTarget, DefaultApp, RollbackConfig, MAX_OTA_SLOTS};

/// Partition subtype of the factory app.
pub const SUBTYPE_FACTORY: u8 = 0x00;
/// Partition subtype of `ota_0`.
pub const SUBTYPE_OTA_0: u8 = 0x10;
/// Partition subtype of `ota_15`.
pub const SUBTYPE_OTA_15: u8 = 0x1F;

/// One partition of type *app*, as listed in the partition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppPartition<'a> {
    /// Partition label.
    pub label: &'a str,
    /// Partition subtype (`0x00` factory, `0x10..=0x1F` `ota_0..=ota_15`, `0x20` test).
    pub subtype: u8,
}

impl<'a> AppPartition<'a> {
    /// Creates an app partition description.
    #[must_use]
    pub const fn new(label: &'a str, subtype: u8) -> Self {
        Self { label, subtype }
    }

    /// The OTA slot number for an OTA app subtype.
    #[must_use]
    pub const fn ota_slot(&self) -> Option<u8> {
        match self.subtype {
            SUBTYPE_OTA_0..=SUBTYPE_OTA_15 => Some(self.subtype & 0x0F),
            _ => None,
        }
    }
}

/// The app partitions of a partition table, in table order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppLayout<'a> {
    partitions: &'a [AppPartition<'a>],
}

impl<'a> AppLayout<'a> {
    /// Wraps the partitions of type *app* (`0x00`). The caller must leave out partitions of
    /// other types: only the subtype is examined here.
    #[must_use]
    pub const fn from_partitions(partitions: &'a [AppPartition<'a>]) -> Self {
        Self { partitions }
    }

    /// OTA app count as the bootloader computes it: every OTA app partition, including
    /// duplicates. Saturates at 255 (an ESP-IDF partition table has at most 95 partitions).
    #[must_use]
    pub fn ota_app_count(&self) -> u8 {
        self.partitions
            .iter()
            .filter(|p| p.ota_slot().is_some())
            .fold(0u8, |n, _| n.saturating_add(1))
    }

    /// OTA app count as the app API computes it (`esp_ota_get_app_partition_count`):
    /// consecutive slots present from `ota_0`, stopping at the first gap.
    #[must_use]
    pub fn contiguous_ota_count(&self) -> u8 {
        // At most 16 for a `u16`.
        self.slot_masks().0.trailing_ones() as u8
    }

    /// Bit mask of OTA slots that occur more than once (bit n = `ota_n`).
    #[must_use]
    pub fn duplicate_slots(&self) -> u16 {
        self.slot_masks().1
    }

    /// Whether a factory app partition is present.
    #[must_use]
    pub fn has_factory(&self) -> bool {
        self.partitions.iter().any(|p| p.subtype == SUBTYPE_FACTORY)
    }

    /// The partition the bootloader uses for an OTA slot. As in `index_to_partition`, the
    /// slot must be below both 16 and [`AppLayout::ota_app_count`]. For duplicated subtypes
    /// the last table entry wins.
    #[must_use]
    pub fn partition_for_slot(&self, slot: u8) -> Option<&'a AppPartition<'a>> {
        if slot >= MAX_OTA_SLOTS || slot >= self.ota_app_count() {
            return None;
        }
        self.partitions
            .iter()
            .rfind(|p| p.ota_slot() == Some(slot))
    }

    /// The partition behind a predicted boot target: the selected slot, the factory app, or
    /// for [`DefaultApp::FirstOta`] the lowest OTA slot the bootloader can use. `None` when
    /// that slot has no partition or no OTA slot is below [`AppLayout::ota_app_count`].
    #[must_use]
    pub fn partition_for_target(&self, target: &BootTarget) -> Option<&'a AppPartition<'a>> {
        match target {
            BootTarget::Ota { slot, .. } => slot.and_then(|s| self.partition_for_slot(s)),
            BootTarget::Default { app, .. } => match app {
                DefaultApp::Factory => self
                    .partitions
                    .iter()
                    .rfind(|p| p.subtype == SUBTYPE_FACTORY),
                DefaultApp::FirstOta => {
                    (0..MAX_OTA_SLOTS).find_map(|s| self.partition_for_slot(s))
                }
                DefaultApp::NoneBootable | DefaultApp::Unknown => None,
            },
        }
    }

    /// The boot context this layout implies.
    #[must_use]
    pub fn boot_context(&self, rollback: RollbackConfig) -> BootContext {
        BootContext::new()
            .with_ota_app_count(self.ota_app_count())
            .with_factory(self.has_factory())
            .with_rollback(rollback)
    }

    /// `(present, duplicated)` slot masks.
    fn slot_masks(&self) -> (u16, u16) {
        self.partitions
            .iter()
            .filter_map(AppPartition::ota_slot)
            .fold((0u16, 0u16), |(seen, duplicated), slot| {
                // `ota_slot` is at most 15, so the shift cannot overflow.
                let bit = 1u16 << slot;
                (seen | bit, duplicated | (seen & bit))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::DefaultReason;
    use crate::otadata::EntryIndex;

    #[test]
    fn slot_of_subtype_boundaries() {
        let slot = |subtype| AppPartition::new("p", subtype).ota_slot();
        assert_eq!(slot(0x00), None);
        assert_eq!(slot(0x0F), None);
        assert_eq!(slot(0x10), Some(0));
        assert_eq!(slot(0x1F), Some(15));
        assert_eq!(slot(0x20), None);
        assert_eq!(slot(0xFF), None);
    }

    #[test]
    fn regular_layout() {
        let parts = [
            AppPartition::new("factory", 0x00),
            AppPartition::new("ota_0", 0x10),
            AppPartition::new("ota_1", 0x11),
        ];
        let layout = AppLayout::from_partitions(&parts);
        assert_eq!(layout.ota_app_count(), 2);
        assert_eq!(layout.contiguous_ota_count(), 2);
        assert_eq!(layout.duplicate_slots(), 0);
        assert!(layout.has_factory());
        assert_eq!(layout.partition_for_slot(1), Some(&parts[2]));
        assert_eq!(layout.partition_for_slot(2), None);
        let ctx = layout.boot_context(RollbackConfig::Enabled);
        assert_eq!(ctx.ota_app_count(), Some(2));
        assert_eq!(ctx.factory(), Some(true));
        assert_eq!(ctx.rollback(), RollbackConfig::Enabled);
    }

    #[test]
    fn empty_layout() {
        let layout = AppLayout::from_partitions(&[]);
        assert_eq!(layout.ota_app_count(), 0);
        assert_eq!(layout.contiguous_ota_count(), 0);
        assert!(!layout.has_factory());
        assert_eq!(layout.partition_for_slot(0), None);
    }

    #[test]
    fn gap_makes_the_upper_slot_unreachable() {
        // Two OTA apps -> slots 0 and 1, but only ota_0 and ota_2 exist.
        let parts = [
            AppPartition::new("a", 0x10),
            AppPartition::new("c", 0x12),
        ];
        let layout = AppLayout::from_partitions(&parts);
        assert_eq!(layout.ota_app_count(), 2);
        assert_eq!(layout.contiguous_ota_count(), 1);
        assert_eq!(layout.partition_for_slot(0), Some(&parts[0]));
        assert_eq!(layout.partition_for_slot(1), None);
        assert_eq!(layout.partition_for_slot(2), None); // 2 >= count
    }

    #[test]
    fn duplicates_counted_and_last_wins() {
        let parts = [
            AppPartition::new("old", 0x10),
            AppPartition::new("new", 0x10),
            AppPartition::new("b", 0x11),
        ];
        let layout = AppLayout::from_partitions(&parts);
        assert_eq!(layout.ota_app_count(), 3);
        assert_eq!(layout.contiguous_ota_count(), 2);
        assert_eq!(layout.duplicate_slots(), 0b01);
        assert_eq!(layout.partition_for_slot(0), Some(&parts[1]));
    }

    #[test]
    fn all_sixteen_slots() {
        let mut parts = [AppPartition::new("ota", 0x10); 16];
        for (i, p) in parts.iter_mut().enumerate() {
            p.subtype = 0x10 + i as u8;
        }
        let layout = AppLayout::from_partitions(&parts);
        assert_eq!(layout.ota_app_count(), 16);
        assert_eq!(layout.contiguous_ota_count(), 16);
        assert_eq!(layout.partition_for_slot(15), Some(&parts[15]));
        assert_eq!(layout.partition_for_slot(16), None);
    }

    #[test]
    fn target_resolution() {
        let parts = [
            AppPartition::new("b", 0x11),
            AppPartition::new("c", 0x12),
        ];
        let layout = AppLayout::from_partitions(&parts);
        let ota = BootTarget::Ota {
            entry: EntryIndex::First,
            sequence: 2,
            slot: Some(1),
        };
        assert_eq!(layout.partition_for_target(&ota), Some(&parts[0]));
        // ota_0 is missing; the scan reaches ota_1.
        let default = BootTarget::Default {
            reason: DefaultReason::NoSelectableEntry,
            app: DefaultApp::FirstOta,
        };
        assert_eq!(layout.partition_for_target(&default), Some(&parts[0]));
        let factory = BootTarget::Default {
            reason: DefaultReason::NoSelectableEntry,
            app: DefaultApp::Factory,
        };
        assert_eq!(layout.partition_for_target(&factory), None);
    }

    #[test]
    fn lone_high_slot_is_unreachable() {
        // One OTA app -> the bootloader only tries index 0, but the app is ota_5.
        let parts = [AppPartition::new("f", 0x15)];
        let layout = AppLayout::from_partitions(&parts);
        assert_eq!(layout.ota_app_count(), 1);
        assert_eq!(layout.contiguous_ota_count(), 0);
        assert_eq!(layout.partition_for_slot(5), None); // 5 >= count
        let default = BootTarget::Default {
            reason: DefaultReason::NoSelectableEntry,
            app: DefaultApp::FirstOta,
        };
        assert_eq!(layout.partition_for_target(&default), None);
    }
}
