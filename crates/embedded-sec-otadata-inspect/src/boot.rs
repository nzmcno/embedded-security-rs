//! Prediction of the bootloader's first boot choice.
//!
//! Follows `bootloader_utility_get_selected_boot_partition` and
//! `bootloader_utility_load_boot_image` (ESP-IDF v6.1.1, `bootloader_utility.c`) for a
//! build **without** `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK`.

use crate::entry::SelectEntry;
use crate::otadata::{newest, EntryIndex, OtaData};
use crate::state::OtaImageState;

/// Number of OTA app slots ESP-IDF supports (`ota_0` ..= `ota_15`).
pub const MAX_OTA_SLOTS: u8 = 16;

/// The OTA slot selected by a sequence number: `(ota_seq - 1) % ota_app_count` in `u32`
/// arithmetic, so sequence 0 wraps to `0xFFFFFFFF % ota_app_count`.
///
/// Returns `None` when `ota_app_count` is 0. Pure arithmetic: it does not check whether the
/// sequence is the erased marker or whether the slot exists.
#[must_use]
pub const fn slot_for_sequence(sequence: u32, ota_app_count: u8) -> Option<u8> {
    if ota_app_count == 0 {
        return None;
    }
    // The remainder is below `ota_app_count`, so it fits in a `u8`.
    Some((sequence.wrapping_sub(1) % ota_app_count as u32) as u8)
}

/// Whether the bootloader was built with `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RollbackConfig {
    /// Not known. Predictions assume "disabled" and set
    /// [`BootPrediction::depends_on_rollback`] when "enabled" would choose differently.
    #[default]
    Unknown,
    /// Rollback support is not compiled in (the ESP-IDF default).
    Disabled,
    /// Rollback support is compiled in.
    Enabled,
}

/// What the caller knows about the device around the OTA data partition.
///
/// Everything defaults to "unknown"; the prediction then leaves the dependent parts open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BootContext {
    ota_app_count: Option<u8>,
    factory: Option<bool>,
    rollback: RollbackConfig,
}

impl BootContext {
    /// A context in which nothing is known.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ota_app_count: None,
            factory: None,
            rollback: RollbackConfig::Unknown,
        }
    }

    /// Sets the number of OTA app partitions (type app, subtype `0x10..=0x1F`) in the
    /// partition table.
    #[must_use]
    pub const fn with_ota_app_count(mut self, count: u8) -> Self {
        self.ota_app_count = Some(count);
        self
    }

    /// Sets whether the partition table has a factory app partition.
    #[must_use]
    pub const fn with_factory(mut self, present: bool) -> Self {
        self.factory = Some(present);
        self
    }

    /// Sets the bootloader's rollback configuration.
    #[must_use]
    pub const fn with_rollback(mut self, rollback: RollbackConfig) -> Self {
        self.rollback = rollback;
        self
    }

    /// Number of OTA app partitions, if known.
    #[must_use]
    pub const fn ota_app_count(&self) -> Option<u8> {
        self.ota_app_count
    }

    /// Whether a factory app partition exists, if known.
    #[must_use]
    pub const fn factory(&self) -> Option<bool> {
        self.factory
    }

    /// The bootloader's rollback configuration.
    #[must_use]
    pub const fn rollback(&self) -> RollbackConfig {
        self.rollback
    }

    const fn default_app(&self) -> DefaultApp {
        match (self.factory, self.ota_app_count) {
            (Some(true), _) => DefaultApp::Factory,
            (Some(false), Some(0)) => DefaultApp::NoneBootable,
            (Some(false), _) => DefaultApp::FirstOta,
            (None, _) => DefaultApp::Unknown,
        }
    }
}

/// Why the bootloader does not use an OTA data entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DefaultReason {
    /// Both entries have the erased sequence marker or a rejected state.
    NoSelectableEntry,
    /// At least one entry has a sequence number and an acceptable state, but no such entry
    /// passes its CRC.
    CrcMismatch,
    /// The partition table has no OTA app partitions.
    NoOtaApps,
}

/// The app the bootloader tries first when no OTA data entry is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DefaultApp {
    /// The factory app.
    Factory,
    /// No factory app: `ota_0`, then the other OTA slots in ascending order.
    FirstOta,
    /// Neither a factory app nor OTA apps (at most a test app can boot).
    NoneBootable,
    /// The caller did not say whether a factory app exists.
    Unknown,
}

/// The bootloader's first choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BootTarget {
    /// An OTA slot selected by an OTA data entry.
    Ota {
        /// The selected entry.
        entry: EntryIndex,
        /// Its sequence number.
        sequence: u32,
        /// `(sequence - 1) % ota_app_count`, or `None` when the count is unknown.
        slot: Option<u8>,
    },
    /// The default app.
    Default {
        /// Why no entry is used.
        reason: DefaultReason,
        /// The app tried first.
        app: DefaultApp,
    },
}

impl BootTarget {
    /// The OTA slot tried first, if one is known: the selected slot, or 0 for
    /// [`DefaultApp::FirstOta`].
    ///
    /// This does not know which slots exist: the bootloader skips a slot without a
    /// partition. Use [`crate::AppLayout::partition_for_target`] when the layout is known.
    #[must_use]
    pub const fn ota_slot(&self) -> Option<u8> {
        match self {
            Self::Ota { slot, .. } => *slot,
            Self::Default {
                app: DefaultApp::FirstOta,
                ..
            } => Some(0),
            Self::Default { .. } => None,
        }
    }
}

/// What the bootloader is expected to do on the next normal boot.
///
/// Only the *first* choice is predicted: if that slot has no partition or its image fails
/// verification, the bootloader tries lower slots, the factory app and then higher slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BootPrediction {
    /// The first choice.
    pub target: BootTarget,
    /// Entries (`[otadata[0], otadata[1]]`) rewritten from `PENDING_VERIFY` to `ABORTED`
    /// before the selection. Always `false` unless rollback is
    /// [`RollbackConfig::Enabled`].
    pub pending_marked_aborted: [bool; 2],
    /// The selected entry is rewritten from `NEW` to `PENDING_VERIFY`. Always `false`
    /// unless rollback is [`RollbackConfig::Enabled`].
    pub new_marked_pending: bool,
    /// After it loads OTA slot N, and before it starts the app, the bootloader writes
    /// `{ota_seq: N + 1, VALID}` to entry 0. This needs [`DefaultReason::NoSelectableEntry`],
    /// no factory app, and no entry with a CRC-valid sequence.
    pub initial_rewrite: bool,
    /// Rollback is [`RollbackConfig::Unknown`] and an enabled bootloader would choose
    /// another [`BootPrediction::target`].
    pub depends_on_rollback: bool,
}

impl BootPrediction {
    /// Whether `index` is rewritten from `PENDING_VERIFY` to `ABORTED`.
    #[must_use]
    pub const fn is_marked_aborted(&self, index: EntryIndex) -> bool {
        let [first, second] = self.pending_marked_aborted;
        match index {
            EntryIndex::First => first,
            EntryIndex::Second => second,
        }
    }
}

/// Predicts the bootloader's first choice for `data` in `ctx`.
#[must_use]
pub fn predict_boot(data: &OtaData, ctx: &BootContext) -> BootPrediction {
    match ctx.rollback {
        RollbackConfig::Disabled => select(data, ctx, false),
        RollbackConfig::Enabled => select(data, ctx, true),
        RollbackConfig::Unknown => {
            let mut prediction = select(data, ctx, false);
            prediction.depends_on_rollback = select(data, ctx, true).target != prediction.target;
            prediction
        }
    }
}

fn select(data: &OtaData, ctx: &BootContext, rollback: bool) -> BootPrediction {
    let mut first = *data.entry(EntryIndex::First);
    let mut second = *data.entry(EntryIndex::Second);
    // The bootloader rewrites every PENDING_VERIFY entry, without checking its CRC.
    let pending_marked_aborted = [
        rollback && abort_pending(&mut first),
        rollback && abort_pending(&mut second),
    ];

    let no_ota_apps = ctx.ota_app_count == Some(0);
    let mut new_marked_pending = false;
    let mut initial_rewrite = false;

    let target = if no_ota_apps || (first.is_select_invalid() && second.is_select_invalid()) {
        let app = ctx.default_app();
        initial_rewrite =
            app == DefaultApp::FirstOta && !first.is_verified() && !second.is_verified();
        BootTarget::Default {
            reason: if no_ota_apps {
                DefaultReason::NoOtaApps
            } else {
                DefaultReason::NoSelectableEntry
            },
            app,
        }
    } else if let Some(index) = newest(&first, &second, SelectEntry::is_valid) {
        let entry = match index {
            EntryIndex::First => &first,
            EntryIndex::Second => &second,
        };
        new_marked_pending = rollback && entry.state() == OtaImageState::New;
        BootTarget::Ota {
            entry: index,
            sequence: entry.sequence(),
            slot: ctx
                .ota_app_count
                .and_then(|count| slot_for_sequence(entry.sequence(), count)),
        }
    } else {
        BootTarget::Default {
            reason: DefaultReason::CrcMismatch,
            app: ctx.default_app(),
        }
    };

    BootPrediction {
        target,
        pending_marked_aborted,
        new_marked_pending,
        initial_rewrite,
        depends_on_rollback: false,
    }
}

/// Rewrites `PENDING_VERIFY` to `ABORTED`; returns whether it did.
fn abort_pending(entry: &mut SelectEntry) -> bool {
    let pending = entry.state() == OtaImageState::PendingVerify;
    if pending {
        *entry = entry.with_state(OtaImageState::Aborted);
    }
    pending
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_modulo_hand_derived() {
        // seq 1 is always slot 0; the slot then cycles.
        assert_eq!(slot_for_sequence(1, 1), Some(0));
        assert_eq!(slot_for_sequence(1, 16), Some(0));
        assert_eq!(slot_for_sequence(2, 2), Some(1));
        assert_eq!(slot_for_sequence(3, 2), Some(0));
        assert_eq!(slot_for_sequence(5, 8), Some(4)); // example in esp_ota_ops.c
        assert_eq!(slot_for_sequence(16, 16), Some(15));
        assert_eq!(slot_for_sequence(17, 16), Some(0));
    }

    #[test]
    fn slot_modulo_edges_hand_derived() {
        // seq 0: 0 - 1 wraps to 4294967295 = 3 * 1431655765 (remainder 0) and
        // = 16 * 268435455 + 15; odd, so remainder 1 for 2.
        assert_eq!(slot_for_sequence(0, 1), Some(0));
        assert_eq!(slot_for_sequence(0, 2), Some(1));
        assert_eq!(slot_for_sequence(0, 3), Some(0));
        assert_eq!(slot_for_sequence(0, 16), Some(15));
        // seq u32::MAX: 4294967294, one less than above.
        assert_eq!(slot_for_sequence(u32::MAX, 2), Some(0));
        assert_eq!(slot_for_sequence(u32::MAX, 3), Some(2));
        assert_eq!(slot_for_sequence(u32::MAX, 16), Some(14));
    }

    #[test]
    fn slot_without_apps_is_none() {
        assert_eq!(slot_for_sequence(0, 0), None);
        assert_eq!(slot_for_sequence(1, 0), None);
    }

    #[test]
    fn slot_above_sixteen_is_reported_as_computed() {
        assert_eq!(slot_for_sequence(17, 20), Some(16));
        assert_eq!(slot_for_sequence(255, 255), Some(254));
    }

    #[test]
    fn default_context_is_unknown() {
        assert_eq!(BootContext::new(), BootContext::default());
        assert_eq!(BootContext::new().ota_app_count(), None);
        assert_eq!(BootContext::new().factory(), None);
        assert_eq!(BootContext::new().rollback(), RollbackConfig::Unknown);
    }

    #[test]
    fn default_app_table() {
        let ctx = BootContext::new();
        assert_eq!(ctx.default_app(), DefaultApp::Unknown);
        assert_eq!(ctx.with_factory(true).default_app(), DefaultApp::Factory);
        assert_eq!(ctx.with_factory(false).default_app(), DefaultApp::FirstOta);
        let none = ctx.with_factory(false).with_ota_app_count(0);
        assert_eq!(none.default_app(), DefaultApp::NoneBootable);
        let factory_only = ctx.with_factory(true).with_ota_app_count(0);
        assert_eq!(factory_only.default_app(), DefaultApp::Factory);
    }

    #[test]
    fn target_slot() {
        let ota = BootTarget::Ota {
            entry: EntryIndex::First,
            sequence: 3,
            slot: Some(2),
        };
        assert_eq!(ota.ota_slot(), Some(2));
        let first = BootTarget::Default {
            reason: DefaultReason::NoSelectableEntry,
            app: DefaultApp::FirstOta,
        };
        assert_eq!(first.ota_slot(), Some(0));
        let factory = BootTarget::Default {
            reason: DefaultReason::NoSelectableEntry,
            app: DefaultApp::Factory,
        };
        assert_eq!(factory.ota_slot(), None);
    }
}
