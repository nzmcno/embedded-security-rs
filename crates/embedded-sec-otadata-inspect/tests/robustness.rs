//! Property tests: no panics, and agreement with an independent model of the selection.

mod common;

use common::*;
use embedded_sec_otadata_inspect::{
    assess, assess_with_layout, inspect, ota_select_crc, parse_otadata, slot_for_sequence,
    AppLayout, AppPartition, BootContext, BootTarget, EntryIndex, RollbackConfig, SelectEntry,
    OTADATA_MIN_LEN,
};
use proptest::prelude::*;

fn sequence() -> impl Strategy<Value = u32> {
    prop_oneof![
        0u32..6,
        (u32::MAX - 20)..=u32::MAX,
        any::<u32>(),
    ]
}

fn state() -> impl Strategy<Value = u32> {
    prop_oneof![0u32..7, Just(u32::MAX), any::<u32>()]
}

/// Entries that are usually plausible, sometimes corrupt or random.
fn entry() -> impl Strategy<Value = [u8; 32]> {
    prop_oneof![
        1 => Just(ERASED),
        6 => (sequence(), state()).prop_map(|(seq, st)| raw_entry(seq, st)),
        1 => (sequence(), state()).prop_map(|(seq, st)| raw_bad_crc(seq, st)),
        1 => any::<[u8; 32]>(),
    ]
}

fn rollback() -> impl Strategy<Value = RollbackConfig> {
    prop_oneof![
        Just(RollbackConfig::Unknown),
        Just(RollbackConfig::Disabled),
        Just(RollbackConfig::Enabled),
    ]
}

fn context() -> impl Strategy<Value = BootContext> {
    (
        proptest::option::of(any::<u8>()),
        proptest::option::of(any::<bool>()),
        rollback(),
    )
        .prop_map(|(count, factory, rollback)| {
            let mut ctx = BootContext::new().with_rollback(rollback);
            if let Some(count) = count {
                ctx = ctx.with_ota_app_count(count);
            }
            if let Some(factory) = factory {
                ctx = ctx.with_factory(factory);
            }
            ctx
        })
}

/// The sequence of a raw entry the bootloader would accept, read from the bytes.
fn accepted_sequence(raw: &[u8; 32]) -> Option<u32> {
    let seq = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let st = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
    let crc = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
    let ok = seq != u32::MAX && st != 3 && st != 4 && crc == ota_select_crc(seq);
    ok.then_some(seq)
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..2 * OTADATA_MIN_LEN),
        ctx in context(),
    ) {
        let _ = SelectEntry::parse(&bytes);
        prop_assert_eq!(parse_otadata(&bytes).is_ok(), bytes.len() >= OTADATA_MIN_LEN);
        if let Ok(report) = inspect(&bytes, &ctx) {
            prop_assert_eq!(report.findings.dropped(), 0);
        }
    }

    #[test]
    fn active_entry_matches_the_model(first in entry(), second in entry()) {
        let expected = match (accepted_sequence(&first), accepted_sequence(&second)) {
            (None, None) => None,
            (Some(_), None) => Some(EntryIndex::First),
            (None, Some(_)) => Some(EntryIndex::Second),
            (Some(a), Some(b)) if b > a => Some(EntryIndex::Second),
            (Some(_), Some(_)) => Some(EntryIndex::First),
        };
        prop_assert_eq!(data(first, second).active_entry(), expected);
    }

    #[test]
    fn assessment_invariants(first in entry(), second in entry(), ctx in context()) {
        let d = data(first, second);
        let report = assess(&d, &ctx);
        prop_assert_eq!(report.findings.dropped(), 0);
        prop_assert_eq!(report.findings.iter().count(), report.findings.len());
        let p = report.prediction;
        if let BootTarget::Ota { entry, sequence, slot } = p.target {
            prop_assert!(d.entry(entry).is_valid());
            prop_assert!(!p.is_marked_aborted(entry));
            prop_assert_eq!(d.entry(entry).sequence(), sequence);
            prop_assert_eq!(slot.is_some(), ctx.ota_app_count().is_some());
            if let (Some(slot), Some(count)) = (slot, ctx.ota_app_count()) {
                prop_assert!(slot < count);
            }
        }
        if ctx.rollback() != RollbackConfig::Enabled {
            prop_assert_eq!(p.pending_marked_aborted, [false, false]);
            prop_assert!(!p.new_marked_pending);
        }
        if ctx.rollback() != RollbackConfig::Unknown {
            prop_assert!(!p.depends_on_rollback);
        }
    }

    #[test]
    fn layouts_never_panic(
        first in entry(),
        second in entry(),
        subtypes in proptest::collection::vec(any::<u8>(), 0..300),
        rollback in rollback(),
    ) {
        let parts: Vec<AppPartition<'_>> = subtypes
            .iter()
            .map(|&subtype| AppPartition::new("app", subtype))
            .collect();
        let layout = AppLayout::from_partitions(&parts);
        let report = assess_with_layout(&data(first, second), &layout, rollback);
        prop_assert_eq!(report.findings.dropped(), 0);
        prop_assert!(layout.contiguous_ota_count() <= layout.ota_app_count());
        let _ = layout.partition_for_target(&report.prediction.target);
    }

    #[test]
    fn slot_matches_wide_arithmetic(seq in sequence(), count in 1u8..=255) {
        // (seq - 1) mod 2^32 computed without wrapping.
        let index = (u64::from(seq) + 0xFFFF_FFFF) % 0x1_0000_0000;
        let expected = index % u64::from(count);
        prop_assert_eq!(slot_for_sequence(seq, count).map(u64::from), Some(expected));
    }
}
