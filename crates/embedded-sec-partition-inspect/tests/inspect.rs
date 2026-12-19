//! Integration tests for `inspect` via the public API. Fixtures are synthetic.

mod common;

use common::{entry, single_factory, table, two_ota, MIB};
use embedded_sec_partition_inspect::{
    inspect, parse_table, Finding, FindingList, InspectPolicy, LabelError, Md5Status, Severity,
    FLAG_ENCRYPTED, FLAG_READONLY,
};

fn run_with(
    slots: &[[u8; 32]],
    md5: bool,
    policy: &InspectPolicy,
    status: Md5Status,
) -> Vec<Finding> {
    let bytes = table(slots, md5);
    let t = parse_table(&bytes).unwrap();
    let mut v = Vec::new();
    let n = inspect(&t, policy, status, |f| v.push(f));
    assert_eq!(n, v.len());
    v
}

fn run(slots: &[[u8; 32]]) -> Vec<Finding> {
    run_with(slots, false, &InspectPolicy::new(), Md5Status::NotPresent)
}

#[test]
fn documented_layouts_are_clean() {
    let policy = InspectPolicy::new().with_flash_size(4 * MIB).with_required_md5(true);
    assert!(run_with(&single_factory(), true, &policy, Md5Status::Match).is_empty());
    assert!(run_with(&two_ota(), true, &policy, Md5Status::Match).is_empty());
}

#[test]
fn overlap() {
    let mut s = single_factory();
    s.push(entry(1, 0x82, 0x10000 + MIB - 0x1000, 0x2000, b"storage", 0));
    assert_eq!(run(&s), vec![Finding::Overlap { first: 2, second: 3 }]);
}

#[test]
fn alignment() {
    let s = vec![
        entry(0, 0x00, 0x11000, MIB, b"factory", 0), // app offset needs 64 KiB alignment
        entry(1, 0x02, 0x200800, 0x1000, b"nvs", 0), // data offset needs 4 KiB alignment
        entry(0, 0x10, 0x300000, 0x1800, b"ota_0", 0), // app size needs 4 KiB alignment
        entry(1, 0x00, 0x9000, 0x2000, b"otadata", 0),
    ];
    assert_eq!(
        run(&s),
        vec![
            Finding::OffsetMisaligned { slot: 0, offset: 0x11000, required: 0x10000 },
            Finding::OffsetMisaligned { slot: 1, offset: 0x200800, required: 0x1000 },
            Finding::AppSizeMisaligned { slot: 2, size: 0x1800 },
        ]
    );
}

#[test]
fn exceeds_flash_and_zero_size() {
    let mut s = single_factory();
    s.push(entry(1, 0x81, 0x3F_F000, 0x2000, b"fat", 0));
    s.push(entry(1, 0x82, 0x20_0000, 0, b"empty", 0));
    let policy = InspectPolicy::new().with_flash_size(4 * MIB);
    assert_eq!(
        run_with(&s, false, &policy, Md5Status::NotPresent),
        vec![
            Finding::ExceedsFlash { slot: 3, end: 0x40_1000, flash_size: 4 * MIB },
            Finding::ZeroSize { slot: 4 },
        ]
    );
}

#[test]
fn end_overflowing_u32_is_reported_not_wrapped() {
    let mut s = single_factory();
    s.push(entry(1, 0x82, 0xFFFF_F000, 0x2000, b"wrap", 0));
    let policy = InspectPolicy::new().with_flash_size(u32::MAX);
    assert_eq!(
        run_with(&s, false, &policy, Md5Status::NotPresent),
        vec![Finding::ExceedsFlash { slot: 3, end: 0x1_0000_1000, flash_size: u32::MAX }]
    );
}

#[test]
fn reserved_region_respects_table_offset() {
    let mut s = single_factory();
    s[0] = entry(1, 2, 0x8000, 0x7000, b"nvs", 0);
    assert_eq!(
        run(&s),
        vec![Finding::OverlapsReservedRegion { slot: 0, offset: 0x8000, reserved_end: 0x9000 }]
    );
    // With the table moved to 0x10000 everything below 0x11000 is reserved.
    let moved = InspectPolicy::new().with_table_offset(0x1_0000);
    let f = run_with(&single_factory(), false, &moved, Md5Status::NotPresent);
    assert_eq!(f.len(), 3);
    assert!(f.iter().all(|x| matches!(x, Finding::OverlapsReservedRegion { .. })));
}

#[test]
fn bootloader_and_table_entries_are_exempt_from_reserved_region() {
    let mut s = vec![
        entry(0x02, 0x00, 0x0, 0x8000, b"bootloader", 0),
        entry(0x03, 0x00, 0x8000, 0x1000, b"part_table", 0),
    ];
    s.extend(single_factory());
    let f = run(&s);
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn labels() {
    let mut s = single_factory();
    s.push(entry(1, 0x82, 0x20_0000, 0x1000, b"nvs", 0)); // duplicate of slot 0
    s.push(entry(1, 0x82, 0x20_1000, 0x1000, b"", 0)); // empty
    s.push(entry(1, 0x82, 0x20_2000, 0x1000, b"0123456789abcdef", 0)); // 16 chars, no NUL
    s.push(entry(1, 0x82, 0x20_3000, 0x1000, b"bad\x01", 0)); // control byte
    assert_eq!(
        run(&s),
        vec![
            Finding::LabelInvalid { slot: 4, error: LabelError::Empty },
            Finding::LabelNotNulTerminated { slot: 5 },
            Finding::LabelInvalid { slot: 6, error: LabelError::NonPrintable },
            Finding::DuplicateLabel { first: 0, second: 3 },
        ]
    );
}

#[test]
fn ota_without_otadata() {
    let s = vec![
        entry(1, 2, 0x9000, 0x6000, b"nvs", 0),
        entry(0, 0x10, 0x10000, MIB, b"ota_0", 0),
        entry(0, 0x11, 0x110000, MIB, b"ota_1", 0),
    ];
    assert_eq!(run(&s), vec![Finding::OtaAppWithoutOtadata { slot: 1 }]);
}

#[test]
fn ota_layout_errors() {
    let mut s = two_ota();
    s.push(entry(1, 0x00, 0x31_0000, 0x1000, b"otadata2", 0)); // second otadata, wrong size
    s.push(entry(0, 0x00, 0x32_0000, 0x1_0000, b"factory2", 0)); // second factory
    s.push(entry(0, 0x10, 0x33_0000, 0x1_0000, b"ota_0b", 0)); // duplicate ota_0
    assert_eq!(
        run(&s),
        vec![
            Finding::OtadataSizeUnexpected { slot: 6, size: 0x1000 },
            Finding::MultipleOtadata { first: 1, second: 6 },
            Finding::MultipleFactory { first: 3, second: 7 },
            Finding::DuplicateOtaSlot { first: 4, second: 8, ota: 0 },
        ]
    );
}

#[test]
fn no_app() {
    let s = vec![entry(1, 2, 0x9000, 0x6000, b"nvs", 0)];
    assert_eq!(run(&s), vec![Finding::NoBootableApp]);
}

#[test]
fn flags() {
    let mut s = single_factory();
    s.push(entry(1, 0x04, 0x20_0000, 0x1000, b"nvs_keys", 0));
    s.push(entry(1, 0x04, 0x20_1000, 0x1000, b"nvs_keys2", FLAG_ENCRYPTED));
    s.push(entry(1, 0x03, 0x20_2000, 0x1000, b"coredump", FLAG_READONLY));
    s.push(entry(1, 0x81, 0x20_3000, 0x1000, b"fat_ro", FLAG_READONLY)); // allowed
    s.push(entry(1, 0x82, 0x20_4000, 0x1000, b"odd_flags", 0x8000_0000));
    let f = run(&s);
    assert_eq!(
        f,
        vec![
            Finding::NvsKeysNotFlaggedEncrypted { slot: 3 },
            Finding::ReadOnlyNotAllowed { slot: 5 },
            Finding::UnknownFlags { slot: 7, bits: 0x8000_0000 },
        ]
    );
    assert_eq!(f[0].severity(), Severity::Info);
}

#[test]
fn readonly_on_app_is_not_allowed() {
    let mut s = single_factory();
    s[2] = entry(0, 0x00, 0x10000, MIB, b"factory", FLAG_READONLY);
    assert_eq!(run(&s), vec![Finding::ReadOnlyNotAllowed { slot: 2 }]);
}

#[test]
fn unknown_codes_and_custom_types() {
    let mut s = single_factory();
    s.push(entry(0x40, 0x07, 0x20_0000, 0x1000, b"custom", 0));
    s.push(entry(0x05, 0x00, 0x20_1000, 0x1000, b"reserved", 0));
    s.push(entry(0x01, 0x99, 0x20_2000, 0x1000, b"odd", 0));
    assert_eq!(
        run(&s),
        vec![
            Finding::UnknownType { slot: 4, raw: 0x05 },
            Finding::UnknownSubtype { slot: 5, raw: 0x99 },
        ]
    );
}

#[test]
fn md5_findings() {
    let s = single_factory();
    let p = InspectPolicy::new();
    assert_eq!(run_with(&s, true, &p, Md5Status::Mismatch), vec![Finding::Md5Mismatch]);
    assert_eq!(run_with(&s, true, &p, Md5Status::NotChecked), vec![Finding::Md5NotChecked]);
    let strict = p.with_required_md5(true);
    assert_eq!(run_with(&s, false, &strict, Md5Status::NotPresent), vec![Finding::Md5Missing]);
}

#[test]
fn md5_padding_and_entries_after_record() {
    let mut s = single_factory();
    let mut rec = common::md5_record(&s.concat());
    rec[5] = 0x00;
    s.push(rec);
    s.push(entry(1, 0x82, 0x20_0000, 0x1000, b"late", 0));
    assert_eq!(
        run_with(&s, false, &InspectPolicy::new(), Md5Status::Match),
        vec![Finding::Md5PaddingInvalid, Finding::EntriesAfterMd5 { count: 1 }]
    );
}

#[test]
fn bounded_collection() {
    let mut s = single_factory();
    // Overlaps the factory app, duplicates the "nvs" label and sets an unknown flag.
    s.push(entry(1, 0x82, 0x10000, 0x1000, b"nvs", 0x10));
    let bytes = table(&s, false);
    let t = parse_table(&bytes).unwrap();
    let mut list = FindingList::<2>::new();
    let n = inspect(&t, &InspectPolicy::new(), t.unchecked_md5_status(), |f| {
        list.push(f);
    });
    assert_eq!(n, 3);
    assert_eq!(list.len(), 2);
    assert_eq!(list.dropped(), 1);
}
