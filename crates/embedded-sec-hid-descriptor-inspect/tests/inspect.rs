//! Interpreter behaviour through the public API.

mod fixtures;

use embedded_sec_hid_descriptor_inspect::{
    inspect, items, ApplicationKind, FindingKind, Findings, Item, Limits, ReportKind, Severity,
    Summary, Usage,
};
use fixtures::{BOOT_KEYBOARD, MOUSE, MULTI_REPORT, OPEN_APPLICATION};

type S = Summary<8, 4>;

fn run(descriptor: &[u8]) -> (S, Findings<16>) {
    run_with(descriptor, &Limits::new())
}

fn run_with(descriptor: &[u8], limits: &Limits) -> (S, Findings<16>) {
    let mut findings = Findings::new();
    let summary = inspect(descriptor, limits, &mut findings);
    (summary, findings)
}

/// `OPEN_APPLICATION` + `body` + End Collection.
fn in_application(body: &[u8]) -> std::vec::Vec<u8> {
    let mut v = OPEN_APPLICATION.to_vec();
    v.extend_from_slice(body);
    v.push(0xC0);
    v
}

#[test]
fn boot_keyboard_known_answer() {
    let (s, f) = run(&BOOT_KEYBOARD);
    // Derived by hand from the commented fixture: 8 + 8 + 48 input bits,
    // 5 + 3 output bits, no report IDs, one application collection.
    assert!(s.complete());
    assert_eq!(s.items(), 32);
    assert_eq!(s.main_items(), 7);
    assert_eq!(s.collections(), 1);
    assert_eq!(s.max_depth(), 1);
    assert_eq!(s.applications(), &[Usage::new(0x01, 0x06)]);
    assert_eq!(s.applications()[0].kind(), ApplicationKind::Keyboard);
    assert!(s.has_keyboard());
    assert_eq!(s.report_id_count(), 0);
    let r = s.report(None).unwrap();
    assert_eq!(r.input_bits, 64);
    assert_eq!(r.output_bits, 8);
    assert_eq!(r.feature_bits, 0);
    assert_eq!(r.bytes(ReportKind::Input), 8);
    assert_eq!(r.bytes(ReportKind::Output), 1);
    // Only the informational keyboard finding, at the Collection item.
    assert_eq!(f.len(), 1, "{f:?}");
    let only = f.iter().next().unwrap();
    assert_eq!(only.offset, 4);
    assert_eq!(
        only.kind,
        FindingKind::KeyboardApplication {
            usage: Usage::new(1, 6)
        }
    );
    assert_eq!(f.max_severity(), Some(Severity::Info));
}

#[test]
fn mouse_known_answer() {
    let (s, f) = run(&MOUSE);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(s.applications(), &[Usage::new(0x01, 0x02)]);
    assert!(!s.has_keyboard());
    assert_eq!(s.collections(), 2);
    assert_eq!(s.max_depth(), 2);
    // 3 buttons + 5 padding + 2 x 8 axes.
    assert_eq!(s.report(None).unwrap().input_bits, 24);
}

#[test]
fn multi_report_known_answer() {
    let (s, f) = run(&MULTI_REPORT);
    assert!(s.complete());
    assert_eq!(s.items(), 42);
    assert_eq!(s.main_items(), 10);
    assert_eq!(
        s.applications(),
        &[
            Usage::new(0x01, 0x06),
            Usage::new(0x0C, 0x01),
            Usage::new(0xFF00, 0x01)
        ]
    );
    assert_eq!(s.applications()[1].kind(), ApplicationKind::ConsumerControl);
    assert_eq!(s.applications()[2].kind(), ApplicationKind::VendorDefined);
    assert_eq!(s.report_id_count(), 3);
    assert!(s.uses_report_id(1) && s.uses_report_id(2) && s.uses_report_id(3));
    assert!(!s.uses_report_id(0) && !s.uses_report_id(4));
    assert_eq!(s.reports().len(), 3);
    assert_eq!(s.report(Some(1)).unwrap().input_bits, 56);
    assert_eq!(s.report(Some(2)).unwrap().input_bits, 16);
    let vendor = s.report(Some(3)).unwrap();
    assert_eq!(vendor.feature_bits, 504);
    // 63 data bytes + 1 report ID byte.
    assert_eq!(vendor.bytes(ReportKind::Feature), 64);
    assert!(s.report(None).is_none());
    assert_eq!(s.vendor_page_items(), 1);

    assert!(f
        .iter()
        .any(|x| x.offset == 4 && matches!(x.kind, FindingKind::KeyboardApplication { .. })));
    assert!(f.iter().any(|x| x.offset == 62
        && matches!(x.kind, FindingKind::VendorDefinedUsagePage { page: 0xFF00 })));
    assert_eq!(f.len(), 2, "{f:?}");
    assert_eq!(f.max_severity(), Some(Severity::Review));
}

#[test]
fn tokenizer_offsets_strictly_increase() {
    let mut last: Option<usize> = None;
    let mut n = 0;
    for item in items(&MULTI_REPORT) {
        let item = item.unwrap();
        if let Some(prev) = last {
            assert!(item.offset() > prev);
        }
        last = Some(item.offset());
        assert!(matches!(item, Item::Short(_)));
        n += 1;
    }
    assert_eq!(n, 42);
}

#[test]
fn empty_descriptor() {
    let (s, f) = run(&[]);
    assert!(f.is_empty());
    assert!(s.complete());
    assert_eq!(s.items(), 0);
    assert!(s.applications().is_empty());
    assert!(s.reports().is_empty());
}

#[test]
fn end_collection_without_collection() {
    let (s, f) = run(&[0xC0]);
    assert!(f
        .iter()
        .any(|x| x.offset == 0 && x.kind == FindingKind::EndCollectionWithoutCollection));
    assert_eq!(s.max_depth(), 0);
}

#[test]
fn unclosed_collection_reported_at_end() {
    let (_, f) = run(&OPEN_APPLICATION);
    assert!(f
        .iter()
        .any(|x| x.offset == 6 && x.kind == FindingKind::UnclosedCollections { open: 1 }));
}

#[test]
fn pop_without_push() {
    let (_, f) = run(&[0xB4]);
    assert!(f.any(|k| *k == FindingKind::PopWithoutPush));
}

#[test]
fn push_beyond_stack_capacity() {
    let (_, f) = run(&[0xA4; 9]);
    assert!(f
        .iter()
        .any(|x| x.offset == 8 && x.kind == FindingKind::GlobalStackOverflow { capacity: 8 }));
    assert!(f.any(|k| *k == FindingKind::UnpoppedGlobalState { depth: 8 }));
}

#[test]
fn report_id_zero_and_out_of_range() {
    let (s, f) = run(&[0x85, 0x00]);
    assert!(f.any(|k| *k == FindingKind::ReportIdZero));
    assert!(!s.uses_report_id(0));
    assert_eq!(s.report_id_count(), 0);

    // 0x86: Report ID with 2 data bytes, value 0x0100.
    let (_, f2) = run(&[0x86, 0x00, 0x01]);
    assert!(f2.any(|k| *k == FindingKind::ReportIdOutOfRange { value: 256 }));
}

#[test]
fn reports_with_and_without_id_are_mixed() {
    let d = in_application(&[
        0x75, 0x08, // @6  Report Size (8)
        0x95, 0x01, // @8  Report Count (1)
        0x81, 0x02, // @10 Input → report without ID
        0x85, 0x01, // @12 Report ID (1)
        0x81, 0x02, // @14 Input → report 1
    ]);
    let (s, f) = run(&d);
    assert!(f
        .iter()
        .any(|x| x.offset == 14 && x.kind == FindingKind::ReportIdMixed));
    assert_eq!(s.report(None).unwrap().input_bits, 8);
    assert_eq!(s.report(Some(1)).unwrap().input_bits, 8);
}

#[test]
fn report_size_times_count_overflow() {
    let d = in_application(&[
        0x77, 0xFF, 0xFF, 0xFF, 0xFF, // @6  Report Size (0xFFFFFFFF), 4-byte data
        0x95, 0x02, // @11 Report Count (2)
        0x81, 0x02, // @13 Input
    ]);
    let (s, f) = run(&d);
    assert!(f.iter().any(|x| x.offset == 13
        && x.kind
            == FindingKind::ReportFieldOverflow {
                report_size: u32::MAX,
                report_count: 2
            }));
    assert!(s.reports().is_empty());
}

#[test]
fn report_total_overflow_reported_once() {
    let d = in_application(&[
        0x77, 0x00, 0x00, 0x01, 0x00, // @6  Report Size (0x10000)
        0x96, 0x00, 0x80, // @11 Report Count (0x8000) → 0x8000_0000 bits per item
        0x81, 0x02, // @14 Input: total 0x8000_0000
        0x81, 0x02, // @16 Input: total would be 2^32 → overflow
        0x81, 0x02, // @18 Input: already saturated
    ]);
    let (s, f) = run(&d);
    let overflows = f
        .iter()
        .filter(|x| matches!(x.kind, FindingKind::ReportTotalOverflow { .. }))
        .count();
    assert_eq!(overflows, 1);
    assert!(f.iter().any(|x| x.offset == 16
        && x.kind
            == FindingKind::ReportTotalOverflow {
                report_id: None,
                kind: ReportKind::Input
            }));
    assert_eq!(s.report(None).unwrap().input_bits, u32::MAX);
    // Saturated totals are not additionally reported as large.
    assert!(!f.any(|k| matches!(k, FindingKind::LargeReport { .. })));
}

#[test]
fn large_report_threshold() {
    let d = in_application(&[
        0x75, 0x08, // @6  Report Size (8)
        0x96, 0xD0, 0x07, // @8  Report Count (2000)
        0x81, 0x02, // @11 Input → 16000 bits
    ]);
    let (_, f) = run(&d);
    assert!(f.iter().any(|x| x.offset == d.len()
        && x.kind
            == FindingKind::LargeReport {
                report_id: None,
                kind: ReportKind::Input,
                bits: 16_000
            }));
    // Exactly at the threshold is not "above" it.
    let (_, f2) = run_with(&d, &Limits::new().with_large_report_bits(16_000));
    assert!(!f2.any(|k| matches!(k, FindingKind::LargeReport { .. })));
}

#[test]
fn truncated_item_stops_interpretation() {
    // Usage Page (1), then a 4-byte Usage Page with only 1 data byte.
    let (s, f) = run(&[0x05, 0x01, 0x07, 0x01]);
    assert!(!s.complete());
    assert_eq!(s.items(), 1);
    assert!(f.iter().any(|x| x.offset == 2
        && x.kind
            == FindingKind::Truncated {
                needed: 5,
                available: 2
            }));
    assert_eq!(f.max_severity(), Some(Severity::Error));
}

#[test]
fn truncation_suppresses_end_of_descriptor_findings() {
    let mut d = OPEN_APPLICATION.to_vec();
    d.push(0x26); // Logical Maximum with 2 data bytes, none present
    let (s, f) = run(&d);
    assert!(!s.complete());
    assert!(!f.any(|k| matches!(k, FindingKind::UnclosedCollections { .. })));
}

#[test]
fn long_items_are_skipped_or_truncated() {
    let (s, f) = run(&[0xFE, 0x02, 0x10, 0xAA, 0xBB]);
    assert!(s.complete());
    assert_eq!(s.items(), 1);
    assert!(f.any(|k| *k == FindingKind::LongItem { tag: 0x10, size: 2 }));

    let (s2, f2) = run(&[0xFE, 0x05, 0x10, 0xAA]);
    assert!(!s2.complete());
    assert!(f2.any(|k| *k
        == FindingKind::Truncated {
            needed: 8,
            available: 4
        }));
}

#[test]
fn reserved_types_and_tags() {
    let (_, f) = run(&[0xD0, 0xC4, 0x68, 0x0C]);
    assert!(f.any(|k| *k == FindingKind::ReservedTag { prefix: 0xD0 }));
    assert!(f.any(|k| *k == FindingKind::ReservedTag { prefix: 0xC4 }));
    assert!(f.any(|k| *k == FindingKind::ReservedTag { prefix: 0x68 }));
    assert!(f.any(|k| *k == FindingKind::ReservedItemType { prefix: 0x0C }));
}

#[test]
fn collection_depth_limit_reported_once() {
    // Four nested Physical collections with a limit of 2: the third one (at
    // offset 4) is the first to exceed it.
    let d = [0xA1, 0x00, 0xA1, 0x00, 0xA1, 0x00, 0xA1, 0x00, 0xC0, 0xC0, 0xC0, 0xC0];
    let (s, f) = run_with(&d, &Limits::new().with_max_collection_depth(2));
    assert_eq!(s.max_depth(), 4);
    let hits: std::vec::Vec<_> = f
        .iter()
        .filter(|x| matches!(x.kind, FindingKind::CollectionDepthExceeded { limit: 2 }))
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].offset, 4);
}

#[test]
fn report_table_capacity_exhaustion() {
    let d = in_application(&[
        0x75, 0x08, 0x95, 0x01, // Report Size 8, Report Count 1
        0x85, 0x01, 0x81, 0x02, // Report ID 1, Input
        0x85, 0x02, 0x81, 0x02, // Report ID 2, Input → table (capacity 1) full
    ]);
    let mut findings: Findings<8> = Findings::new();
    let s: Summary<1, 1> = inspect(&d, &Limits::new(), &mut findings);
    assert!(s.reports_dropped());
    assert_eq!(s.reports().len(), 1);
    assert_eq!(s.report_id_count(), 2);
    assert!(findings.any(|k| *k == FindingKind::ReportTableFull { capacity: 1 }));
}

#[test]
fn application_table_capacity_exhaustion() {
    let one = [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xC0];
    let mut d = one.to_vec();
    d.extend_from_slice(&one);
    let mut findings: Findings<8> = Findings::new();
    let s: Summary<1, 1> = inspect(&d, &Limits::new(), &mut findings);
    assert_eq!(s.applications().len(), 1);
    assert_eq!(s.applications_dropped(), 1);
    assert!(findings.any(|k| *k == FindingKind::ApplicationTableFull { capacity: 1 }));
}

#[test]
fn zero_capacity_summary_never_panics() {
    let mut findings: Findings<0> = Findings::new();
    let s: Summary<0, 0> = inspect(&MULTI_REPORT, &Limits::new(), &mut findings);
    assert!(s.applications().is_empty());
    assert!(s.reports().is_empty());
    assert!(findings.dropped() > 0);
}

#[test]
fn data_item_outside_collection() {
    let (s, f) = run(&[0x75, 0x08, 0x95, 0x01, 0x81, 0x02]);
    assert!(f
        .iter()
        .any(|x| x.offset == 4 && x.kind == FindingKind::MainItemOutsideCollection));
    assert_eq!(s.report(None).unwrap().input_bits, 8);
}

#[test]
fn inverted_logical_range() {
    let d = in_application(&[
        0x15, 0x0A, // Logical Minimum (10)
        0x25, 0x05, // Logical Maximum (5)
        0x75, 0x08, 0x95, 0x01, // Report Size 8, Count 1
        0x81, 0x02, // Input
    ]);
    let (_, f) = run(&d);
    assert!(f.any(|k| *k
        == FindingKind::LogicalRangeInverted {
            minimum: 10,
            maximum: 5
        }));
}

#[test]
fn one_byte_logical_maximum_255_is_unsigned() {
    // Logical Minimum 0, Logical Maximum encoded as 0xFF in one byte.
    let d = in_application(&[0x15, 0x00, 0x25, 0xFF, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02]);
    let (_, f) = run(&d);
    assert!(!f.any(|k| matches!(k, FindingKind::LogicalRangeInverted { .. })));
}

#[test]
fn collection_type_checks() {
    let (_, f) = run(&[0xA1, 0x10, 0xC0]);
    assert!(f.any(|k| *k == FindingKind::ReservedCollectionType { value: 0x10 }));
    // 0x80..=0xFF is vendor-defined, not reserved.
    let (_, f2) = run(&[0xA1, 0x80, 0xC0]);
    assert!(f2.is_empty(), "{f2:?}");
    // Application without any usage.
    let (_, f3) = run(&[0xA1, 0x01, 0xC0]);
    assert!(f3.any(|k| *k == FindingKind::ApplicationWithoutUsage));
}

#[test]
fn extended_usage_carries_its_page() {
    let d = [
        0x0B, 0x06, 0x00, 0x01, 0x00, // Usage (page 0x0001, id 0x0006), 4-byte data
        0xA1, 0x01, // Collection (Application)
        0xC0, // End Collection
    ];
    let (s, _) = run(&d);
    assert_eq!(s.applications(), &[Usage::new(1, 6)]);
    assert!(s.has_keyboard());
}

#[test]
fn usage_minimum_names_collection_when_no_usage() {
    let d = [0x05, 0x0C, 0x19, 0x01, 0xA1, 0x01, 0xC0];
    let (s, f) = run(&d);
    assert_eq!(s.applications(), &[Usage::new(0x0C, 0x01)]);
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn usage_page_above_16_bits() {
    let (_, f) = run(&[0x07, 0x00, 0x00, 0x01, 0x00]);
    assert!(f.any(|k| *k == FindingKind::UsagePageOutOfRange { value: 0x0001_0000 }));
}

#[test]
fn nested_keyboard_application_is_flagged_but_not_top_level() {
    let d = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, // Mouse application
        0x09, 0x06, 0xA1, 0x01, // nested Keyboard application
        0xC0, 0xC0,
    ];
    let (s, f) = run(&d);
    assert_eq!(s.applications(), &[Usage::new(1, 2)]);
    assert!(s.has_keyboard());
    assert!(f
        .iter()
        .any(|x| x.offset == 8 && matches!(x.kind, FindingKind::KeyboardApplication { .. })));
}
