//! Structural parsing through the public API, on synthetic pages.

mod common;

use common::*;
use embedded_sec_nvs_inspect::{
    crc32_le, nvs_crc32, parse_partition, EntryRecord, EntryState, Error, FormatVersion, ItemType,
    KeyIssue, Page, PageState, ValueShape, ENTRY_COUNT, PAGE_SIZE,
};

fn records(page: &[u8]) -> Vec<EntryRecord> {
    Page::new(page, 0).unwrap().entries().collect()
}

fn items(page: &[u8]) -> Vec<embedded_sec_nvs_inspect::Item> {
    records(page)
        .into_iter()
        .filter_map(|r| match r {
            EntryRecord::Item(item) => Some(item),
            _ => None,
        })
        .collect()
}

#[test]
fn published_crc_check_value() {
    // CRC-32/ISO-HDLC check value; NVS uses the same engine with seed 0xFFFFFFFF.
    assert_eq!(crc32_le(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(nvs_crc32(b""), 0xFFFF_FFFF);
}

#[test]
fn truncation_at_every_length() {
    let buf = vec![0xFFu8; 2 * PAGE_SIZE + 1];
    for len in 0..=buf.len() {
        let r = parse_partition(&buf[..len]);
        if len == 0 {
            assert_eq!(r.err(), Some(Error::Empty));
        } else if len % PAGE_SIZE == 0 {
            assert_eq!(r.map(|p| p.page_count()).ok(), Some(len / PAGE_SIZE));
        } else {
            assert_eq!(r.err(), Some(Error::NotPageAligned { len }));
        }
    }
}

#[test]
fn erased_partition_has_only_empty_entries() {
    let bytes = concat(&[erased_page(), erased_page()]);
    let p = parse_partition(&bytes).unwrap();
    for page in p.pages() {
        assert!(page.is_erased());
        assert!(!page.holds_items());
        assert_eq!(page.header().state, PageState::Uninitialized);
        assert_eq!(page.entries().count(), ENTRY_COUNT);
    }
}

#[test]
fn header_fields_decode() {
    let page = PageBuilder::new(STATE_FULL, 0x0102_0304, VERSION_1).finish();
    let h = Page::new(&page, 0).unwrap().header();
    assert_eq!(h.state, PageState::Full);
    assert_eq!(h.sequence, 0x0102_0304);
    assert_eq!(h.version, FormatVersion::V1);
    assert!(h.crc_ok());
    assert!(h.reserved_erased);
    // Byte-level check of the documented layout: state LE at 0, seq LE at 4.
    assert_eq!(&page[0..9], &[0xFC, 0xFF, 0xFF, 0xFF, 0x04, 0x03, 0x02, 0x01, 0xFF]);
}

#[test]
fn header_crc_failure_detected() {
    let mut page = PageBuilder::active().finish();
    page[5] ^= 0x01; // sequence byte inside the CRC range
    let h = Page::new(&page, 0).unwrap().header();
    assert!(!h.crc_ok());
    assert!(!Page::new(&page, 0).unwrap().holds_items());
}

#[test]
fn state_byte_outside_crc_range() {
    // The header CRC covers bytes 4..28 only, so changing the state keeps it valid.
    let mut b = PageBuilder::active();
    b.bytes[0..4].copy_from_slice(&STATE_FULL.to_le_bytes());
    let h = Page::new(&b.bytes, 0).unwrap().header();
    assert!(h.crc_ok());
    assert_eq!(h.state, PageState::Full);
}

#[test]
fn bitmap_written_by_builder() {
    let mut b = PageBuilder::active();
    b.primitive(1, T_U8, "a", &[1]);
    b.primitive(1, T_U8, "b", &[2]);
    let page = b.finish();
    // Hand derivation: entries 0 and 1 written (0b10), entries 2 and 3 empty (0b11):
    // byte 32 = 0b11_11_10_10 = 0xFA.
    assert_eq!(page[32], 0xFA);
    let pg = Page::new(&page, 0).unwrap();
    assert_eq!(pg.entry_state(0), Some(EntryState::Written));
    assert_eq!(pg.entry_state(2), Some(EntryState::Empty));
}

#[test]
fn clean_fixture_items() {
    let bytes = clean_partition();
    let p = parse_partition(&bytes).unwrap();
    let page0 = p.page(0).unwrap();
    assert!(page0.holds_items());
    let its = items(&page0_bytes(&bytes));
    assert_eq!(its.len(), 5);

    let ns = &its[0];
    assert_eq!(ns.namespace(), 0);
    assert_eq!(ns.item_type(), ItemType::U8);
    assert_eq!(ns.key().as_str(), Some("app"));
    assert_eq!(ns.namespace_definition(), Some(1));

    let counter = &its[1];
    assert_eq!(counter.item_type(), ItemType::U32);
    assert_eq!(counter.shape(), ValueShape::Primitive { width: 4 });
    assert_eq!(counter.namespace_definition(), None);
    assert!(counter.is_consistent());

    let label = &its[2];
    assert_eq!(label.location().entry, 2);
    assert_eq!(label.span(), 2);
    assert_eq!(label.shape(), ValueShape::Variable { size: 10, data_crc_ok: Some(true) });

    let index = &its[3];
    assert_eq!(index.location().entry, 4);
    assert_eq!(
        index.shape(),
        ValueShape::BlobIndex { total_size: 40, chunk_count: 1, chunk_start: 0 }
    );

    let chunk = &its[4];
    assert_eq!(chunk.location().entry, 5);
    assert_eq!(chunk.item_type(), ItemType::BlobData);
    assert_eq!(chunk.chunk_index(), 0);
    assert_eq!(chunk.span(), 3);
    assert_eq!(chunk.shape(), ValueShape::Variable { size: 40, data_crc_ok: Some(true) });

    // Entries 8..126 are empty: 5 items + 118 empty records.
    assert_eq!(records(&page0_bytes(&bytes)).len(), 5 + (ENTRY_COUNT - 8));
}

fn page0_bytes(partition: &[u8]) -> Vec<u8> {
    partition[..PAGE_SIZE].to_vec()
}

#[test]
fn every_primitive_width() {
    let mut b = PageBuilder::active();
    b.primitive(1, T_U8, "u8", &[1]);
    b.primitive(1, T_I8, "i8", &[1]);
    b.primitive(1, T_U16, "u16", &[1, 0]);
    b.primitive(1, T_I32, "i32", &[1, 0, 0, 0]);
    b.primitive(1, T_U64, "u64", &[1, 0, 0, 0, 0, 0, 0, 0]);
    b.primitive(1, 0x24, "f32", &[0, 0, 0x80, 0x3F]);
    b.primitive(1, 0x28, "f64", &[0; 8]);
    let widths: Vec<_> = items(&b.finish()).iter().map(|i| i.shape()).collect();
    let expected: Vec<_> = [1u8, 1, 2, 4, 8, 4, 8]
        .iter()
        .map(|&width| ValueShape::Primitive { width })
        .collect();
    assert_eq!(widths, expected);
}

#[test]
fn entry_crc_failure_is_unverified_and_exposes_nothing() {
    let mut b = PageBuilder::active();
    b.primitive(1, T_U32, "k", &[1, 2, 3, 4]);
    b.entry_mut(0)[26] ^= 0xFF; // flip a data byte covered by the CRC
    let recs = records(&b.finish());
    assert!(matches!(recs[0], EntryRecord::Unverified { location } if location.entry == 0));
}

#[test]
fn bitmap_states_are_reported() {
    let mut b = PageBuilder::active();
    b.primitive(1, T_U8, "w", &[1]);
    b.primitive(1, T_U8, "e", &[1]);
    b.set_state(1, BITS_ERASED);
    b.set_state(2, BITS_ILLEGAL);
    let recs = records(&b.finish());
    assert!(matches!(recs[0], EntryRecord::Item(_)));
    assert!(matches!(recs[1], EntryRecord::Erased { .. }));
    assert!(matches!(recs[2], EntryRecord::Illegal { .. }));
    assert!(matches!(recs[3], EntryRecord::Empty { .. }));
    assert_eq!(recs.len(), ENTRY_COUNT);
}

#[test]
fn legacy_blob_and_string_spans() {
    let mut b = PageBuilder::new(STATE_FULL, 3, VERSION_1);
    // 33 bytes -> span ceil(33/32) + 1 = 3; 0 bytes -> span 1.
    b.variable(1, T_BLOB_V1, 0xFF, "old", &[0xAA; 33]);
    b.variable(1, T_STR, 0xFF, "empty", &[]);
    let its = items(&b.finish());
    assert_eq!(its.len(), 2);
    assert_eq!(its[0].span(), 3);
    assert_eq!(its[0].item_type(), ItemType::BlobV1);
    assert_eq!(its[1].location().entry, 3);
    assert_eq!(its[1].span(), 1);
    assert_eq!(its[1].shape(), ValueShape::Variable { size: 0, data_crc_ok: Some(true) });
}

#[test]
fn max_size_string_fills_page() {
    // 4000 bytes at entry 0: span 126 covers the whole page.
    let mut b = PageBuilder::active();
    b.variable(1, T_STR, 0xFF, "big", &vec![0x41; 4000]);
    let recs = records(&b.finish());
    assert_eq!(recs.len(), 1);
    match recs[0] {
        EntryRecord::Item(item) => {
            assert!(item.is_consistent());
            assert_eq!(item.span(), 126);
        }
        other => panic!("unexpected record {other:?}"),
    }
}

#[test]
fn data_crc_mismatch_detected() {
    let mut b = PageBuilder::active();
    b.variable(1, T_STR, 0xFF, "s", b"abc\0");
    b.entry_mut(1)[0] = b'x'; // payload byte, outside the header CRC
    let its = items(&b.finish());
    assert_eq!(its[0].shape(), ValueShape::Variable { size: 4, data_crc_ok: Some(false) });
}

#[test]
fn span_not_written_reports_each_claimed_entry() {
    let mut b = PageBuilder::active();
    b.variable(1, T_STR, 0xFF, "s", b"abc\0"); // entries 0..=1
    b.set_state(1, BITS_EMPTY);
    b.primitive(1, T_U8, "after", &[1]); // entry 2
    let recs = records(&b.finish());
    match recs[0] {
        EntryRecord::Item(item) => {
            assert_eq!(item.issue(), Some(embedded_sec_nvs_inspect::HeaderIssue::SpanNotWritten));
            assert_eq!(item.shape(), ValueShape::Variable { size: 4, data_crc_ok: None });
        }
        other => panic!("unexpected record {other:?}"),
    }
    assert!(matches!(recs[1], EntryRecord::Empty { location } if location.entry == 1));
    assert!(matches!(recs[2], EntryRecord::Item(item) if item.location().entry == 2));
}

#[test]
fn key_field_rules() {
    let mut b = PageBuilder::active();
    b.put_header(0, 1, T_U8, 1, 0xFF, b"0123456789abcdef", [1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    b.put_header(1, 1, T_U8, 1, 0xFF, b"", [1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    b.put_header(2, 1, T_U8, 1, 0xFF, b"a\x01", [1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    let its = items(&b.finish());
    assert_eq!(its[0].key_issue(), Some(KeyIssue::NotTerminated));
    assert_eq!(its[0].key().len(), 16);
    assert_eq!(its[1].key_issue(), Some(KeyIssue::Empty));
    assert_eq!(its[2].key_issue(), Some(KeyIssue::NonPrintable));
}

#[test]
fn unknown_version_page_does_not_hold_items() {
    let mut b = PageBuilder::new(STATE_FULL, 0, 0xFD);
    b.primitive(1, T_U8, "k", &[1]);
    let page = b.finish();
    let pg = Page::new(&page, 0).unwrap();
    assert_eq!(pg.header().version, FormatVersion::Unknown(0xFD));
    assert!(!pg.holds_items());
}

#[test]
fn freeing_page_holds_items() {
    let page = PageBuilder::new(STATE_FREEING, 9, VERSION_2).finish();
    assert!(Page::new(&page, 0).unwrap().holds_items());
    let corrupt = PageBuilder::new(STATE_CORRUPT, 9, VERSION_2).finish();
    assert!(!Page::new(&corrupt, 0).unwrap().holds_items());
}

#[test]
fn page_debug_and_partition_debug_hide_bytes() {
    let mut b = PageBuilder::active();
    b.variable(1, T_STR, 0xFF, "s", b"TOPSECRET-SYNTHETIC\0");
    let bytes = b.finish();
    let page = Page::new(&bytes, 0).unwrap();
    let p = parse_partition(&bytes).unwrap();
    for s in [format!("{page:?}"), format!("{p:?}"), format!("{:?}", records(&bytes))] {
        assert!(!s.contains("TOPSECRET"), "{s}");
    }
}

#[test]
fn entries_claimed_by_inconsistent_header_are_withheld() {
    let mut b = PageBuilder::active();
    b.put_header(0, 1, T_STR, 4, 0xFF, b"hdr", var_data(10)); // needs span 2, claims 0..=3
    b.put_raw(1, &secret_entry());
    b.set_state(2, BITS_ERASED);
    b.put_raw(3, &secret_entry());
    b.put_header(4, 1, T_U8, 1, 0xFF, b"after", u8_data(1));
    let page = b.finish();
    let recs = records(&page);
    assert!(matches!(recs[0], EntryRecord::Item(item) if !item.is_consistent()));
    assert!(matches!(recs[1], EntryRecord::Withheld { location } if location.entry == 1));
    assert!(matches!(recs[2], EntryRecord::Erased { location } if location.entry == 2));
    assert!(matches!(recs[3], EntryRecord::Withheld { location } if location.entry == 3));
    assert!(matches!(recs[4], EntryRecord::Item(item) if item.location().entry == 4));
    // Nothing is skipped: every entry of the page has its own record here.
    assert_eq!(recs.len(), ENTRY_COUNT);

    // The iterator's own Debug names neither the bytes nor the end of the withheld run.
    let pg = Page::new(&page, 0).unwrap();
    let mut entries = pg.entries();
    let _ = entries.next();
    let text = format!("{entries:?}");
    assert!(!text.contains("LEAK"), "{text}");
    assert!(!text.contains("withheld"), "{text}");
}
