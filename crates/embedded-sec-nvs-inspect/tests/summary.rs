//! `summarize` on synthetic partitions.

mod common;

use common::*;
use embedded_sec_nvs_inspect::{parse_partition, summarize, ItemType};

#[test]
fn clean_partition_summary() {
    let bytes = clean_partition();
    let p = parse_partition(&bytes).unwrap();
    let s = summarize::<4>(&p, 64);
    assert_eq!(s.item_pages(), 1);
    assert_eq!(s.items(), 5); // includes the namespace-table entry
    assert_eq!(s.overflow(), 0);
    assert_eq!(s.unverified_entries(), 0);
    assert_eq!(s.namespaces().count(), 1);
    let app = s.namespace(1).unwrap();
    assert_eq!(app.name().and_then(|k| k.as_str().map(str::to_owned)).as_deref(), Some("app"));
    let c = app.counts();
    assert_eq!(c.get(ItemType::U32), 1);
    assert_eq!(c.get(ItemType::Str), 1);
    assert_eq!(c.get(ItemType::BlobIndex), 1);
    assert_eq!(c.blob_chunks(), 1);
    assert_eq!(c.total(), 4);
    assert_eq!(c.keys(), 3);
}

#[test]
fn namespace_without_definition_has_no_name() {
    let mut p = PageBuilder::active();
    p.primitive(9, T_U8, "k", &[1]);
    let bytes = concat(&[p.finish(), erased_page()]);
    let s = summarize::<4>(&parse_partition(&bytes).unwrap(), 64);
    let ns = s.namespace(9).unwrap();
    assert!(ns.name().is_none());
    assert_eq!(ns.counts().keys(), 1);
}

#[test]
fn defined_but_unused_namespace_is_listed() {
    let mut p = PageBuilder::active();
    p.namespace("empty", 3);
    let bytes = concat(&[p.finish(), erased_page()]);
    let s = summarize::<4>(&parse_partition(&bytes).unwrap(), 64);
    assert_eq!(s.namespace(3).map(|n| n.counts().total()), Some(0));
}

#[test]
fn capacity_overflow_is_counted() {
    let mut p = PageBuilder::active();
    p.namespace("a", 1); // slot 0
    p.namespace("b", 2); // slot 1
    p.namespace("c", 3); // no slot: overflow 1
    p.primitive(1, T_U8, "x", &[1]); // counted in "a"
    p.primitive(3, T_U8, "y", &[1]); // no slot: overflow 2
    let bytes = concat(&[p.finish(), erased_page()]);
    let s = summarize::<2>(&parse_partition(&bytes).unwrap(), 64);
    assert_eq!(s.namespaces().count(), 2);
    assert_eq!(s.overflow(), 2);
    assert_eq!(s.namespace(1).map(|n| n.counts().keys()), Some(1));
    assert!(s.namespace(3).is_none());
}

#[test]
fn unverified_and_inconsistent_are_not_attributed() {
    let mut p = PageBuilder::active();
    p.namespace("app", 1);
    p.unverifiable(2); // entries 1, 2
    p.put_header(3, 1, 0x99, 1, 0xFF, b"odd", u8_data(0)); // unknown type
    let bytes = concat(&[p.finish(), erased_page()]);
    let s = summarize::<4>(&parse_partition(&bytes).unwrap(), 64);
    assert_eq!(s.unverified_entries(), 2);
    assert_eq!(s.inconsistent_items(), 1);
    assert_eq!(s.items(), 1);
    assert_eq!(s.namespace(1).map(|n| n.counts().total()), Some(0));
}

#[test]
fn page_bound_is_respected() {
    let bytes = clean_partition();
    let s = summarize::<4>(&parse_partition(&bytes).unwrap(), 0);
    assert_eq!(s.item_pages(), 0);
    assert_eq!(s.namespaces().count(), 0);
}

#[test]
fn summary_debug_has_no_values() {
    let mut p = PageBuilder::active();
    p.namespace("app", 1);
    p.variable(1, T_STR, 0xFF, "s", b"TOPSECRET-SYNTHETIC\0");
    let bytes = concat(&[p.finish(), erased_page()]);
    let s = summarize::<4>(&parse_partition(&bytes).unwrap(), 64);
    assert!(!format!("{s:?}").contains("TOPSECRET"));
}

#[test]
fn withheld_entries_are_counted_but_not_attributed() {
    let mut p = PageBuilder::active();
    p.namespace("app", 1);
    p.put_header(1, 1, T_STR, 3, 0xFF, b"hdr", var_data(10)); // claims entries 1..=3
    p.put_raw(2, &secret_entry());
    p.put_raw(3, &secret_entry());
    let bytes = concat(&[p.finish(), erased_page()]);
    let s = summarize::<4>(&parse_partition(&bytes).unwrap(), 64);
    assert_eq!(s.withheld_entries(), 2);
    assert_eq!(s.inconsistent_items(), 1);
    assert_eq!(s.unverified_entries(), 0);
    assert_eq!(s.items(), 1);
    assert_eq!(s.namespaces().count(), 1);
}
