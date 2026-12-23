//! Integration tests for `parse_table` via the public API. Fixtures are synthetic.

mod common;

use common::{entry, md5_record, single_factory, table, two_ota, MIB};
use embedded_sec_partition_inspect::{
    parse_table, AppSubtype, DataSubtype, Error, Md5Status, PartitionType, Subtype,
    MAX_ENTRIES, MAX_TABLE_LEN,
};
use md5::{Digest, Md5};

#[test]
fn single_factory_layout_decodes() {
    let bytes = table(&single_factory(), true);
    let t = parse_table(&bytes).unwrap();
    assert_eq!(t.len(), 3);
    let e: Vec<_> = t.entries().collect();
    assert_eq!(e[0].label.as_str(), Ok("nvs"));
    assert_eq!(e[0].subtype, Subtype::Data(DataSubtype::Nvs));
    assert_eq!((e[0].offset, e[0].size), (0x9000, 0x6000));
    assert_eq!(e[1].subtype, Subtype::Data(DataSubtype::Phy));
    assert_eq!(e[2].ptype, PartitionType::App);
    assert_eq!(e[2].subtype, Subtype::App(AppSubtype::Factory));
    assert_eq!(e[2].size, MIB);
    assert_eq!(t.unchecked_md5_status(), Md5Status::NotChecked);
}

#[test]
fn md5_check_with_external_digest() {
    let bytes = table(&two_ota(), true);
    let t = parse_table(&bytes).unwrap();
    let covered = t.md5_covered_bytes().unwrap();
    assert_eq!(covered.len(), 6 * 32);
    let mut computed = [0u8; 16];
    computed.copy_from_slice(Md5::digest(covered).as_slice());
    assert_eq!(t.check_md5_with(&computed), Md5Status::Match);
    computed[0] ^= 1;
    assert_eq!(t.check_md5_with(&computed), Md5Status::Mismatch);
}

#[test]
fn md5_detects_modified_entry() {
    let entries = single_factory();
    let mut bytes = table(&entries, true);
    bytes[8] ^= 0x01; // flip a size bit of the first entry after the MD5 was computed
    let t = parse_table(&bytes).unwrap();
    let mut computed = [0u8; 16];
    computed.copy_from_slice(Md5::digest(t.md5_covered_bytes().unwrap()).as_slice());
    assert_eq!(t.md5_stored().map(|s| s == &computed), Some(false));
}

#[cfg(feature = "md5")]
#[test]
fn builtin_md5_verification() {
    let bytes = table(&two_ota(), true);
    assert_eq!(parse_table(&bytes).unwrap().verify_md5(), Md5Status::Match);
    let mut bad = bytes.clone();
    bad[4] ^= 0x10;
    assert_eq!(parse_table(&bad).unwrap().verify_md5(), Md5Status::Mismatch);
    let plain = table(&two_ota(), false);
    assert_eq!(parse_table(&plain).unwrap().verify_md5(), Md5Status::NotPresent);
}

#[test]
fn no_md5_record() {
    let bytes = table(&single_factory(), false);
    let t = parse_table(&bytes).unwrap();
    assert_eq!(t.md5_stored(), None);
    assert_eq!(t.md5_covered_bytes(), None);
    assert_eq!(t.check_md5_with(&[0; 16]), Md5Status::NotPresent);
}

#[test]
fn accepts_sector_sized_input_and_ignores_bytes_after_table() {
    let mut bytes = table(&single_factory(), true);
    bytes.resize(0x1000, 0x00); // signature area / rest of the sector
    assert_eq!(parse_table(&bytes).unwrap().len(), 3);
}

#[test]
fn short_input_with_terminator_is_fine() {
    let mut bytes: Vec<u8> = single_factory().concat();
    bytes.extend_from_slice(&[0xFF; 32]);
    assert_eq!(parse_table(&bytes).unwrap().len(), 3);
}

#[test]
fn truncated_and_unterminated() {
    let bytes: Vec<u8> = single_factory().concat();
    assert_eq!(parse_table(&bytes).err(), Some(Error::Truncated));
    assert_eq!(parse_table(&bytes[..bytes.len() - 1]).err(), Some(Error::Truncated));
    let full: Vec<u8> = (0..96).flat_map(|_| entry(1, 2, 0x9000, 0x1000, b"x", 0)).collect();
    assert_eq!(full.len(), MAX_TABLE_LEN);
    assert_eq!(parse_table(&full).err(), Some(Error::MissingTerminator));
}

#[test]
fn invalid_magic_and_duplicate_md5() {
    let mut bytes = table(&single_factory(), false);
    bytes[32] = 0x12;
    bytes[33] = 0x34;
    assert_eq!(
        parse_table(&bytes).err(),
        Some(Error::InvalidMagic { slot: 1, magic: 0x3412 })
    );

    let e = single_factory();
    let rec = md5_record(&e.concat());
    let mut slots = e.clone();
    slots.push(rec);
    slots.push(rec);
    assert_eq!(
        parse_table(&table(&slots, false)).err(),
        Some(Error::DuplicateMd5 { slot: 4 })
    );
}

#[test]
fn max_entries_boundary() {
    let slots: Vec<[u8; 32]> = (0..MAX_ENTRIES)
        .map(|i| entry(1, 0x81, 0x10000 + 0x1000 * u32::try_from(i).unwrap(), 0x1000, b"d", 0))
        .collect();
    let full = table(&slots, false);
    let t = parse_table(&full).unwrap();
    assert_eq!(t.len(), 95);
    // 95 entries plus an MD5 record leave no room for the end marker.
    let mut with_md5 = slots.clone();
    with_md5.push(md5_record(&slots.concat()));
    let bytes: Vec<u8> = with_md5.concat();
    assert_eq!(bytes.len(), MAX_TABLE_LEN);
    assert_eq!(parse_table(&bytes).err(), Some(Error::MissingTerminator));
}

#[test]
fn custom_and_unknown_codes_are_preserved() {
    let bytes = table(
        &[
            entry(0x40, 0x07, 0x20000, 0x1000, b"custom", 0),
            entry(0x05, 0x01, 0x21000, 0x1000, b"reserved", 0),
            entry(0x01, 0x99, 0x22000, 0x1000, b"odd", 0),
        ],
        false,
    );
    let t = parse_table(&bytes).unwrap();
    let e: Vec<_> = t.entries().collect();
    assert_eq!(e[0].ptype, PartitionType::Custom(0x40));
    assert_eq!(e[0].subtype, Subtype::Raw(0x07));
    assert_eq!(e[1].ptype, PartitionType::Unknown(0x05));
    assert_eq!(e[2].subtype, Subtype::Data(DataSubtype::Unknown(0x99)));
}
