//! Decoding through the public API.

mod common;

use common::*;
use embedded_sec_otadata_inspect::{
    inspect, parse_otadata, BootContext, EntryCondition, EntryIndex, Error, OtaImageState,
    SelectEntry, ENTRY_SIZE, OTADATA_MIN_LEN, SECTOR_SIZE,
};

#[test]
fn partition_length_boundaries() {
    let bytes = vec![0xFF; OTADATA_MIN_LEN + 1];
    for len in [0, 31, 32, 4095, 4096, 4097, 4127, 4128, 8191] {
        let expected = Error::Truncated {
            needed: 8192,
            actual: len,
        };
        assert_eq!(parse_otadata(&bytes[..len]), Err(expected), "len {len}");
        assert_eq!(
            inspect(&bytes[..len], &BootContext::new()),
            Err(expected),
            "len {len}"
        );
    }
    assert!(parse_otadata(&bytes[..8192]).is_ok());
    assert!(parse_otadata(&bytes).is_ok());
}

#[test]
fn entry_length_boundaries() {
    for len in [0, 1, 31] {
        assert_eq!(
            SelectEntry::parse(&SEQ1_VALID[..len]),
            Err(Error::Truncated {
                needed: 32,
                actual: len
            })
        );
    }
    let entry = SelectEntry::parse(&SEQ1_VALID).unwrap();
    assert_eq!(entry.sequence(), 1);
    assert_eq!(entry.state(), OtaImageState::Valid);
    assert_eq!(entry.stored_crc(), 0x4743_989A);
    assert_eq!(entry.seq_label(), &[0xFF; 20]);
}

#[test]
fn literal_fixtures_match_the_builder() {
    assert_eq!(raw_entry(1, 2), SEQ1_VALID);
    assert_eq!(raw_entry(2, 1), SEQ2_PENDING);
    assert_eq!(raw_undefined(0), SEQ0_REST_ERASED);
}

#[test]
fn entries_are_read_from_both_sectors() {
    let bytes = image(SEQ1_VALID, SEQ2_PENDING);
    let parsed = parse_otadata(&bytes).unwrap();
    let first = parsed.entry(EntryIndex::First);
    let second = parsed.entry(EntryIndex::Second);
    assert_eq!((first.sequence(), first.state()), (1, OtaImageState::Valid));
    assert_eq!(
        (second.sequence(), second.state()),
        (2, OtaImageState::PendingVerify)
    );
    assert_eq!(parsed.active_entry(), Some(EntryIndex::Second));
    assert_eq!(parsed.tail_is_erased(EntryIndex::First), Some(true));
}

#[test]
fn bytes_after_the_second_sector_are_ignored() {
    let mut bytes = image(SEQ1_VALID, ERASED);
    let expected = parse_otadata(&bytes).unwrap();
    bytes.extend_from_slice(&[0x00; 64]);
    assert_eq!(parse_otadata(&bytes), Ok(expected));
}

#[test]
fn tail_boundaries() {
    // First and last tail byte of each sector.
    for (at, index) in [
        (ENTRY_SIZE, EntryIndex::First),
        (SECTOR_SIZE - 1, EntryIndex::First),
        (SECTOR_SIZE + ENTRY_SIZE, EntryIndex::Second),
        (OTADATA_MIN_LEN - 1, EntryIndex::Second),
    ] {
        let mut bytes = image(SEQ1_VALID, SEQ2_PENDING);
        bytes[at] = 0x00;
        let parsed = parse_otadata(&bytes).unwrap();
        for (i, _) in parsed.entries() {
            assert_eq!(parsed.tail_is_erased(i), Some(i != index), "byte {at}");
        }
    }
}

#[test]
fn every_state_and_its_condition() {
    let table = [
        (0, OtaImageState::New, EntryCondition::Valid),
        (1, OtaImageState::PendingVerify, EntryCondition::Valid),
        (2, OtaImageState::Valid, EntryCondition::Valid),
        (3, OtaImageState::Invalid, EntryCondition::Rejected),
        (4, OtaImageState::Aborted, EntryCondition::Rejected),
        (5, OtaImageState::Unknown(5), EntryCondition::Valid),
        (0xFFFF_FFFF, OtaImageState::Undefined, EntryCondition::Valid),
    ];
    for (raw, state, condition) in table {
        let entry = SelectEntry::from_bytes(&raw_entry(1, raw));
        assert_eq!(entry.state(), state);
        assert_eq!(entry.condition(), condition, "state {raw}");
        let bad = SelectEntry::from_bytes(&raw_bad_crc(1, raw));
        assert_eq!(bad.condition(), EntryCondition::CrcMismatch);
    }
}

#[test]
fn sequence_edges() {
    let zero = SelectEntry::from_bytes(&SEQ0_REST_ERASED);
    assert_eq!(zero.condition(), EntryCondition::Valid);
    assert!(!zero.is_erased());
    let below_max = SelectEntry::from_bytes(&raw_entry(u32::MAX - 1, 2));
    assert_eq!(below_max.condition(), EntryCondition::Valid);
    // The erased marker is never usable, even with a matching CRC.
    let max = SelectEntry::from_bytes(&raw_entry(u32::MAX, 2));
    assert_eq!(max.condition(), EntryCondition::SequenceErased);
    assert!(!max.is_valid());
}
