//! Stored bytes: round trip, damage, erased flash and foreign content.

use embedded_sec_auth_throttle::{
    DecodeError, Limits, Now, Recovery, StoredState, Throttle, FORMAT_VERSION, RECORD_LEN,
};

fn sample() -> Throttle<3> {
    let mut throttle: Throttle<3> =
        Throttle::recover(Limits::default(), Recovery::FirstBoot, Now::uptime(0));
    let now = Now::uptime(10).with_trusted_wall_clock(1_700_000_000_123);
    for bucket in [0, 2, 2] {
        throttle.begin(bucket, now).unwrap().confirm_persisted().fail();
    }
    throttle
}

#[test]
fn round_trip_through_storage() {
    let throttle = sample();
    let record = throttle.record();
    let state = StoredState::<3>::decode(record.as_bytes()).unwrap();
    assert_eq!(state.sequence(), 3);
    let restored = Throttle::restore(Limits::default(), state, Now::uptime(0));
    assert_eq!(restored.record(), record);
    let failures = [restored.failures(0), restored.failures(1), restored.failures(2)];
    assert_eq!(failures, [Some(1), Some(0), Some(2)]);
    assert_eq!(restored.total_failures(), 3);
}

#[test]
fn every_change_has_a_new_sequence_number() {
    let mut throttle = sample();
    let pending = throttle.begin(1, Now::uptime(10)).unwrap();
    assert_eq!(pending.record().sequence(), 4);
    let permit = pending.confirm_persisted();
    assert_eq!(throttle.record_success(permit).unwrap().record().sequence(), 5);
    assert_eq!(throttle.administrative_reset().record().sequence(), 6);
    assert_eq!(throttle.record().sequence(), 6);
}

#[test]
fn every_single_byte_change_is_detected() {
    let record = sample().record();
    for index in 0..RECORD_LEN {
        for change in 1..=u8::MAX {
            let mut bytes = *record.as_bytes();
            bytes[index] ^= change;
            // A CRC-32 detects every error burst of up to 32 bits.
            let expected = if index < 4 { DecodeError::BadMagic } else { DecodeError::BadChecksum };
            assert_eq!(StoredState::<3>::decode(&bytes), Err(expected), "byte {index}");
        }
    }
}

#[test]
fn erased_zeroed_and_foreign_content() {
    let decode = |bytes: &[u8]| StoredState::<3>::decode(bytes).unwrap_err();
    assert_eq!(decode(&[0xFF; RECORD_LEN]), DecodeError::Erased);
    assert_eq!(decode(&[0x00; RECORD_LEN]), DecodeError::BadMagic);
    assert_eq!(decode(&[0x55; RECORD_LEN]), DecodeError::BadMagic);
    // Not completely erased.
    let mut almost = [0xFF; RECORD_LEN];
    almost[RECORD_LEN - 1] = 0xFE;
    assert_eq!(decode(&almost), DecodeError::BadMagic);
}

#[test]
fn wrong_lengths() {
    let record = sample().record();
    let mut long = record.as_bytes().to_vec();
    long.push(0);
    for length in 0..RECORD_LEN {
        assert_eq!(StoredState::<3>::decode(&long[..length]), Err(DecodeError::WrongLength));
    }
    assert!(StoredState::<3>::decode(&long[..RECORD_LEN]).is_ok());
    assert_eq!(StoredState::<3>::decode(&long), Err(DecodeError::WrongLength));
    assert_eq!(StoredState::<3>::decode(&[]), Err(DecodeError::WrongLength));
}

#[test]
fn another_number_of_buckets_is_not_reinterpreted() {
    let record = sample().record();
    let mismatch = DecodeError::BucketCountMismatch { stored: 3 };
    assert_eq!(StoredState::<2>::decode(record.as_bytes()), Err(mismatch));
    assert_eq!(StoredState::<4>::decode(record.as_bytes()), Err(mismatch));
}

#[test]
fn format_constants() {
    let record = sample().record();
    assert_eq!(FORMAT_VERSION, 1);
    assert_eq!(record.as_bytes()[..6], [b'E', b'A', b'T', b'H', FORMAT_VERSION, 3]);
}
