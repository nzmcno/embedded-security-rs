//! Integration tests over the public API: log behaviour, binary round trips,
//! JSON Lines validity and decoder robustness.

use embedded_sec_audit_records::binary::{self, MAX_FRAME_LEN};
use embedded_sec_audit_records::json::{self, ExportPolicy};
use embedded_sec_audit_records::{
    DecodeError, Error, EventKind, Field, FieldValue, FullPolicy, Ident, Outcome, Record, RecordLog,
    Sensitivity, MAX_FIELDS,
};
use proptest::prelude::*;

fn sensitivity(i: u8) -> Sensitivity {
    match i % 3 {
        0 => Sensitivity::Public,
        1 => Sensitivity::Internal,
        _ => Sensitivity::Sensitive,
    }
}

fn outcome(i: u8) -> Outcome {
    match i % 5 {
        0 => Outcome::Success,
        1 => Outcome::Failure,
        2 => Outcome::Denied,
        3 => Outcome::Error,
        _ => Outcome::Info,
    }
}

prop_compose! {
    fn arb_value()(tag in 0u8..4, n in any::<u64>(), i in any::<i64>(), b in any::<bool>(), t in "\\PC{0,8}") -> FieldValue {
        match tag {
            0 => FieldValue::U64(n),
            1 => FieldValue::I64(i),
            2 => FieldValue::Bool(b),
            // At most 8 chars of at most 4 bytes each = 32 bytes.
            _ => FieldValue::text(&t).unwrap(),
        }
    }
}

prop_compose! {
    fn arb_record()(
        ts in any::<u64>(),
        kind in any::<u16>(),
        oc in any::<u8>(),
        actor in proptest::option::of(("[a-z0-9:-]{1,32}", any::<u8>())),
        subject in proptest::option::of(("\\PC{1,8}", any::<u8>())),
        values in proptest::collection::vec((arb_value(), any::<u8>()), 0..=MAX_FIELDS),
    ) -> Record {
        let mut r = Record::new(ts, EventKind(kind), outcome(oc));
        if let Some((a, s)) = actor {
            r = r.with_actor(Ident::new(&a, sensitivity(s)).unwrap());
        }
        if let Some((a, s)) = subject {
            r = r.with_subject(Ident::new(&a, sensitivity(s)).unwrap());
        }
        for (i, (v, s)) in values.into_iter().enumerate() {
            let key = format!("k{i}");
            r.push_field(Field::new(&key, v, sensitivity(s)).unwrap()).unwrap();
        }
        r
    }
}

#[test]
fn log_export_and_round_trip() {
    let mut log: RecordLog<4> = RecordLog::new(FullPolicy::OverwriteOldest);
    for i in 0..6u64 {
        let r = Record::new(i * 100, EventKind::OPERATION_STARTED, Outcome::Info)
            .with_subject(Ident::new("02:00:00:00:00:01", Sensitivity::Sensitive).unwrap())
            .with_field(Field::new("n", FieldValue::U64(i), Sensitivity::Public).unwrap())
            .unwrap();
        assert_eq!(log.append(r), Ok(i));
    }
    assert_eq!(log.dropped(), 2);

    let mut text = String::new();
    assert_eq!(
        json::write_json_lines(&mut text, log.iter(), &ExportPolicy::default()),
        Ok(4)
    );
    assert!(!text.contains("02:00:00:00:00:01"));
    let seqs: Vec<u64> = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, vec![2, 3, 4, 5]);

    let mut buf = [0u8; 4 * MAX_FRAME_LEN];
    let n = binary::encode_all(log.iter(), &mut buf).unwrap();
    let decoded: Vec<Record> = binary::frames(&buf[..n]).map(Result::unwrap).collect();
    let original: Vec<Record> = log.iter().cloned().collect();
    assert_eq!(decoded, original);
}

#[test]
fn reject_policy_reports_full() {
    let mut log: RecordLog<1> = RecordLog::new(FullPolicy::RejectNew);
    log.append(Record::new(0, EventKind::STARTUP, Outcome::Success))
        .unwrap();
    assert_eq!(
        log.append(Record::new(1, EventKind::STARTUP, Outcome::Success)),
        Err(Error::LogFull)
    );
    assert_eq!(log.dropped(), 1);
}

#[test]
fn decode_rejects_empty_and_short_input() {
    assert_eq!(binary::decode(&[]), Err(DecodeError::Truncated));
    assert_eq!(binary::decode(&[0]), Err(DecodeError::Truncated));
    // body_len 0: version byte missing.
    assert_eq!(binary::decode(&[0, 0]), Err(DecodeError::Truncated));
    // body_len 1 with only the version byte.
    assert_eq!(binary::decode(&[1, 0, 1]), Err(DecodeError::Truncated));
}

#[cfg(feature = "hash-chain")]
#[test]
fn chain_verifies_through_public_api() {
    use embedded_sec_audit_records::chain::{verify_chain, ChainErrorKind, GENESIS};
    let mut log: RecordLog<4> = RecordLog::new(FullPolicy::OverwriteOldest);
    for i in 0..9u64 {
        log.append(Record::new(i, EventKind::INTEGRITY_CHECK, Outcome::Success))
            .unwrap();
    }
    assert_eq!(verify_chain(log.iter(), &log.chain_anchor()), Ok(4));
    let err = verify_chain(log.iter(), &GENESIS).unwrap_err();
    assert_eq!(err.kind, ChainErrorKind::Mismatch);
}

proptest! {
    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = binary::decode(&bytes);
        for item in binary::frames(&bytes) {
            let _ = item;
        }
    }

    #[test]
    fn decoded_frames_re_encode_identically(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok((record, used)) = binary::decode(&bytes) {
            let mut buf = [0u8; MAX_FRAME_LEN];
            let n = binary::encode(&record, &mut buf).unwrap();
            prop_assert_eq!(&buf[..n], &bytes[..used]);
        }
    }

    #[test]
    fn records_round_trip(input in arb_record(), seq in any::<u64>()) {
        // Sequence numbers are normally assigned by a log; use a log resumed
        // at an arbitrary point (avoiding u64::MAX, which is never assigned).
        let start = seq.min(u64::MAX - 1);
        let mut log: RecordLog<1> = RecordLog::resume(FullPolicy::OverwriteOldest, start, [0; 32]);
        log.append(input).unwrap();
        let record = log.oldest().unwrap().clone();
        let mut buf = [0u8; MAX_FRAME_LEN];
        let n = binary::encode(&record, &mut buf).unwrap();
        prop_assert_eq!(n, binary::encoded_len(&record));
        prop_assert!(n <= MAX_FRAME_LEN);
        let (back, used) = binary::decode(&buf[..n]).unwrap();
        prop_assert_eq!(used, n);
        prop_assert_eq!(back, record.clone());

        let mut text = String::new();
        json::write_record(&mut text, &record, &ExportPolicy::INCLUDE_SENSITIVE).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        prop_assert_eq!(v["seq"].as_u64(), Some(record.seq()));
    }
}
