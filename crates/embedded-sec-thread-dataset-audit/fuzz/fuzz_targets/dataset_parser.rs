#![no_main]

//! Decodes the input as bytes and as text, and compares the crate with a
//! simple independent reading of the TLV structure.

#[path = "../../src/test_support.rs"]
mod test_support;

use embedded_sec_thread_dataset_audit::{
    audit_dataset, audit_dataset_hex, parse_dataset, parse_dataset_hex, Error, Findings, Policy,
    MAX_DATASET_LEN, MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

/// The TLV types, or `None` if the last TLV is cut off.
fn types(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut types = Vec::new();
    while !rest.is_empty() {
        let (header, len) = match rest {
            [_, 0xFF, high, low, ..] => (4, usize::from(*high) * 256 + usize::from(*low)),
            [_, 0xFF, ..] => return None,
            [_, len, ..] => (2, usize::from(*len)),
            _ => return None,
        };
        types.push(rest[0]);
        rest = rest.get(header + len..)?;
    }
    Some(types)
}

fn check(findings: &Findings<MAX_FINDINGS>) {
    assert_eq!(findings.dropped(), 0);
    assert_eq!(findings.is_empty(), findings.highest_severity().is_none());
    for finding in findings.iter() {
        assert!(finding.to_string().contains("TDA-"));
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check(&audit_dataset_hex(text, &Policy::active()));
    }

    let result = parse_dataset(data);
    let from_text = parse_dataset_hex(&test_support::hex(data));
    assert_eq!(format!("{result:?}"), format!("{from_text:?}"));

    match result {
        Ok(dataset) => {
            let mut types = types(data).expect("accepted a truncated dataset");
            let count = types.len();
            types.sort_unstable();
            types.dedup();
            assert_eq!(types.len(), count, "accepted a duplicate");
            for policy in [Policy::active(), Policy::pending()] {
                check(&audit_dataset(&dataset, &policy));
            }
        }
        Err(Error::Empty) => assert!(data.is_empty()),
        Err(Error::TooLong) => assert!(data.len() > MAX_DATASET_LEN),
        Err(Error::InvalidHexDigit { .. } | Error::OddHexLength) => {
            panic!("a text error for bytes")
        }
        // Another error may come first when the end is cut off as well.
        Err(Error::Truncated { offset }) => {
            assert!(offset < data.len());
            assert!(types(data).is_none());
        }
        Err(_) => {}
    }
});
