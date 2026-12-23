//! Properties over arbitrary input.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_thread_dataset_audit::{
    audit_dataset, audit_dataset_bytes, audit_dataset_hex, parse_dataset, parse_dataset_hex,
    Channel, Error, Findings, Policy, SecretStatus, Timestamp, MAX_DATASET_LEN, MAX_FINDINGS,
};
use proptest::prelude::*;
use test_support::{hex, tlv, Fields, ALL_CHANNELS};

fn check_findings<const N: usize>(findings: &Findings<N>) {
    assert!(findings.len() <= N);
    assert_eq!(findings.is_empty(), findings.highest_severity().is_none());
    assert_eq!(findings.iter().count(), findings.len());
    for finding in findings.iter() {
        assert!(finding.kind.code().starts_with("TDA-"));
        assert!(!finding.to_string().is_empty());
    }
}

fn audit_everything(bytes: &[u8]) {
    for policy in [Policy::active(), Policy::pending()] {
        let all: Findings<MAX_FINDINGS> = audit_dataset_bytes(bytes, &policy);
        check_findings(&all);
        assert_eq!(all.dropped(), 0);
        let few: Findings<2> = audit_dataset_bytes(bytes, &policy);
        check_findings(&few);
        assert_eq!(few.len() + few.dropped(), all.len());
        assert_eq!(few.highest_severity(), all.highest_severity());
    }
}

/// A TLV whose type is often a known one and whose length is often right.
fn some_tlv() -> impl Strategy<Value = Vec<u8>> {
    let known = prop::sample::select(vec![0u8, 1, 2, 3, 4, 5, 7, 12, 14, 51, 52, 53, 74]);
    let tlv_type = prop_oneof![4 => known, 1 => any::<u8>()];
    let len = prop::sample::select(vec![0usize, 1, 2, 3, 4, 6, 8, 16, 17]);
    (tlv_type, len, any::<[u8; 17]>()).prop_map(|(tlv_type, len, value)| {
        tlv(tlv_type, &value[..len])
    })
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        audit_everything(&bytes);
        if bytes.len() > MAX_DATASET_LEN {
            prop_assert_eq!(parse_dataset(&bytes).unwrap_err(), Error::TooLong);
        }
    }

    #[test]
    fn tlv_sequences_never_panic(tlvs in prop::collection::vec(some_tlv(), 0..16)) {
        audit_everything(&tlvs.concat());
    }

    #[test]
    fn arbitrary_text_never_panics(text in any::<String>()) {
        let findings: Findings<MAX_FINDINGS> = audit_dataset_hex(&text, &Policy::active());
        check_findings(&findings);
    }

    #[test]
    fn hexadecimal_and_bytes_agree(tlvs in prop::collection::vec(some_tlv(), 0..16)) {
        let bytes = tlvs.concat();
        let from_bytes = parse_dataset(&bytes);
        let from_text = parse_dataset_hex(&hex(&bytes));
        prop_assert_eq!(format!("{from_bytes:?}"), format!("{from_text:?}"));
    }

    #[test]
    fn values_read_back(
        time in (0..=0xFFFF_FFFF_FFFF_u64, 0..=0x7FFF_u16, any::<bool>()),
        delay in any::<u32>(),
        page in any::<u8>(),
        number in any::<u16>(),
        channels in any::<u32>(),
        pan_id in any::<u16>(),
        extended_pan_id in any::<[u8; 8]>(),
        name in prop::collection::vec(any::<u8>(), 0..=16),
        prefix in any::<[u8; 8]>(),
        policy in (any::<u16>(), prop::collection::vec(any::<u8>(), 1..=4)),
    ) {
        let fields = Fields {
            active_timestamp: Some(time),
            pending_timestamp: Some(time),
            delay_ms: Some(delay),
            channel: Some((page, number)),
            channels: Some(channels),
            pan_id: Some(pan_id),
            extended_pan_id: Some(extended_pan_id),
            name: Some(&name),
            prefix: Some(prefix),
            policy: Some((policy.0, &policy.1)),
            ..Fields::CLEAN
        };
        let dataset = parse_dataset(&fields.encode()).unwrap();

        let (seconds, ticks, authoritative) = time;
        let timestamp = Some(Timestamp { seconds, ticks, authoritative });
        prop_assert_eq!(dataset.active_timestamp(), timestamp);
        prop_assert_eq!(dataset.pending_timestamp(), timestamp);
        prop_assert_eq!(dataset.delay_timer_ms(), Some(delay));
        prop_assert_eq!(dataset.channel(), Some(Channel { page, number }));
        let mask = dataset.channel_mask().unwrap();
        prop_assert_eq!(mask.channels_2_4_ghz(), channels & ALL_CHANNELS);
        prop_assert_eq!(dataset.pan_id(), Some(pan_id));
        prop_assert_eq!(dataset.extended_pan_id(), Some(extended_pan_id));
        let read_name = dataset.network_name().unwrap();
        prop_assert_eq!(read_name.as_bytes(), &name[..]);
        prop_assert_eq!(dataset.mesh_local_prefix(), Some(prefix));
        let security = dataset.security_policy().unwrap();
        prop_assert_eq!(security.rotation_hours(), policy.0);
        prop_assert_eq!(security.raw_flags()[0], policy.1[0]);
        prop_assert_eq!(security.raw_flags()[1], *policy.1.get(1).unwrap_or(&0xF8));
        prop_assert_eq!(dataset.unknown_tlv_count(), 0);
    }

    /// The secrets influence nothing but their status.
    #[test]
    fn output_does_not_depend_on_the_secrets(
        network_key in any::<[u8; 16]>(),
        pskc in any::<[u8; 16]>(),
    ) {
        let bytes = Fields {
            network_key: Some(network_key),
            pskc: Some(pskc),
            ..Fields::CLEAN
        }
        .encode();
        let dataset = parse_dataset(&bytes).unwrap();
        prop_assume!(dataset.network_key() == SecretStatus::Set);
        prop_assume!(dataset.pskc() == SecretStatus::Set);

        let reference = parse_dataset(&Fields::CLEAN.encode()).unwrap();
        prop_assert_eq!(format!("{dataset:?}"), format!("{reference:?}"));
        let findings: Findings<MAX_FINDINGS> = audit_dataset(&dataset, &Policy::active());
        prop_assert!(findings.is_empty());
    }

    #[test]
    fn printed_names_are_harmless(name in prop::collection::vec(any::<u8>(), 0..=16)) {
        let dataset = parse_dataset(&tlv(3, &name)).unwrap();
        let printed = dataset.network_name().unwrap().to_string();
        prop_assert!(!printed.chars().any(char::is_control));
    }
}
