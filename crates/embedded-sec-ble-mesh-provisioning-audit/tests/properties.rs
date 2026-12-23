//! Properties over arbitrary input.

use embedded_sec_ble_mesh_provisioning_audit::{
    assess, parse_pdu, Algorithm, AuthMethod, Direction, Findings, Outcome, Policy, Protection,
    ProvisioningSession, PublicKeyChoice, Summary, UnprovisionedBeacon,
};
use proptest::prelude::*;

fn direction() -> impl Strategy<Value = Direction> {
    prop_oneof![
        Just(Direction::ProvisionerToDevice),
        Just(Direction::DeviceToProvisioner),
    ]
}

/// A PDU of a valid length for its type, or arbitrary octets.
fn pdu() -> impl Strategy<Value = Vec<u8>> {
    let valid = prop::sample::select(vec![
        (0x00_u8, 1_usize),
        (0x01, 11),
        (0x02, 5),
        (0x03, 64),
        (0x04, 0),
        (0x05, 16),
        (0x05, 32),
        (0x06, 16),
        (0x06, 32),
        (0x07, 33),
        (0x08, 0),
        (0x09, 1),
        (0x0A, 6),
        (0x0B, 9),
        (0x0C, 0),
        (0x0D, 4),
    ])
    .prop_flat_map(|(pdu_type, length)| {
        // Few different octets, so that equal values do occur.
        prop::collection::vec(0_u8..6, length).prop_map(move |mut bytes| {
            bytes.insert(0, pdu_type);
            bytes
        })
    });
    prop_oneof![
        4 => valid,
        1 => prop::collection::vec(any::<u8>(), 0..80),
    ]
}

/// What must hold whenever the verdict is one of the two "depends".
fn check_favourable(summary: &Summary) {
    assert_eq!(summary.outcome, Outcome::Completed);
    assert!(summary.missing.is_empty());
    assert!(summary.anomalies.is_empty());
    let start = summary.start.expect("Start is needed for a verdict");
    match summary.protection() {
        Protection::DependsOnKeySource => {
            assert_eq!(start.public_key, PublicKeyChoice::OutOfBand);
        }
        _ => {
            assert_eq!(start.algorithm, Algorithm::HmacSha256);
            assert_ne!(start.method, AuthMethod::NoOob);
        }
    }
}

proptest! {
    #[test]
    fn parsers_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = UnprovisionedBeacon::parse(&bytes);
        let _ = UnprovisionedBeacon::from_service_data(&bytes);
        if let Ok(pdu) = parse_pdu(&bytes) {
            prop_assert_eq!(pdu.pdu_type().raw(), bytes[0]);
        }
    }

    #[test]
    fn sessions_never_panic(
        recording in prop::collection::vec((direction(), pdu(), any::<bool>()), 0..60),
        min_oob_bits in 0_u32..80,
        repeat_threshold in 0_u32..5,
        vouched in any::<bool>(),
    ) {
        let policy = Policy::new()
            .with_min_oob_bits(min_oob_bits)
            .with_repeat_threshold(repeat_threshold)
            .with_static_oob_vouched(vouched);
        let mut session = ProvisioningSession::new();
        for (index, (direction, bytes, close)) in recording.iter().enumerate() {
            let _ = session.feed_bytes(*direction, bytes);
            if *close && index % 8 == 0 {
                session.link_closed();
            }
            let summary = session.summary();
            prop_assert_eq!(summary.pdus as usize, index + 1);
            let mut findings = Findings::<4>::new();
            let result = assess(&summary, &policy, &mut findings);
            prop_assert!(result.emitted >= 1);
            prop_assert_eq!(result.emitted, findings.len() + result.dropped);
            if matches!(
                result.protection,
                Protection::DependsOnOobValue { .. } | Protection::DependsOnKeySource
            ) {
                check_favourable(&summary);
            }
        }
    }

    /// Complete exchanges with arbitrary offer and choice, so that verdicts
    /// other than "unknown" occur.
    #[test]
    fn complete_exchanges(
        offer in prop::array::uniform11(0_u8..12),
        start in prop::array::uniform5(0_u8..6),
    ) {
        use Direction::{DeviceToProvisioner as D, ProvisionerToDevice as P};
        let mut session = ProvisioningSession::new();
        let mut feed = |direction, pdu_type: u8, contents: &[u8]| {
            let bytes = [&[pdu_type][..], contents].concat();
            prop_assert!(session.feed_bytes(direction, &bytes).is_ok());
            Ok(())
        };
        let length = if start[0] == 0 { 16 } else { 32 };
        feed(P, 0x00, &[0])?;
        feed(D, 0x01, &offer)?;
        feed(P, 0x02, &start)?;
        feed(P, 0x03, &[1; 64])?;
        if start[1] == 0 {
            feed(D, 0x03, &[2; 64])?;
        }
        if start[2] == 3 {
            feed(D, 0x04, &[])?;
        }
        for pdu_type in [0x05, 0x06] {
            feed(P, pdu_type, &[1; 32][..length])?;
            feed(D, pdu_type, &[2; 32][..length])?;
        }
        feed(P, 0x07, &[3; 33])?;
        feed(D, 0x08, &[])?;

        let summary = session.summary();
        prop_assert!(summary.anomalies.is_empty());
        prop_assert!(summary.missing.is_empty());
        let in_band = start[1] == 0;
        let usable = start[0] < 2 && start[1] < 2 && start[2] < 4 && (start[2] < 2 || start[4] > 0);
        match summary.protection() {
            Protection::Unknown(_) => prop_assert!(!usable),
            Protection::NotProtected(_) => {
                prop_assert!(usable && in_band && (start[0] == 0 || start[2] == 0));
            }
            Protection::DependsOnKeySource => prop_assert!(usable && !in_band),
            _ => prop_assert!(usable && in_band && start[0] == 1 && start[2] != 0),
        }
    }
}
