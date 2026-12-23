//! Whole exchanges through the public API. All octets are synthetic: withheld
//! values are filled with one constant per side and are not valid keys.

use embedded_sec_ble_mesh_provisioning_audit::{
    assess, Anomaly, Assessment, CapabilityConflict, Comparison, Direction, EntropyEstimate, Error,
    ExchangedValue, FailureReason, Field, FindingKind, Findings, Outcome, Policy, Protection,
    ProvisioningSession, Role, Severity, Step, Summary, UnknownReason, Weakness,
};

const P: Direction = Direction::ProvisionerToDevice;
const D: Direction = Direction::DeviceToProvisioner;

type Recording = Vec<(Direction, Vec<u8>)>;

/// One element, both algorithms, up to 8 alphanumeric characters as output.
const OFFER_OUTPUT: [u8; 11] = [1, 0x00, 0x03, 0, 0, 8, 0x00, 0x10, 0, 0, 0];
/// HMAC, key in band, output OOB, alphanumeric, 8 characters.
const CHOOSE_OUTPUT: [u8; 5] = [1, 0, 2, 4, 8];
/// Up to 8 alphanumeric characters as input.
const OFFER_INPUT: [u8; 11] = [1, 0x00, 0x03, 0, 0, 0, 0, 0, 8, 0x00, 0x08];
/// HMAC, key in band, input OOB, alphanumeric, 8 characters.
const CHOOSE_INPUT: [u8; 5] = [1, 0, 3, 3, 8];

fn filled(pdu_type: u8, length: usize, fill: u8) -> Vec<u8> {
    let mut bytes = vec![fill; length];
    bytes[0] = pdu_type;
    bytes
}

/// A complete exchange that follows the choice in `start`.
fn exchange(offer: [u8; 11], start: [u8; 5]) -> Recording {
    let value_length = if start[0] == 0 { 17 } else { 33 };
    let mut pdus = vec![
        (P, vec![0x00, 0]),
        (D, [&[0x01][..], &offer[..]].concat()),
        (P, [&[0x02][..], &start[..]].concat()),
        (P, filled(0x03, 65, 0xB1)),
    ];
    if start[1] == 0 {
        pdus.push((D, filled(0x03, 65, 0xB2)));
    }
    if start[2] == 3 {
        pdus.push((D, vec![0x04]));
    }
    pdus.extend([
        (P, filled(0x05, value_length, 0xC1)),
        (D, filled(0x05, value_length, 0xC2)),
        (P, filled(0x06, value_length, 0xD1)),
        (D, filled(0x06, value_length, 0xD2)),
        (P, filled(0x07, 34, 0xE1)),
        (D, vec![0x08]),
    ]);
    pdus
}

fn feed(session: &mut ProvisioningSession, recording: &[(Direction, Vec<u8>)]) {
    for (direction, bytes) in recording {
        // Errors show up as anomalies.
        let _ = session.feed_bytes(*direction, bytes);
    }
}

fn check(session: &ProvisioningSession, policy: &Policy) -> (Summary, Assessment, Findings<64>) {
    let summary = session.summary();
    let mut findings = Findings::<64>::new();
    let result = assess(&summary, policy, &mut findings);
    assert_eq!(findings.dropped(), 0);
    assert_eq!(result.emitted, findings.len());
    (summary, result, findings)
}

fn run(recording: &[(Direction, Vec<u8>)]) -> (Summary, Assessment, Findings<64>) {
    let mut session = ProvisioningSession::new();
    feed(&mut session, recording);
    check(&session, &Policy::new())
}

fn codes(findings: &Findings<64>) -> Vec<&'static str> {
    findings.as_slice().iter().map(|f| f.code()).collect()
}

fn severity(findings: &Findings<64>, code: &str) -> Option<Severity> {
    findings.find_code(code).map(|f| f.severity)
}

fn estimate_bits(protection: Protection) -> Option<u32> {
    match protection {
        Protection::DependsOnOobValue { estimate } => estimate.map(EntropyEstimate::whole_bits),
        _ => None,
    }
}

// ----- Verdicts -----

#[test]
fn best_output_value() {
    let recording = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    let (summary, result, findings) = run(&recording);
    assert_eq!(summary.pdus, 11);
    assert_eq!(summary.attempts, 1);
    assert_eq!(summary.outcome, Outcome::Completed);
    assert!(summary.missing.is_empty() && summary.anomalies.is_empty());
    assert_eq!(summary.public_keys, Comparison::Different);
    assert_eq!(summary.confirmations, Comparison::Different);
    assert_eq!(summary.randoms, Comparison::Different);
    assert_eq!(estimate_bits(result.protection), Some(41));
    assert_eq!(
        codes(&findings),
        ["MESH-DEPENDS-ON-OOB-VALUE", "MESH-PUBLIC-KEY-IN-BAND"]
    );
    assert_eq!(result.max_severity, Severity::Low);
}

#[test]
fn oob_public_key_with_static_value() {
    // Key available out of band, static OOB available.
    let offer = [1, 0x00, 0x03, 1, 1, 0, 0, 0, 0, 0, 0];
    let mut session = ProvisioningSession::new();
    feed(&mut session, &exchange(offer, [1, 1, 1, 0, 0]));

    let (summary, result, findings) = check(&session, &Policy::new());
    assert_eq!(summary.public_keys, Comparison::NotCompared);
    assert_eq!(result.protection, Protection::DependsOnKeySource);
    assert_eq!(
        codes(&findings),
        ["MESH-DEPENDS-ON-KEY-SOURCE", "MESH-STATIC-OOB"]
    );
    // Not worse than no OOB authentication, which is Low with such a key.
    assert_eq!(result.max_severity, Severity::Low);

    let vouched = Policy::new().with_static_oob_vouched(true);
    let (_, result, _) = check(&session, &vouched);
    assert_eq!(result.max_severity, Severity::Info);
}

#[test]
fn a_missing_pdu_never_leaves_a_verdict_in_favour() {
    for (offer, start) in [(OFFER_OUTPUT, CHOOSE_OUTPUT), (OFFER_INPUT, CHOOSE_INPUT)] {
        let full = exchange(offer, start);
        for index in 0..full.len() {
            let mut cut = full.clone();
            let (_, removed) = cut.remove(index);
            let expected = match removed[0] {
                0x02 => UnknownReason::NoStart,
                0x08 => UnknownReason::NotCompleted,
                _ => UnknownReason::MissingSteps,
            };
            let (_, result, _) = run(&cut);
            assert_eq!(
                result.protection,
                Protection::Unknown(expected),
                "without PDU {index}"
            );
        }
        // A recording that stops early.
        for length in 0..full.len() {
            let (_, result, _) = run(&full[..length]);
            assert!(matches!(result.protection, Protection::Unknown(_)));
            assert!(result.max_severity >= Severity::Medium);
        }
    }
}

#[test]
fn swapped_or_repeated_pdus_give_unknown() {
    let full = exchange(OFFER_INPUT, CHOOSE_INPUT);
    for index in 1..full.len() {
        let mut swapped = full.clone();
        swapped.swap(index - 1, index);
        let (_, result, _) = run(&swapped);
        assert!(
            matches!(result.protection, Protection::Unknown(_)),
            "swapped {index}: {}",
            result.protection
        );

        let mut repeated = full.clone();
        repeated.insert(index, full[index].clone());
        let (_, result, _) = run(&repeated);
        assert_eq!(
            result.protection,
            Protection::Unknown(UnknownReason::Anomalies),
            "repeated {index}"
        );
    }
}

#[test]
fn no_oob_in_band_is_not_protected_even_if_cut() {
    let full = exchange(OFFER_OUTPUT, [1, 0, 0, 0, 0]);
    for length in 3..=full.len() {
        let (_, result, findings) = run(&full[..length]);
        assert_eq!(
            result.protection,
            Protection::NotProtected(Weakness::NoAuthentication)
        );
        assert!(findings.contains(&FindingKind::NoOobAuthentication {
            device_offers_oob: Some(true)
        }));
        assert_eq!(
            severity(&findings, "MESH-NO-OOB-AUTH"),
            Some(Severity::High)
        );
    }
    // Without Capabilities the offer is unknown, not "none".
    let (_, _, findings) = run(&[(P, vec![0x02, 1, 0, 0, 0, 0])]);
    assert!(findings.contains(&FindingKind::NoOobAuthentication {
        device_offers_oob: None
    }));
    assert!(findings.contains(&FindingKind::PublicKeyInBand {
        device_offers_oob: None
    }));
}

#[test]
fn old_algorithm_in_band_is_not_protected_whatever_the_method() {
    let offer = [1, 0x00, 0x03, 0, 1, 8, 0x00, 0x10, 8, 0x00, 0x08];
    for start in [[0, 0, 1, 0, 0], [0, 0, 2, 4, 8], [0, 0, 3, 3, 8]] {
        let (_, result, findings) = run(&exchange(offer, start));
        assert_eq!(
            result.protection,
            Protection::NotProtected(Weakness::OldAlgorithm)
        );
        assert_eq!(
            severity(&findings, "MESH-OLD-ALGORITHM"),
            Some(Severity::High)
        );
        assert!(findings.contains(&FindingKind::NewAlgorithmNotUsed));
        assert!(!findings.contains(&FindingKind::DeviceLacksNewAlgorithm));
    }
}

#[test]
fn old_device_without_the_new_algorithm() {
    // CMAC only, key available out of band, static OOB.
    let offer = [1, 0x00, 0x01, 1, 1, 0, 0, 0, 0, 0, 0];
    let (_, result, findings) = run(&exchange(offer, [0, 1, 1, 0, 0]));
    assert_eq!(result.protection, Protection::DependsOnKeySource);
    assert!(findings.contains(&FindingKind::DeviceLacksNewAlgorithm));
    assert!(!findings.contains(&FindingKind::NewAlgorithmNotUsed));
    assert_eq!(
        severity(&findings, "MESH-OLD-ALGORITHM"),
        Some(Severity::Medium)
    );
}

// ----- Identical and repeated values -----

#[test]
fn identical_values_of_both_sides() {
    let full = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    // Positions of the device's Public Key, Confirmation and Random.
    for (index, value) in [
        (4, ExchangedValue::PublicKey),
        (6, ExchangedValue::Confirmation),
        (8, ExchangedValue::Random),
    ] {
        let mut reflected = full.clone();
        reflected[index].1 = reflected[index - 1].1.clone();
        let (summary, result, findings) = run(&reflected);
        assert_eq!(
            result.protection,
            Protection::NotProtected(Weakness::IdenticalValues)
        );
        assert!(findings.contains(&FindingKind::IdenticalValues(value)));
        assert!(summary.identical_in_session.iter().eq([value]));
    }
}

#[test]
fn identical_values_of_an_earlier_attempt_stay_visible() {
    let mut first = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    first[6].1 = first[5].1.clone();
    first.truncate(7);
    first.push((D, vec![0x09, 0x02]));
    first.extend(exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
    let (summary, result, findings) = run(&first);
    assert_eq!(summary.confirmations, Comparison::Different);
    assert_eq!(estimate_bits(result.protection), Some(41));
    assert!(findings.contains(&FindingKind::IdenticalValues(ExchangedValue::Confirmation)));
    assert_eq!(result.max_severity, Severity::High);
}

#[test]
fn public_keys_used_again() {
    let once = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    let mut twice = once.clone();
    twice.extend(once);
    let (_, _, findings) = run(&twice);
    assert!(findings.contains(&FindingKind::PublicKeyRepeated(Role::Provisioner)));
    assert!(findings.contains(&FindingKind::PublicKeyRepeated(Role::Device)));

    // New keys in the second attempt, which starts at PDU 11.
    twice[14].1 = filled(0x03, 65, 0xB3);
    twice[15].1 = filled(0x03, 65, 0xB4);
    let (summary, _, findings) = run(&twice);
    assert_eq!(summary.provisioner_key_repeated, Comparison::Different);
    assert_eq!(summary.device_key_repeated, Comparison::Different);
    assert!(findings.find_code("MESH-PUBLIC-KEY-REPEATED").is_none());
}

// ----- Offer and choice -----

#[test]
fn weaker_and_short_values() {
    // Up to 8 characters, numeric or alphanumeric; chosen: 4 digits.
    let offer = [1, 0x00, 0x03, 0, 0, 8, 0x00, 0x18, 0, 0, 0];
    let (_, result, findings) = run(&exchange(offer, [1, 0, 2, 3, 4]));
    assert_eq!(estimate_bits(result.protection), Some(13));
    let bits = findings
        .as_slice()
        .iter()
        .find_map(|finding| match finding.kind {
            FindingKind::WeakerOobValue { chosen, offered } => {
                Some((chosen.whole_bits(), offered.whole_bits()))
            }
            _ => None,
        });
    assert_eq!(bits, Some((13, 41)));
    assert_eq!(
        severity(&findings, "MESH-SHORT-OOB"),
        Some(Severity::Medium)
    );

    // Blinking and digits of the same size have the same whole bits.
    let offer = [1, 0x00, 0x03, 0, 0, 4, 0x00, 0x09, 0, 0, 0];
    let (_, _, findings) = run(&exchange(offer, [1, 0, 2, 0, 4]));
    assert!(findings.find_code("MESH-WEAKER-OOB-VALUE").is_none());
}

#[test]
fn oob_minimum_comes_from_the_policy() {
    let offer = [1, 0x00, 0x03, 0, 0, 6, 0x00, 0x08, 0, 0, 0];
    let mut session = ProvisioningSession::new();
    feed(&mut session, &exchange(offer, [1, 0, 2, 3, 6]));
    // 6 digits: 19 whole bits.
    for (minimum, reported) in [(0, false), (19, false), (20, true), (40, true)] {
        let policy = Policy::new().with_min_oob_bits(minimum);
        let (_, _, findings) = check(&session, &policy);
        assert_eq!(findings.find_code("MESH-SHORT-OOB").is_some(), reported);
    }
}

#[test]
fn undefined_size_has_no_estimate() {
    let offer = [1, 0x00, 0x03, 0, 0, 32, 0x00, 0x10, 0, 0, 0];
    let (_, result, findings) = run(&exchange(offer, [1, 0, 2, 4, 32]));
    assert_eq!(
        result.protection,
        Protection::DependsOnOobValue { estimate: None }
    );
    assert!(findings.contains(&FindingKind::OobStrengthUnknown { size: 32 }));
    for field in [Field::OutputOobSize, Field::AuthenticationSize] {
        assert!(findings.contains(&FindingKind::ReservedValue { field, value: 32 }));
    }
    assert!(result.max_severity >= Severity::Medium);
}

#[test]
fn choices_that_were_not_offered() {
    let output = OFFER_OUTPUT;
    let cmac_only = [1, 0x00, 0x01, 0, 0, 8, 0x00, 0x10, 0, 0, 0];
    let short_digits = [1, 0x00, 0x03, 0, 0, 4, 0x00, 0x08, 4, 0x00, 0x04];
    for (offer, start, field) in [
        (cmac_only, CHOOSE_OUTPUT, Field::Algorithm),
        (output, [1, 1, 2, 4, 8], Field::PublicKey),
        (output, [1, 0, 1, 0, 0], Field::AuthenticationMethod),
        (output, [1, 0, 3, 3, 8], Field::AuthenticationMethod),
        (OFFER_INPUT, CHOOSE_OUTPUT, Field::AuthenticationMethod),
        (short_digits, [1, 0, 2, 4, 4], Field::AuthenticationAction),
        (short_digits, [1, 0, 3, 3, 4], Field::AuthenticationAction),
        (short_digits, [1, 0, 2, 3, 5], Field::AuthenticationSize),
        (short_digits, [1, 0, 3, 2, 5], Field::AuthenticationSize),
    ] {
        let (_, _, findings) = run(&exchange(offer, start));
        let found: Vec<_> = findings
            .as_slice()
            .iter()
            .filter_map(|finding| match finding.kind {
                FindingKind::NotOffered(field) => Some(field),
                _ => None,
            })
            .collect();
        assert_eq!(found, [field], "{start:?}");
    }
}

#[test]
fn a_poor_value_is_not_worse_than_none_with_an_oob_key() {
    // Key available out of band, up to 4 digits as output.
    let offer = [1, 0x00, 0x03, 1, 0, 4, 0x00, 0x08, 0, 0, 0];
    for (start, code) in [
        ([1, 1, 0, 0, 0], "MESH-NO-OOB-AUTH"),
        ([1, 1, 2, 3, 4], "MESH-SHORT-OOB"),
        ([1, 1, 2, 3, 9], "MESH-OOB-STRENGTH-UNKNOWN"),
    ] {
        let (_, result, findings) = run(&exchange(offer, start));
        assert_eq!(result.protection, Protection::DependsOnKeySource);
        assert_eq!(severity(&findings, code), Some(Severity::Low), "{code}");
    }
}

#[test]
fn a_certificate_offers_the_public_key() {
    // Neither key nor static value on offer; Start uses an OOB key.
    let offer = [1, 0x00, 0x03, 0, 0, 0, 0, 0, 0, 0, 0];
    let recording = exchange(offer, [1, 1, 0, 0, 0]);
    let not_offered = FindingKind::NotOffered(Field::PublicKey);
    let (_, _, findings) = run(&recording);
    assert!(findings.contains(&not_offered));

    // Announced by a Records List.
    let mut with_list = vec![(D, vec![0x0D, 0, 0, 0, 0x01])];
    with_list.extend(recording.clone());
    let (_, result, findings) = run(&with_list);
    assert_eq!(result.protection, Protection::DependsOnKeySource);
    assert!(!findings.contains(&not_offered));

    // Announced by bits 7 and 8 of the beacon.
    let mut beacon = [0xA7; 19];
    beacon[0] = 0x00;
    beacon[17..].copy_from_slice(&[0x01, 0x80]);
    let mut session = ProvisioningSession::new();
    session.feed_beacon(&beacon).unwrap();
    feed(&mut session, &recording);
    let (_, _, findings) = check(&session, &Policy::new());
    assert!(!findings.contains(&not_offered));
}

#[test]
fn only_oob_flag() {
    // Flag and static OOB; HMAC only, as section 5.4.1.2 asks.
    let correct = [1, 0x00, 0x02, 0, 3, 0, 0, 0, 0, 0, 0];
    let (_, _, findings) = run(&exchange(correct, [1, 0, 1, 0, 0]));
    assert!(!findings.contains(&FindingKind::OnlyOobViolated));
    assert!(findings.find_code("MESH-CAPABILITIES-CONFLICT").is_none());
    for start in [[1, 0, 0, 0, 0], [0, 0, 1, 0, 0]] {
        let (_, _, findings) = run(&exchange(correct, start));
        assert_eq!(
            severity(&findings, "MESH-ONLY-OOB-VIOLATED"),
            Some(Severity::High)
        );
    }
}

#[test]
fn conflicting_capabilities() {
    for (offer, conflict) in [
        (
            [1, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0],
            CapabilityConflict::NoKnownAlgorithm,
        ),
        (
            [1, 0x00, 0x03, 0, 3, 0, 0, 0, 0, 0, 0],
            CapabilityConflict::OnlyOobWithOldAlgorithm,
        ),
        (
            [1, 0x00, 0x02, 0, 2, 0, 0, 0, 0, 0, 0],
            CapabilityConflict::OnlyOobWithoutMethod,
        ),
        (
            [1, 0x00, 0x02, 0, 0, 4, 0, 0, 0, 0, 0],
            CapabilityConflict::OutputSizeWithoutAction,
        ),
        (
            // Only a reserved input action.
            [1, 0x00, 0x02, 0, 0, 0, 0, 0, 4, 0, 0x10],
            CapabilityConflict::InputSizeWithoutAction,
        ),
    ] {
        let (_, _, findings) = run(&exchange(offer, [1, 0, 1, 0, 0]));
        assert!(
            findings.contains(&FindingKind::CapabilitiesConflict(conflict)),
            "{conflict}"
        );
    }
}

#[test]
fn reserved_and_prohibited_values() {
    let offer = [1, 0x00, 0x03, 0, 1, 8, 0x00, 0x1F, 8, 0x00, 0x0F];
    let with_offer = |index: usize, value: u8| {
        let mut changed = offer;
        changed[index] = value;
        exchange(changed, [1, 0, 1, 0, 0])
    };
    for (recording, field, value) in [
        (with_offer(1, 0x80), Field::Algorithms, 0x8000),
        (with_offer(3, 0x06), Field::PublicKeyType, 0x06),
        (with_offer(4, 0x85), Field::OobType, 0x84),
        (with_offer(5, 9), Field::OutputOobSize, 9),
        (with_offer(7, 0x3F), Field::OutputOobAction, 0x20),
        (with_offer(8, 255), Field::InputOobSize, 255),
        (with_offer(9, 0x01), Field::InputOobAction, 0x0100),
        (exchange(offer, [2, 0, 1, 0, 0]), Field::Algorithm, 2),
        (exchange(offer, [1, 2, 1, 0, 0]), Field::PublicKey, 2),
        (
            exchange(offer, [1, 0, 2, 5, 8]),
            Field::AuthenticationAction,
            5,
        ),
        (
            exchange(offer, [1, 0, 3, 4, 8]),
            Field::AuthenticationAction,
            4,
        ),
        (
            exchange(offer, [1, 0, 3, 3, 9]),
            Field::AuthenticationSize,
            9,
        ),
        (vec![(D, vec![0x09, 0x0A])], Field::ErrorCode, 0x0A),
    ] {
        let (_, _, findings) = run(&recording);
        assert!(
            findings.contains(&FindingKind::ReservedValue { field, value }),
            "{field}"
        );
    }
    for (recording, field, value) in [
        (with_offer(0, 0), Field::Elements, 0),
        (
            exchange(offer, [1, 0, 4, 0, 0]),
            Field::AuthenticationMethod,
            4,
        ),
        (
            exchange(offer, [1, 0, 1, 1, 0]),
            Field::AuthenticationAction,
            1,
        ),
        (
            exchange(offer, [1, 0, 0, 0, 8]),
            Field::AuthenticationSize,
            8,
        ),
        (
            exchange(offer, [1, 0, 2, 4, 0]),
            Field::AuthenticationSize,
            0,
        ),
        (vec![(D, vec![0x09, 0x00])], Field::ErrorCode, 0),
    ] {
        let (_, _, findings) = run(&recording);
        assert!(
            findings.contains(&FindingKind::ProhibitedValue { field, value }),
            "{field}"
        );
    }
}

// ----- Failures and repetition -----

#[test]
fn repeated_confirmation_failures() {
    let mut attempt = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    // Up to the provisioner's Random; then the device refuses.
    attempt.truncate(8);
    attempt.push((D, vec![0x09, 0x04]));

    let mut session = ProvisioningSession::new();
    feed(&mut session, &attempt);
    feed(&mut session, &attempt);
    let (_, _, findings) = check(&session, &Policy::new());
    assert!(findings
        .find_code("MESH-REPEATED-CONFIRMATION-FAILURE")
        .is_none());

    feed(&mut session, &attempt);
    let (summary, result, findings) = check(&session, &Policy::new());
    assert_eq!(
        summary.outcome,
        Outcome::Failed {
            reason: FailureReason::ConfirmationFailed,
            sender: Role::Device
        }
    );
    assert_eq!(summary.failed_attempts, 3);
    assert_eq!(
        result.protection,
        Protection::Unknown(UnknownReason::NotCompleted)
    );
    assert!(findings.contains(&FindingKind::RepeatedConfirmationFailure { count: 3 }));
    assert!(findings.contains(&FindingKind::RepeatedFailure { count: 3 }));
    assert!(findings.contains(&FindingKind::EarlierAttempts {
        count: 2,
        completed: 0
    }));

    let (_, _, findings) = check(&session, &Policy::new().with_repeat_threshold(4));
    assert!(findings.find_code("MESH-REPEATED-FAILURE").is_none());
}

#[test]
fn a_provisioner_that_stops_without_a_pdu() {
    let mut attempt = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    // Up to the device's Random; then the provisioner closes the link.
    attempt.truncate(9);
    let mut session = ProvisioningSession::new();
    for _ in 0..3 {
        feed(&mut session, &attempt);
        session.link_closed();
        assert_eq!(session.summary().outcome, Outcome::LinkClosed);
    }
    let _ = session.feed_bytes(P, &[0x00, 0]);
    let (summary, _, findings) = check(&session, &Policy::new());
    assert_eq!(summary.attempts, 4);
    assert_eq!(summary.abandoned_attempts, 3);
    assert_eq!(summary.stopped_after_device_random, 3);
    assert!(findings.contains(&FindingKind::RepeatedConfirmationFailure { count: 3 }));
}

#[test]
fn an_earlier_completed_attempt_is_mentioned() {
    let mut recording = exchange(OFFER_OUTPUT, [1, 0, 0, 0, 0]);
    recording.extend(exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
    let (_, _, findings) = run(&recording);
    assert!(findings.contains(&FindingKind::EarlierAttempts {
        count: 1,
        completed: 1
    }));
    assert_eq!(
        severity(&findings, "MESH-EARLIER-ATTEMPTS"),
        Some(Severity::Low)
    );
}

#[test]
fn an_earlier_unprotected_attempt_stays_visible() {
    let weak = exchange(OFFER_OUTPUT, [0, 0, 2, 4, 8]);
    let good = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);

    // Completed: the attacker may have the keys.
    let (_, result, findings) = run(&[weak.clone(), good.clone()].concat());
    assert_eq!(estimate_bits(result.protection), Some(41));
    assert!(findings.contains(&FindingKind::EarlierNotProtected {
        count: 1,
        completed: 1
    }));
    assert_eq!(result.max_severity, Severity::High);

    // Stopped after Start.
    let (_, _, findings) = run(&[weak[..3].to_vec(), good.clone()].concat());
    assert!(findings.contains(&FindingKind::EarlierNotProtected {
        count: 1,
        completed: 0
    }));
    assert_eq!(
        severity(&findings, "MESH-EARLIER-NOT-PROTECTED"),
        Some(Severity::Low)
    );

    // The latest attempt has its own verdict and is not counted here.
    let (summary, _, findings) = run(&[good, weak].concat());
    assert_eq!(summary.unprotected_attempts, 0);
    assert!(findings.find_code("MESH-EARLIER-NOT-PROTECTED").is_none());
}

#[test]
fn failed_from_either_side() {
    for (direction, sender) in [(D, Role::Device), (P, Role::Provisioner)] {
        let mut recording = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
        recording.truncate(3);
        recording.push((direction, vec![0x09, 0x07]));
        let (summary, _, findings) = run(&recording);
        assert!(summary.anomalies.is_empty());
        assert!(findings.contains(&FindingKind::Failed {
            reason: FailureReason::UnexpectedError,
            sender
        }));
    }
}

// ----- Anomalies -----

#[test]
fn anomalies_block_a_verdict_in_favour() {
    let full = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT);
    for (index, pdu, anomaly) in [
        (3, (P, vec![0x02, 1]), Anomaly::MalformedPdu),
        (3, (D, vec![0x3F]), Anomaly::UnknownPduType),
        (3, (P, vec![0x08]), Anomaly::WrongDirection),
        (3, (P, vec![0x0C]), Anomaly::RecordDuringAttempt),
        (5, (D, vec![0x04]), Anomaly::UnexpectedInputComplete),
        (11, (D, vec![0x09, 1]), Anomaly::PduAfterEnd),
    ] {
        let mut recording = full.clone();
        recording.insert(index, pdu);
        let (summary, result, findings) = run(&recording);
        assert!(summary.anomalies.iter().eq([anomaly]), "{anomaly}");
        assert_eq!(
            result.protection,
            Protection::Unknown(UnknownReason::Anomalies)
        );
        assert!(findings.contains(&FindingKind::SequenceAnomaly(anomaly)));
    }
}

#[test]
fn device_key_in_band_although_oob_was_chosen() {
    let offer = [1, 0x00, 0x03, 1, 1, 0, 0, 0, 0, 0, 0];
    let mut recording = exchange(offer, [1, 1, 1, 0, 0]);
    recording.insert(4, (D, filled(0x03, 65, 0xB2)));
    let (summary, result, _) = run(&recording);
    assert!(summary
        .anomalies
        .contains(Anomaly::UnexpectedDevicePublicKey));
    assert_eq!(
        result.protection,
        Protection::Unknown(UnknownReason::Anomalies)
    );
}

#[test]
fn value_length_must_fit_the_algorithm() {
    for (start, wrong_length) in [(CHOOSE_OUTPUT, 17), ([0, 0, 2, 4, 8], 33)] {
        for index in 5..=8 {
            let mut recording = exchange(OFFER_OUTPUT, start);
            let pdu_type = recording[index].1[0];
            recording[index].1 = filled(pdu_type, wrong_length, 0xC9);
            let (summary, _, _) = run(&recording);
            assert!(summary.anomalies.contains(Anomaly::ValueLength));
        }
    }
}

#[test]
fn malformed_pdus_before_invite_are_not_charged_to_the_attempt() {
    let mut recording = vec![(D, vec![0x0B, 0])];
    recording.extend(exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
    let (summary, result, findings) = run(&recording);
    assert!(summary.anomalies.is_empty());
    assert_eq!(estimate_bits(result.protection), Some(41));
    assert!(findings.contains(&FindingKind::SequenceAnomaly(Anomaly::MalformedPdu)));
}

#[test]
fn missing_steps_are_named() {
    let mut recording = exchange(OFFER_INPUT, CHOOSE_INPUT);
    // Public Key of the device and Input Complete.
    recording.drain(4..6);
    let (summary, _, findings) = run(&recording);
    assert!(summary
        .missing
        .iter()
        .eq([Step::DevicePublicKey, Step::InputComplete]));
    assert!(findings.contains(&FindingKind::StepMissing(Step::InputComplete)));
}

// ----- Records and beacon -----

#[test]
fn records_before_invite() {
    let mut recording = vec![
        (P, vec![0x0C]),
        (D, vec![0x0D, 0, 0, 0, 0x01]),
        (P, vec![0x0A, 0, 1, 0, 0, 0, 0x40]),
        (D, vec![0x0B, 0, 0, 1, 0, 0, 0, 3, 0xAA, 0xAA, 0xAA]),
    ];
    recording.extend(exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
    let (summary, _, findings) = run(&recording);
    assert_eq!(summary.attempts, 1);
    assert!(summary.session_anomalies.is_empty());
    assert!(summary.certificate_listed);
    assert!(findings.contains(&FindingKind::CertificateNotUsed));
}

#[test]
fn inconsistent_records() {
    for pdu in [
        // Maximum size 0.
        (P, vec![0x0A, 0, 1, 0, 0, 0, 0]),
        // Three octets of a record of two.
        (D, vec![0x0B, 0, 0, 1, 0, 0, 0, 2, 1, 2, 3]),
        // Fragment beyond the end.
        (D, vec![0x0B, 0, 0, 1, 0xFF, 0xFF, 0, 2, 1]),
        // Data with an error status.
        (D, vec![0x0B, 2, 0, 1, 0, 0, 0, 2, 1]),
        // Not present, but with a length.
        (D, vec![0x0B, 1, 0, 1, 0, 0, 0, 2]),
        // Reserved status.
        (D, vec![0x0B, 3, 0, 1, 0, 0, 0, 0]),
        // Reserved extension bits.
        (D, vec![0x0D, 0, 1]),
    ] {
        let mut recording = vec![pdu];
        recording.extend(exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
        let (summary, result, _) = run(&recording);
        assert!(summary
            .session_anomalies
            .iter()
            .eq([Anomaly::InconsistentRecord]));
        assert!(summary.anomalies.is_empty());
        assert_eq!(estimate_bits(result.protection), Some(41));
    }
}

#[test]
fn records_of_the_next_link() {
    let start_only: Recording = exchange(OFFER_OUTPUT, CHOOSE_OUTPUT)[..3].to_vec();
    let mut session = ProvisioningSession::new();
    feed(&mut session, &start_only);
    session.link_closed();
    let _ = session.feed_bytes(P, &[0x0C]);
    assert!(session.summary().session_anomalies.is_empty());

    let mut session = ProvisioningSession::new();
    feed(&mut session, &start_only);
    let _ = session.feed_bytes(P, &[0x0C]);
    assert!(session
        .summary()
        .anomalies
        .contains(Anomaly::RecordDuringAttempt));
}

#[test]
fn beacon_information() {
    let mut beacon = [0xA7; 19];
    beacon[0] = 0x00;
    // Certificate-based provisioning (bit 7) without records (bit 8), and
    // the reserved bits 9 and 10.
    beacon[17..].copy_from_slice(&[0x06, 0x80]);
    let mut session = ProvisioningSession::new();
    session.feed_beacon(&beacon).unwrap();
    feed(&mut session, &exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
    let (_, _, findings) = check(&session, &Policy::new());
    assert!(findings.contains(&FindingKind::BeaconConflict));
    assert!(findings.contains(&FindingKind::CertificateNotUsed));
    assert!(findings.contains(&FindingKind::ReservedValue {
        field: Field::OobInformation,
        value: 0x0600
    }));

    assert_eq!(
        session.feed_beacon(&[0x01; 22]),
        Err(Error::NotUnprovisionedBeacon { beacon_type: 1 })
    );
}

// ----- Output -----

#[test]
fn no_withheld_octet_in_any_output() {
    let mut session = ProvisioningSession::new();
    let mut text = String::new();
    // Stop at every point, so that values wait in the session.
    for (direction, bytes) in exchange(OFFER_INPUT, CHOOSE_INPUT) {
        let pdu = session.feed_bytes(direction, &bytes).unwrap();
        let (summary, result, findings) = check(&session, &Policy::new());
        text += &format!("{session:?} {pdu:?} {summary:?} {result:?} {findings:?} ");
        for finding in findings.as_slice() {
            text += &format!("{finding} ");
        }
    }
    // Fill octets 0xB1 0xB2 0xC1 0xC2 0xD1 0xD2 0xE1 in decimal.
    for octet in ["177", "178", "193", "194", "209", "210", "225"] {
        assert!(!text.contains(octet), "{octet} in the output");
    }
}

#[test]
fn full_buffer_drops_and_counts() {
    let mut session = ProvisioningSession::new();
    feed(&mut session, &exchange(OFFER_OUTPUT, CHOOSE_OUTPUT));
    let mut findings = Findings::<1>::new();
    let result = assess(&session.summary(), &Policy::new(), &mut findings);
    // The verdict comes first; "public key in band" does not fit.
    assert_eq!(findings.len(), 1);
    assert_eq!((result.emitted, result.dropped), (2, 1));
    assert_eq!(findings.dropped(), 1);
    assert_eq!(result.max_severity, Severity::Low);
}
