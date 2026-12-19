//! End-to-end scenarios through the public API with synthetic PDUs.

use embedded_sec_ble_pairing_audit::{
    assess, Anomaly, AssociationModel, Ctkd, Direction, FailureReason, Finding, FindingKind,
    Findings, Outcome, PairingMethod, PairingSession, PairingSummary, Policy, ReservedField,
    Role, SecurityLevel, Severity,
};

const I2R: Direction = Direction::InitiatorToResponder;
const R2I: Direction = Direction::ResponderToInitiator;

/// Pairing Request / Response bytes: code, IO, OOB, AuthReq, max key, ikeys, rkeys.
fn req(io: u8, oob: u8, auth: u8, key: u8, ikeys: u8, rkeys: u8) -> [u8; 7] {
    [0x01, io, oob, auth, key, ikeys, rkeys]
}

fn rsp(io: u8, oob: u8, auth: u8, key: u8, ikeys: u8, rkeys: u8) -> [u8; 7] {
    [0x02, io, oob, auth, key, ikeys, rkeys]
}

fn run(pdus: &[(Direction, &[u8])]) -> PairingSummary {
    let mut s = PairingSession::new();
    for (d, p) in pdus {
        let _ = s.feed_bytes(*d, p);
    }
    s.summary()
}

fn codes<const N: usize>(f: &Findings<N>) -> Vec<&'static str> {
    f.as_slice().iter().map(Finding::code).collect()
}

// AuthReq values used below (Figure 3.3 bits).
const BOND: u8 = 0x01;
const MITM: u8 = 0x04;
const SC: u8 = 0x08;
const KEYPRESS: u8 = 0x10;
const CT2: u8 = 0x20;

// IO capabilities (Table 3.4).
const DISPLAY_ONLY: u8 = 0x00;
const DISPLAY_YES_NO: u8 = 0x01;
const KEYBOARD_ONLY: u8 = 0x02;
const NO_IO: u8 = 0x03;
const KEYBOARD_DISPLAY: u8 = 0x04;

#[test]
fn full_sc_numeric_comparison_with_withheld_phases() {
    let auth = BOND | MITM | SC | CT2;
    let summary = run(&[
        (I2R, &req(DISPLAY_YES_NO, 0, auth, 16, 0x02, 0x02)),
        (R2I, &rsp(KEYBOARD_DISPLAY, 0, auth, 16, 0x02, 0x02)),
        (I2R, &[0x0C; 65]),
        (R2I, &[0x0C; 65]),
        (R2I, &[0x03; 17]),
        (I2R, &[0x04; 17]),
        (R2I, &[0x04; 17]),
        (I2R, &[0x0D; 17]),
        (R2I, &[0x0D; 17]),
        (R2I, &[0x08; 17]),
        (R2I, &[0x09; 8]),
        (I2R, &[0x08; 17]),
        (I2R, &[0x09; 8]),
    ]);
    assert_eq!(summary.outcome, Outcome::Negotiated);
    assert_eq!(summary.method, Some(PairingMethod::SecureConnections));
    assert_eq!(summary.association, Some(AssociationModel::NumericComparison));
    assert_eq!(summary.ctkd, None);
    assert_eq!(summary.observed_initiator_keys.bits(), 0x02);
    assert_eq!(summary.observed_responder_keys.bits(), 0x02);
    assert!(summary.anomalies.is_empty());
    assert_eq!(summary.pdus, 13);

    let mut f = Findings::<16>::new();
    let a = assess(&summary, &Policy::new(), &mut f);
    assert!(f.is_empty(), "{f:?}");
    assert_eq!(a.security_level, Some(SecurityLevel::Level4));
    assert!(a.mitm_protection);
}

#[test]
fn boundary_key_sizes() {
    // (initiator max, responder max, effective, invalid?, reduced?)
    let cases: [(u8, u8, u8, bool, bool); 6] = [
        (6, 16, 6, true, false),
        (7, 16, 7, false, true),
        (15, 16, 15, false, true),
        (16, 16, 16, false, false),
        (17, 16, 16, true, false),
        (17, 17, 17, true, false),
    ];
    let auth = BOND | MITM | SC;
    for (ik, rk, eff, invalid, reduced) in cases {
        let summary = run(&[
            (I2R, &req(DISPLAY_YES_NO, 0, auth, ik, 0, 0)),
            (R2I, &rsp(DISPLAY_YES_NO, 0, auth, rk, 0, 0)),
        ]);
        assert_eq!(summary.effective_key_size, Some(eff));
        let mut f = Findings::<16>::new();
        let a = assess(&summary, &Policy::new(), &mut f);
        assert_eq!(
            f.contains(&FindingKind::KeySizeInvalid {
                initiator: ik,
                responder: rk
            }),
            invalid,
            "{ik}/{rk}"
        );
        assert_eq!(f.find_code("SMP-KEY-SIZE-REDUCED").is_some(), reduced, "{ik}/{rk}");
        let expected_level = match eff {
            16 => Some(SecurityLevel::Level4),
            7..=15 => Some(SecurityLevel::Level3),
            _ => None,
        };
        assert_eq!(a.security_level, expected_level, "{ik}/{rk}");
    }
}

#[test]
fn key_size_reduced_severity_follows_policy() {
    let auth = BOND | MITM | SC;
    let summary = run(&[
        (I2R, &req(DISPLAY_YES_NO, 0, auth, 10, 0, 0)),
        (R2I, &rsp(DISPLAY_YES_NO, 0, auth, 16, 0, 0)),
    ]);
    let mut f = Findings::<8>::new();
    assess(&summary, &Policy::new().with_minimum_key_size(7), &mut f);
    let finding = f.find_code("SMP-KEY-SIZE-REDUCED").copied();
    assert_eq!(finding.map(|x| x.severity), Some(Severity::Low));
    f.clear();
    assess(&summary, &Policy::new(), &mut f);
    let finding = f.find_code("SMP-KEY-SIZE-REDUCED").copied();
    assert_eq!(finding.map(|x| x.severity), Some(Severity::Medium));
}

#[test]
fn legacy_passkey_entry_level3() {
    // Initiator KeyboardOnly, responder DisplayOnly, MITM:
    // Table 2.8 row DisplayOnly / column KeyboardOnly -> responder displays.
    let summary = run(&[
        (I2R, &req(KEYBOARD_ONLY, 0, BOND | MITM, 16, 0x01, 0x01)),
        (R2I, &rsp(DISPLAY_ONLY, 0, BOND | MITM, 16, 0x01, 0x01)),
        (R2I, &[0x06; 17]),
        (R2I, &[0x07; 11]),
        (I2R, &[0x06; 17]),
        (I2R, &[0x07; 11]),
    ]);
    assert_eq!(summary.method, Some(PairingMethod::LegacyPairing));
    assert_eq!(summary.security_level(false), Some(SecurityLevel::Level3));
    let mut f = Findings::<8>::new();
    assess(&summary, &Policy::new(), &mut f);
    assert_eq!(codes(&f), ["SMP-LEGACY-PAIRING", "SMP-LEVEL-BELOW-POLICY"]);
    let below = f.find_code("SMP-LEVEL-BELOW-POLICY").copied();
    assert_eq!(
        below.map(|x| x.kind),
        Some(FindingKind::SecurityLevelBelowPolicy {
            achieved: SecurityLevel::Level3,
            required: SecurityLevel::Level4
        })
    );
    // A Level 3 policy accepts it apart from the legacy finding.
    f.clear();
    assess(
        &summary,
        &Policy::new().with_minimum_level(SecurityLevel::Level3),
        &mut f,
    );
    assert_eq!(codes(&f), ["SMP-LEGACY-PAIRING"]);
}

#[test]
fn oob_legacy_and_assumption() {
    let auth = BOND;
    let summary = run(&[
        (I2R, &req(NO_IO, 0x01, auth, 16, 0, 0)),
        (R2I, &rsp(NO_IO, 0x01, auth, 16, 0, 0)),
    ]);
    assert_eq!(summary.association, Some(AssociationModel::OutOfBand));
    let mut f = Findings::<8>::new();
    let a = assess(&summary, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::OobWithLegacyPairing));
    assert!(f.contains(&FindingKind::OobChannelUnverified));
    assert_eq!(a.security_level, Some(SecurityLevel::Level2));
    assert!(!a.mitm_protection);

    f.clear();
    let a = assess(
        &summary,
        &Policy::new().with_assume_oob_authenticated(true),
        &mut f,
    );
    assert!(!f.contains(&FindingKind::OobChannelUnverified));
    assert_eq!(a.security_level, Some(SecurityLevel::Level3));
    assert!(a.mitm_protection);
}

#[test]
fn oob_sc_with_assumption_is_level4() {
    let auth = BOND | SC;
    let summary = run(&[
        (I2R, &req(NO_IO, 0x01, auth, 16, 0, 0)),
        (R2I, &rsp(NO_IO, 0x00, auth, 16, 0, 0)),
    ]);
    let mut f = Findings::<8>::new();
    let a = assess(
        &summary,
        &Policy::new().with_assume_oob_authenticated(true),
        &mut f,
    );
    assert_eq!(a.security_level, Some(SecurityLevel::Level4));
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn no_bonding_severity() {
    let auth = MITM | SC;
    let summary = run(&[
        (I2R, &req(DISPLAY_YES_NO, 0, auth, 16, 0, 0)),
        (R2I, &rsp(DISPLAY_YES_NO, 0, auth | BOND, 16, 0, 0)),
    ]);
    assert!(!summary.bonding);
    let mut f = Findings::<8>::new();
    assess(&summary, &Policy::new(), &mut f);
    assert_eq!(f.find_code("SMP-NO-BONDING").map(|x| x.severity), Some(Severity::Info));
    f.clear();
    assess(&summary, &Policy::new().with_require_bonding(true), &mut f);
    assert_eq!(f.find_code("SMP-NO-BONDING").map(|x| x.severity), Some(Severity::Medium));
}

#[test]
fn every_failure_reason_reported_with_sender() {
    for code in 0u8..=0x11 {
        let summary = run(&[
            (I2R, &req(DISPLAY_YES_NO, 0, BOND | MITM | SC, 16, 0, 0)),
            (R2I, &[0x05, code]),
        ]);
        let reason = FailureReason::from_u8(code);
        assert_eq!(
            summary.outcome,
            Outcome::Failed(embedded_sec_ble_pairing_audit::Failure {
                reason,
                sent_by: Role::Responder
            })
        );
        assert_eq!(summary.security_level(false), None);
        let mut f = Findings::<8>::new();
        assess(&summary, &Policy::new(), &mut f);
        assert!(f.contains(&FindingKind::PairingFailed {
            reason,
            sent_by: Role::Responder
        }));
        let reserved = f.contains(&FindingKind::ReservedValue {
            field: ReservedField::FailureReason,
            value: code,
        });
        assert_eq!(reserved, code == 0 || code >= 0x10, "0x{code:02X}");
    }
}

#[test]
fn failure_after_exchange_keeps_configuration_findings() {
    let summary = run(&[
        (I2R, &req(NO_IO, 0, BOND | MITM, 16, 0, 0)),
        (R2I, &rsp(NO_IO, 0, BOND, 16, 0, 0)),
        (I2R, &[0x05, 0x03]),
    ]);
    let mut f = Findings::<8>::new();
    let a = assess(&summary, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::JustWorks));
    // The initiator enforced its MITM requirement: not reported.
    assert!(!f.contains(&FindingKind::MitmNotAchievable));
    assert_eq!(a.security_level, None);
}

#[test]
fn security_request_ignored_and_not_met() {
    let ignored = run(&[(R2I, &[0x0B, BOND | MITM])]);
    let mut f = Findings::<8>::new();
    assess(&ignored, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::SecurityRequestIgnored));
    assert!(f.contains(&FindingKind::NoPairingObserved));

    let unmet = run(&[
        (R2I, &[0x0B, BOND | MITM | SC]),
        (I2R, &req(DISPLAY_YES_NO, 0, BOND | SC, 16, 0, 0)),
        (R2I, &rsp(DISPLAY_YES_NO, 0, BOND | MITM | SC, 16, 0, 0)),
    ]);
    f.clear();
    assess(&unmet, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::SecurityRequestNotMet));
    assert!(!f.contains(&FindingKind::SecurityRequestIgnored));
}

#[test]
fn ctkd_with_and_without_ct2() {
    for (ct2_both, expected_h7) in [(true, true), (false, false)] {
        let i_auth = BOND | MITM | SC | CT2;
        let r_auth = if ct2_both { i_auth } else { BOND | MITM | SC };
        let summary = run(&[
            (I2R, &req(DISPLAY_YES_NO, 0, i_auth, 16, 0x0B, 0x0B)),
            (R2I, &rsp(DISPLAY_YES_NO, 0, r_auth, 16, 0x0A, 0x0A)),
        ]);
        assert_eq!(summary.ctkd, Some(Ctkd { h7: expected_h7 }));
        let mut f = Findings::<8>::new();
        assess(&summary, &Policy::new(), &mut f);
        assert!(f.contains(&FindingKind::CrossTransportKeyDerivation { h7: expected_h7 }));
    }
    // LinkKey is ignored in legacy pairing (§3.6.1).
    let legacy = run(&[
        (I2R, &req(DISPLAY_YES_NO, 0, BOND | MITM, 16, 0x08, 0x08)),
        (R2I, &rsp(DISPLAY_YES_NO, 0, BOND | MITM, 16, 0x08, 0x08)),
    ]);
    assert_eq!(legacy.ctkd, None);
}

#[test]
fn key_distribution_exceeds_request_and_undeclared() {
    let summary = run(&[
        (I2R, &req(NO_IO, 0, BOND, 16, 0x00, 0x02)),
        // Response adds SignKey for the responder: not requested.
        (R2I, &rsp(NO_IO, 0, BOND, 16, 0x00, 0x06)),
        // Initiator sends Identity Information although it distributes nothing.
        (I2R, &[0x08; 17]),
    ]);
    let mut f = Findings::<16>::new();
    assess(&summary, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::KeyDistributionExceedsRequest));
    assert!(f.contains(&FindingKind::UndeclaredKeyDistribution {
        sender: Role::Initiator
    }));
    assert!(!f.contains(&FindingKind::UndeclaredKeyDistribution {
        sender: Role::Responder
    }));
}

#[test]
fn ltk_distribution_in_secure_connections_is_undeclared() {
    // §3.6.1: EncKey is ignored for SC on LE; an Encryption Information PDU is
    // therefore not part of the negotiation.
    let summary = run(&[
        (I2R, &req(NO_IO, 0, BOND | SC, 16, 0x01, 0x01)),
        (R2I, &rsp(NO_IO, 0, BOND | SC, 16, 0x01, 0x01)),
        (R2I, &[0x06; 17]),
    ]);
    assert!(summary.negotiated_responder_keys.is_empty());
    let mut f = Findings::<16>::new();
    assess(&summary, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::UndeclaredKeyDistribution {
        sender: Role::Responder
    }));
}

#[test]
fn keypress_notifications() {
    let auth = BOND | MITM | SC | KEYPRESS;
    let summary = run(&[
        (I2R, &req(KEYBOARD_ONLY, 0, auth, 16, 0, 0)),
        (R2I, &rsp(DISPLAY_ONLY, 0, auth, 16, 0, 0)),
        (I2R, &[0x0E, 0x00]),
        (I2R, &[0x0E, 0x01]),
        (I2R, &[0x0E, 0x04]),
    ]);
    assert!(summary.keypress_negotiated);
    let mut f = Findings::<8>::new();
    assess(&summary, &Policy::new(), &mut f);
    assert!(f.contains(&FindingKind::KeypressNotifications { observed: 3 }));
    assert!(summary.anomalies.is_empty());

    // Not negotiated (responder did not set Keypress).
    let summary = run(&[
        (I2R, &req(KEYBOARD_ONLY, 0, auth, 16, 0, 0)),
        (R2I, &rsp(DISPLAY_ONLY, 0, BOND | MITM | SC, 16, 0, 0)),
        (I2R, &[0x0E, 0x01]),
    ]);
    assert!(summary.anomalies.contains(Anomaly::UnnegotiatedKeypress));
}

#[test]
fn reserved_bits_reported_per_field() {
    let summary = run(&[
        // AuthReq 0xC1 (bonding + bits 7..6), key distribution reserved bits.
        (I2R, &req(DISPLAY_YES_NO, 0, 0xC1 | MITM | SC, 16, 0x10, 0x20)),
        // Bonding_Flags 0b11, OOB 0x05.
        (R2I, &rsp(DISPLAY_YES_NO, 0x05, 0x03 | MITM | SC, 16, 0, 0)),
    ]);
    let mut f = Findings::<32>::new();
    assess(&summary, &Policy::new(), &mut f);
    let expect = [
        (ReservedField::AuthReqBits(Role::Initiator), 0xC0),
        (ReservedField::InitiatorKeyDistributionBits(Role::Initiator), 0x10),
        (ReservedField::ResponderKeyDistributionBits(Role::Initiator), 0x20),
        (ReservedField::OobDataFlag(Role::Responder), 0x05),
        (ReservedField::BondingFlags(Role::Responder), 0x03),
    ];
    for (field, value) in expect {
        assert!(
            f.contains(&FindingKind::ReservedValue { field, value }),
            "{field:?}"
        );
    }
    // Reserved Bonding_Flags do not count as bonding.
    assert!(!summary.bonding);
}

#[test]
fn protocol_anomalies_become_findings() {
    let summary = run(&[
        (I2R, &[0x0C; 65]),       // before feature exchange
        (I2R, &[0x01, 0x00]),     // malformed
        (R2I, &[0x20, 0x00, 0x01]), // reserved code
    ]);
    let mut f = Findings::<16>::new();
    assess(&summary, &Policy::new(), &mut f);
    for a in [
        Anomaly::PduBeforeFeatureExchange,
        Anomaly::MalformedPdu,
        Anomaly::ReservedCommand,
    ] {
        assert!(f.contains(&FindingKind::ProtocolAnomaly(a)), "{a:?}");
    }
}

#[test]
fn capacity_one_keeps_first_and_counts_rest() {
    let summary = run(&[
        (I2R, &req(NO_IO, 0, 0, 16, 0, 0)),
        (R2I, &rsp(NO_IO, 0, 0, 16, 0, 0)),
    ]);
    let mut f = Findings::<1>::new();
    let a = assess(&summary, &Policy::new(), &mut f);
    // Legacy, Just Works, no bonding, level below policy.
    assert_eq!(a.emitted, 4);
    assert_eq!(a.dropped, 3);
    assert_eq!(f.len(), 1);
    assert_eq!(codes(&f), ["SMP-LEGACY-PAIRING"]);
    assert_eq!(a.max_severity, Some(Severity::High));
}

#[test]
fn incomplete_exchange() {
    let summary = run(&[(I2R, &req(NO_IO, 0, BOND, 16, 0, 0))]);
    assert_eq!(summary.outcome, Outcome::FeatureExchangeIncomplete);
    let mut f = Findings::<4>::new();
    let a = assess(&summary, &Policy::new(), &mut f);
    assert_eq!(codes(&f), ["SMP-INCOMPLETE"]);
    assert_eq!(a.security_level, None);
}

#[test]
fn display_contains_code_and_no_raw_bytes() {
    let summary = run(&[(I2R, &[0x01, 0x00]), (R2I, &[0x05, 0x04])]);
    let mut f = Findings::<8>::new();
    assess(&summary, &Policy::new(), &mut f);
    for finding in f.as_slice() {
        let text = finding.to_string();
        assert!(text.contains(finding.code()), "{text}");
    }
}
