//! Table-driven checks of every IO capability pair against Core Vol 3 Part H
//! Table 2.8 ("Mapping of IO capabilities to key generation method"), for
//! LE legacy pairing and LE Secure Connections, both through
//! `map_io_capabilities` and end-to-end through parsed PDUs.
//!
//! Table 2.8 layout: rows = responder IO capability, columns = initiator IO
//! capability. Entries below are transcribed cell by cell; where a cell has
//! separate "For LE Legacy Pairing" / "For LE Secure Connections" entries the
//! two tables differ.

use embedded_sec_ble_pairing_audit::{
    assess, map_io_capabilities, AssociationModel as M, Direction, Findings, FindingKind,
    IoCapability as Io, KeyAuthentication, PairingMethod, PairingSession, PasskeyRoles as P,
    Policy, SecurityLevel,
};

const IO: [Io; 5] = [
    Io::DisplayOnly,
    Io::DisplayYesNo,
    Io::KeyboardOnly,
    Io::NoInputNoOutput,
    Io::KeyboardDisplay,
];

const JW: M = M::JustWorks;
const NC: M = M::NumericComparison;
/// "Passkey Entry: responder displays, initiator inputs".
const RD: M = M::PasskeyEntry(P::ResponderDisplaysInitiatorInputs);
/// "Passkey Entry: initiator displays, responder inputs".
const ID: M = M::PasskeyEntry(P::InitiatorDisplaysResponderInputs);
/// "Passkey Entry: initiator and responder input".
const BI: M = M::PasskeyEntry(P::BothInput);

/// Table 2.8, LE legacy entries. `LEGACY[responder][initiator]`, index order
/// DisplayOnly, DisplayYesNo, KeyboardOnly, NoInputNoOutput, KeyboardDisplay.
const LEGACY: [[M; 5]; 5] = [
    // Responder DisplayOnly.
    [JW, JW, RD, JW, RD],
    // Responder DisplayYesNo: DisplayYesNo column "Just Works (For LE Legacy
    // Pairing)"; KeyboardDisplay column "Passkey Entry (For LE Legacy
    // Pairing): responder displays, initiator inputs".
    [JW, JW, RD, JW, RD],
    // Responder KeyboardOnly.
    [ID, ID, BI, JW, ID],
    // Responder NoInputNoOutput: Just Works in every column.
    [JW, JW, JW, JW, JW],
    // Responder KeyboardDisplay: DisplayYesNo and KeyboardDisplay columns
    // "Passkey Entry (For LE Legacy Pairing): initiator displays, responder
    // inputs".
    [ID, ID, RD, JW, ID],
];

/// Table 2.8, LE Secure Connections entries (same indexing).
const SECURE_CONNECTIONS: [[M; 5]; 5] = [
    // Responder DisplayOnly: no Secure Connections specific entries.
    [JW, JW, RD, JW, RD],
    // Responder DisplayYesNo: "Numeric Comparison (For LE Secure
    // Connections)" in the DisplayYesNo and KeyboardDisplay columns.
    [JW, NC, RD, JW, NC],
    // Responder KeyboardOnly.
    [ID, ID, BI, JW, ID],
    // Responder NoInputNoOutput.
    [JW, JW, JW, JW, JW],
    // Responder KeyboardDisplay: Numeric Comparison in the DisplayYesNo and
    // KeyboardDisplay columns.
    [ID, NC, RD, JW, NC],
];

fn table(method: PairingMethod) -> &'static [[M; 5]; 5] {
    match method {
        PairingMethod::LegacyPairing => &LEGACY,
        PairingMethod::SecureConnections => &SECURE_CONNECTIONS,
    }
}

#[test]
fn table_2_8_direct_mapping_all_25_pairs_both_methods() {
    for method in [PairingMethod::LegacyPairing, PairingMethod::SecureConnections] {
        for (r, row) in table(method).iter().enumerate() {
            for (i, expected) in row.iter().enumerate() {
                let got = map_io_capabilities(method, IO[i], IO[r]);
                assert_eq!(
                    got,
                    Some(*expected),
                    "{method:?}: initiator {:?}, responder {:?}",
                    IO[i],
                    IO[r]
                );
            }
        }
    }
}

/// End to end: both sides request MITM so Table 2.8 applies (§2.3.5.1);
/// no OOB data.
#[test]
fn table_2_8_through_pdus_all_25_pairs_both_methods() {
    for method in [PairingMethod::LegacyPairing, PairingMethod::SecureConnections] {
        // Bonding|MITM = 0x05; + SC = 0x0D.
        let auth = match method {
            PairingMethod::LegacyPairing => 0x05,
            PairingMethod::SecureConnections => 0x0D,
        };
        for (r, row) in table(method).iter().enumerate() {
            for (i, expected) in row.iter().enumerate() {
                let mut s = PairingSession::new();
                let req = [0x01, IO[i].to_u8(), 0x00, auth, 16, 0x00, 0x00];
                let rsp = [0x02, IO[r].to_u8(), 0x00, auth, 16, 0x00, 0x00];
                assert!(s.feed_bytes(Direction::InitiatorToResponder, &req).is_ok());
                assert!(s.feed_bytes(Direction::ResponderToInitiator, &rsp).is_ok());
                let sum = s.summary();
                assert_eq!(sum.method, Some(method));
                assert_eq!(sum.association, Some(*expected), "{method:?} i{i} r{r}");

                // Level per Vol 3 Part C §10.2.1: Just Works -> 2; Passkey
                // Entry / Numeric Comparison -> 3 (legacy) or 4 (SC, 16 octets).
                let level = match (expected, method) {
                    (M::JustWorks, _) => SecurityLevel::Level2,
                    (_, PairingMethod::LegacyPairing) => SecurityLevel::Level3,
                    (_, PairingMethod::SecureConnections) => SecurityLevel::Level4,
                };
                assert_eq!(sum.security_level(false), Some(level));
                let auth_kind = if *expected == JW {
                    KeyAuthentication::Unauthenticated
                } else {
                    KeyAuthentication::Authenticated
                };
                assert_eq!(sum.key_authentication, Some(auth_kind));

                // MITM was requested by both: Just Works here means the IO
                // capabilities cannot deliver it.
                let mut f = Findings::<16>::new();
                assess(&sum, &Policy::new(), &mut f);
                assert_eq!(f.contains(&FindingKind::MitmNotAchievable), *expected == JW);
            }
        }
    }
}

/// §2.3.5.1: without MITM on either side the IO capabilities are ignored.
#[test]
fn no_mitm_means_just_works_for_every_pair() {
    for auth in [0x01u8, 0x09] {
        for i in IO {
            for r in IO {
                let mut s = PairingSession::new();
                let _ = s.feed_bytes(
                    Direction::InitiatorToResponder,
                    &[0x01, i.to_u8(), 0x00, auth, 16, 0, 0],
                );
                let _ = s.feed_bytes(
                    Direction::ResponderToInitiator,
                    &[0x02, r.to_u8(), 0x00, auth, 16, 0, 0],
                );
                assert_eq!(s.summary().association, Some(M::JustWorks));
            }
        }
    }
}

/// Table 2.6 vs 2.7: one-sided OOB gives OOB only with Secure Connections.
#[test]
fn one_sided_oob_legacy_vs_sc() {
    for (auth, expected) in [(0x05u8, ID), (0x0D, M::OutOfBand)] {
        let mut s = PairingSession::new();
        // Initiator DisplayOnly with OOB data; responder KeyboardOnly without.
        let _ = s.feed_bytes(Direction::InitiatorToResponder, &[0x01, 0x00, 0x01, auth, 16, 0, 0]);
        let _ = s.feed_bytes(Direction::ResponderToInitiator, &[0x02, 0x02, 0x00, auth, 16, 0, 0]);
        assert_eq!(s.summary().association, Some(expected));
    }
}

#[test]
fn reserved_io_capability_with_mitm_is_undetermined() {
    for reserved in [0x05u8, 0x80, 0xFF] {
        let mut s = PairingSession::new();
        let _ = s.feed_bytes(Direction::InitiatorToResponder, &[0x01, reserved, 0, 0x0D, 16, 0, 0]);
        let _ = s.feed_bytes(Direction::ResponderToInitiator, &[0x02, 0x01, 0, 0x0D, 16, 0, 0]);
        let sum = s.summary();
        assert_eq!(sum.association, None);
        assert_eq!(sum.security_level(false), None);
        let mut f = Findings::<16>::new();
        assess(&sum, &Policy::new(), &mut f);
        assert!(f.contains(&FindingKind::AssociationUndetermined));
        assert!(f.find_code("SMP-RESERVED-VALUE").is_some());
    }
}
