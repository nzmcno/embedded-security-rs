//! Property tests: arbitrary input never panics and derived facts stay
//! consistent with the specification rules.

use embedded_sec_ble_pairing_audit::{
    assess, is_valid_key_size, parse_pdu, AssociationModel, Direction, Findings, Outcome,
    PairingMethod, PairingSession, Policy, SecurityLevel,
};
use proptest::prelude::*;

fn direction(b: bool) -> Direction {
    if b {
        Direction::InitiatorToResponder
    } else {
        Direction::ResponderToInitiator
    }
}

proptest! {
    #[test]
    fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..96)) {
        match parse_pdu(&bytes) {
            Ok(pdu) => {
                prop_assert_eq!(pdu.encoded_len(), bytes.len());
                prop_assert_eq!(Some(pdu.command().to_u8()), bytes.first().copied());
            }
            Err(_) => {}
        }
    }

    #[test]
    fn session_and_assess_never_panic(
        pdus in proptest::collection::vec(
            (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..70)),
            0..48,
        ),
        allow_jw in any::<bool>(),
        bonding in any::<bool>(),
        oob in any::<bool>(),
        min_key in any::<u8>(),
    ) {
        let mut s = PairingSession::new();
        for (dir, bytes) in &pdus {
            let _ = s.feed_bytes(direction(*dir), bytes);
        }
        let summary = s.summary();
        prop_assert_eq!(summary.pdus as usize, pdus.len());
        let policy = Policy::new()
            .with_allow_just_works(allow_jw)
            .with_require_bonding(bonding)
            .with_assume_oob_authenticated(oob)
            .with_minimum_key_size(min_key);

        let mut small = Findings::<2>::new();
        let a = assess(&summary, &policy, &mut small);
        prop_assert_eq!(a.emitted, small.len() + a.dropped);
        prop_assert!(small.len() <= 2);

        let mut big = Findings::<64>::new();
        let b = assess(&summary, &policy, &mut big);
        prop_assert_eq!(b.dropped, 0);
        prop_assert_eq!(b.emitted, a.emitted);
        prop_assert_eq!(b.security_level, a.security_level);
        if b.security_level.is_some() {
            prop_assert_eq!(summary.outcome, Outcome::Negotiated);
        }
    }

    #[test]
    fn structured_exchange_invariants(
        io in (0u8..7, 0u8..7),
        oob in (0u8..3, 0u8..3),
        auth in (any::<u8>(), any::<u8>()),
        key in (any::<u8>(), any::<u8>()),
        kd in (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>()),
        assume_oob in any::<bool>(),
    ) {
        let req = [0x01, io.0, oob.0, auth.0, key.0, kd.0, kd.1];
        let rsp = [0x02, io.1, oob.1, auth.1, key.1, kd.2, kd.3];
        let mut s = PairingSession::new();
        prop_assert!(s.feed_bytes(Direction::InitiatorToResponder, &req).is_ok());
        prop_assert!(s.feed_bytes(Direction::ResponderToInitiator, &rsp).is_ok());
        let sum = s.summary();

        prop_assert_eq!(sum.outcome, Outcome::Negotiated);
        prop_assert_eq!(sum.effective_key_size, Some(key.0.min(key.1)));
        let both_sc = auth.0 & 0x08 != 0 && auth.1 & 0x08 != 0;
        let expected_method = if both_sc {
            PairingMethod::SecureConnections
        } else {
            PairingMethod::LegacyPairing
        };
        prop_assert_eq!(sum.method, Some(expected_method));
        prop_assert_eq!(sum.mitm_requested, auth.0 & 0x04 != 0 || auth.1 & 0x04 != 0);
        prop_assert_eq!(sum.bonding, auth.0 & 0x03 == 0x01 && auth.1 & 0x03 == 0x01);

        // Numeric Comparison only with Secure Connections.
        if sum.association == Some(AssociationModel::NumericComparison) {
            prop_assert_eq!(expected_method, PairingMethod::SecureConnections);
        }
        // Just Works never gives MITM protection.
        if sum.association == Some(AssociationModel::JustWorks) {
            prop_assert!(!sum.mitm_protection(assume_oob));
        }
        // CTKD only with Secure Connections.
        if sum.ctkd.is_some() {
            prop_assert_eq!(expected_method, PairingMethod::SecureConnections);
        }
        // Negotiated key kinds never contain reserved bits.
        prop_assert_eq!(sum.negotiated_initiator_keys.reserved_bits(), 0);
        prop_assert_eq!(sum.negotiated_responder_keys.reserved_bits(), 0);

        match sum.security_level(assume_oob) {
            Some(SecurityLevel::Level4) => {
                prop_assert_eq!(expected_method, PairingMethod::SecureConnections);
                prop_assert_eq!(sum.effective_key_size, Some(16));
                prop_assert!(sum.mitm_protection(assume_oob));
            }
            Some(SecurityLevel::Level3) => prop_assert!(sum.mitm_protection(assume_oob)),
            Some(SecurityLevel::Level2) => prop_assert!(!sum.mitm_protection(assume_oob)),
            Some(SecurityLevel::Level1) => prop_assert!(false, "level 1 is never derived"),
            None => {
                let size_ok = is_valid_key_size(key.0.min(key.1));
                prop_assert!(!size_ok || sum.association.is_none());
            }
        }
    }
}
