//! Parser behaviour through the public API: every fixture, every truncation.

mod common;

use common::*;
use embedded_sec_wifi_mgmt_anomaly::{
    parse_mgmt_frame, BeaconKind, BodyView, Field, MgmtFrame, MgmtSubtype, ParseError, ReasonCode,
    SecurityClass, TeardownKind, MGMT_HEADER_LEN,
};

fn teardown(bytes: &[u8]) -> embedded_sec_wifi_mgmt_anomaly::Teardown {
    match parse_mgmt_frame(bytes).unwrap().body_view().unwrap() {
        BodyView::Teardown(t) => t,
        other => panic!("expected teardown, got {other:?}"),
    }
}

#[test]
fn unicast_deauth_fields() {
    let f = parse_mgmt_frame(&DEAUTH_UNICAST).unwrap();
    let h = f.header();
    assert_eq!(f.subtype(), MgmtSubtype::Deauthentication);
    assert_eq!(h.addr1, STA_MAC);
    assert_eq!(h.addr2, AP_MAC);
    assert_eq!(h.addr3, AP_MAC);
    assert_eq!(h.sequence_number(), 2);
    assert_eq!(h.fragment_number(), 0);
    let t = teardown(&DEAUTH_UNICAST);
    assert_eq!(t.kind, TeardownKind::Deauthentication);
    assert_eq!(t.reason, Some(ReasonCode::Class3FromNonAssociated));
    assert!(!t.protected);
    assert!(!t.has_mmie);
}

#[test]
fn broadcast_deauth_with_and_without_mmie() {
    let t = teardown(&DEAUTH_BROADCAST);
    assert_eq!(t.reason, Some(ReasonCode::DeauthLeaving));
    assert!(!t.has_mmie);
    let f = parse_mgmt_frame(&DEAUTH_BROADCAST).unwrap();
    assert!(f.header().addr1.is_broadcast());

    let t = teardown(&DEAUTH_BROADCAST_MMIE);
    assert_eq!(t.reason, Some(ReasonCode::DeauthLeaving));
    assert!(t.has_mmie);
    // A truncated MMIE is not counted as present.
    let t = teardown(&DEAUTH_BROADCAST_MMIE[..43]);
    assert!(!t.has_mmie);
}

#[test]
fn protected_deauth_has_no_reason() {
    let t = teardown(&DEAUTH_PROTECTED);
    assert!(t.protected);
    assert_eq!(t.reason, None);
    assert!(!t.has_mmie);
    // Even an empty protected body is accepted (nothing is interpreted).
    let t = teardown(&DEAUTH_PROTECTED[..MGMT_HEADER_LEN]);
    assert!(t.protected);
}

#[test]
fn disassociation_fields() {
    let t = teardown(&DISASSOC);
    assert_eq!(t.kind, TeardownKind::Disassociation);
    assert_eq!(t.reason, Some(ReasonCode::DisassocLeaving));
    let f = parse_mgmt_frame(&DISASSOC).unwrap();
    assert_eq!(f.header().addr2, STA_MAC);
}

#[test]
fn unknown_reason_code_preserved() {
    let bytes = patched(patched(DEAUTH_UNICAST, 24, 0x34), 25, 0x12);
    assert_eq!(teardown(&bytes).reason, Some(ReasonCode::Other(0x1234)));
}

#[test]
fn teardown_reason_truncation() {
    for len in 24..26 {
        for frame in [&DEAUTH_UNICAST[..len], &DISASSOC[..len]] {
            let f = parse_mgmt_frame(frame).unwrap();
            assert_eq!(
                f.body_view().unwrap_err(),
                ParseError::Truncated {
                    field: Field::ReasonCode
                }
            );
        }
    }
}

#[test]
fn every_fixture_truncated_at_every_length_never_panics() {
    let fixtures: [&[u8]; 9] = [
        &DEAUTH_UNICAST,
        &DEAUTH_BROADCAST,
        &DEAUTH_BROADCAST_MMIE,
        &DEAUTH_PROTECTED,
        &DISASSOC,
        &BEACON_RSN_PMF,
        &BEACON_OPEN,
        &ACTION,
        &RESERVED_SUBTYPE_7,
    ];
    for fixture in fixtures {
        for len in 0..=fixture.len() {
            let bytes = &fixture[..len];
            match parse_mgmt_frame(bytes) {
                Ok(f) => {
                    assert!(len >= MGMT_HEADER_LEN);
                    let _ = f.body_view();
                }
                Err(ParseError::Truncated { .. }) => assert!(len < MGMT_HEADER_LEN),
                Err(other) => panic!("unexpected {other:?} at len {len}"),
            }
            let _ = MgmtFrame::parse_with_fcs(bytes);
        }
    }
}

#[test]
fn beacon_fields() {
    let f = parse_mgmt_frame(&BEACON_RSN_PMF).unwrap();
    let BodyView::Beacon(b) = f.body_view().unwrap() else {
        panic!("expected beacon");
    };
    assert_eq!(b.kind, BeaconKind::Beacon);
    assert_eq!(b.tsf, 1_000_000);
    assert_eq!(b.beacon_interval, 100);
    assert_eq!(b.ssid, Some(&b"lab-net"[..]));
    assert_eq!(b.ds_channel, Some(6));
    assert!(b.mfpr());
    assert_eq!(b.security_class(), SecurityClass::Rsn);

    let f = parse_mgmt_frame(&BEACON_OPEN[..45]).unwrap();
    let BodyView::Beacon(b) = f.body_view().unwrap() else {
        panic!("expected beacon");
    };
    assert_eq!(b.ds_channel, None);
    assert_eq!(b.security_class(), SecurityClass::Open);
}

#[test]
fn probe_response_is_beacon_like() {
    let bytes = patched(BEACON_RSN_PMF, 0, 0x50);
    let f = parse_mgmt_frame(&bytes).unwrap();
    assert_eq!(f.subtype(), MgmtSubtype::ProbeResponse);
    let BodyView::Beacon(b) = f.body_view().unwrap() else {
        panic!("expected probe response view");
    };
    assert_eq!(b.kind, BeaconKind::ProbeResponse);
}

#[test]
fn other_and_reserved_subtypes() {
    let f = parse_mgmt_frame(&ACTION).unwrap();
    assert_eq!(f.subtype(), MgmtSubtype::Action);
    assert_eq!(f.body_view().unwrap(), BodyView::Other);
    let f = parse_mgmt_frame(&RESERVED_SUBTYPE_7).unwrap();
    assert_eq!(f.subtype(), MgmtSubtype::Reserved(7));
    assert_eq!(f.body_view().unwrap(), BodyView::Other);
    let reserved_15 = patched(RESERVED_SUBTYPE_7, 0, 0xf0);
    let f = parse_mgmt_frame(&reserved_15).unwrap();
    assert_eq!(f.subtype(), MgmtSubtype::Reserved(15));
    // Protected action frame: opaque.
    let protected_action = patched(ACTION, 1, 0x40);
    let f = parse_mgmt_frame(&protected_action).unwrap();
    assert_eq!(f.body_view().unwrap(), BodyView::Encrypted { len: 2 });
}

#[test]
fn non_management_rejected() {
    assert_eq!(
        parse_mgmt_frame(&DATA_NULL).unwrap_err(),
        ParseError::NotManagement { frame_type: 2 }
    );
}

#[test]
fn parse_with_fcs_matches_parse_without() {
    let mut with_fcs = [0u8; 30];
    with_fcs[..26].copy_from_slice(&DEAUTH_UNICAST);
    with_fcs[26..].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    let a = MgmtFrame::parse_with_fcs(&with_fcs).unwrap();
    let b = MgmtFrame::parse(&DEAUTH_UNICAST).unwrap();
    assert_eq!(a, b);
}
