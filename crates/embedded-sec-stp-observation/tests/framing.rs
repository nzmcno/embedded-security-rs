//! Ethernet, LLC and SNAP framing.

mod common;

use common::*;
use embedded_sec_stp_observation::{
    parse_frame, BpduKind, Deviation, Error, MacAddr, TreeId, BRIDGE_GROUP_ADDRESS,
    EXTREME_PVST_ADDRESS, PROVIDER_BRIDGE_GROUP_ADDRESS, PVST_ADDRESS,
};

#[test]
fn standard_frame_with_padding() {
    let frame = Spec::configuration(CORE, ACCESS).frame();
    assert_eq!(frame.len(), 60);
    assert_eq!(frame[12..17], [0, 38, 0x42, 0x42, 0x03]); // 3 + 35 octets
    let f = parse_frame(&frame).unwrap();
    assert_eq!(f.source, SOURCE);
    assert_eq!(f.tree, TreeId::Common);
    assert_eq!(f.vlan_tag, None);
    assert_eq!(f.bpdu.kind(), BpduKind::Configuration);
    assert_eq!(f.bpdu.sender(), Some(ACCESS));
    assert!(f.bpdu.deviations.is_empty()); // padding is outside the length
}

#[test]
fn provider_address_and_notification() {
    let frame = ethernet(PROVIDER_BRIDGE_GROUP_ADDRESS, None, &llc(&[0, 0, 0, 0x80]));
    let f = parse_frame(&frame).unwrap();
    assert_eq!(f.tree, TreeId::Provider);
    assert_eq!(f.bpdu.kind(), BpduKind::TopologyChangeNotification);
    assert!(f.bpdu.deviations.is_empty());
}

#[test]
fn every_truncation_of_a_bpdu_frame_is_an_error() {
    let frame = Spec::rst(CORE, ACCESS).frame();
    let end = 14 + 3 + 36;
    for n in 0..end {
        let result = parse_frame(&frame[..n]);
        assert!(
            matches!(result, Err(Error::Truncated { .. })),
            "{n}: {result:?}"
        );
    }
    assert!(parse_frame(&frame[..end]).is_ok());
}

#[test]
fn other_traffic_is_not_a_bpdu() {
    let host = mac(0x50);
    let mut ipv4 = ethernet(host, None, &[0; 40]);
    ipv4[12..14].copy_from_slice(&[0x08, 0x00]);
    assert_eq!(parse_frame(&ipv4), Err(Error::NotBpdu));
    // LLDP to the bridge group address.
    let mut lldp = ethernet(BRIDGE_GROUP_ADDRESS, None, &[0; 40]);
    lldp[12..14].copy_from_slice(&[0x88, 0xCC]);
    assert_eq!(parse_frame(&lldp), Err(Error::NotBpdu));
    // Other LLC and SNAP traffic, and a cut frame, to another address.
    assert_eq!(
        parse_frame(&ethernet(host, None, &[0xE0, 0xE0, 0x03, 0])),
        Err(Error::NotBpdu)
    );
    assert_eq!(
        parse_frame(&ethernet(host, None, &[0xAA, 0xAA, 0x03, 0, 0, 0, 8, 0])),
        Err(Error::NotBpdu)
    );
    assert_eq!(parse_frame(&ipv4[..13]), Err(Error::NotBpdu));
}

#[test]
fn bpdu_headers_to_wrong_addresses_are_reported() {
    let host = mac(0x50);
    let body = Spec::rst(CORE, ACCESS).bytes();
    for destination in [host, PVST_ADDRESS, MacAddr([0x01, 0x80, 0xC2, 0, 0, 1])] {
        assert_eq!(
            parse_frame(&ethernet(destination, None, &llc(&body))),
            Err(Error::UnexpectedDestination(destination))
        );
    }
    for destination in [host, BRIDGE_GROUP_ADDRESS] {
        assert_eq!(
            parse_frame(&ethernet(destination, None, &snap(&body, Some(1)))),
            Err(Error::UnexpectedDestination(destination))
        );
    }
}

#[test]
fn damaged_framing_to_bpdu_addresses() {
    let body = Spec::rst(CORE, ACCESS).bytes();
    let mut odd_llc = llc(&body);
    odd_llc[2] = 0x13;
    assert_eq!(
        parse_frame(&ethernet(BRIDGE_GROUP_ADDRESS, None, &odd_llc)),
        Err(Error::UnexpectedLlc([0x42, 0x42, 0x13]))
    );
    let mut odd_snap = snap(&body, Some(1));
    odd_snap[7] = 0x0C;
    assert_eq!(
        parse_frame(&ethernet(PVST_ADDRESS, None, &odd_snap)),
        Err(Error::UnexpectedSnap {
            oui: [0, 0, 0x0C],
            protocol: 0x010C
        })
    );
    let mut length = Spec::rst(CORE, ACCESS).frame();
    for (value, expected) in [
        (1501_u16, Error::InvalidLength(1501)),
        (1535, Error::InvalidLength(1535)),
        (1536, Error::NotBpdu),
    ] {
        length[12..14].copy_from_slice(&value.to_be_bytes());
        assert_eq!(parse_frame(&length), Err(expected));
    }
    // An LLC length of 2 cannot hold the header.
    assert!(matches!(
        parse_frame(&ethernet(BRIDGE_GROUP_ADDRESS, None, &[0x42, 0x42])),
        Err(Error::Truncated { needed: 3, .. })
    ));
    assert_eq!(
        parse_frame(&ethernet(EXTREME_PVST_ADDRESS, None, &snap(&body, Some(1)))),
        Err(Error::UnsupportedEncapsulation(EXTREME_PVST_ADDRESS))
    );
}

#[test]
fn vlan_tags() {
    let body = Spec::rst(CORE, ACCESS).bytes();
    let tagged = ethernet(BRIDGE_GROUP_ADDRESS, Some(0x6005), &llc(&body));
    let f = parse_frame(&tagged).unwrap();
    assert_eq!(f.vlan_tag, Some(5)); // priority bits removed
    assert_eq!(f.tree, TreeId::Common);
    assert!(f.bpdu.deviations.contains(Deviation::VlanTag));

    let with_tags = |count: usize| {
        let mut v = BRIDGE_GROUP_ADDRESS.octets().to_vec();
        v.extend_from_slice(&SOURCE.octets());
        for _ in 0..count {
            v.extend_from_slice(&[0x88, 0xA8, 0, 7]);
        }
        v.extend_from_slice(&[0, 39]);
        v.extend_from_slice(&llc(&body));
        v
    };
    assert!(parse_frame(&with_tags(2)).is_ok());
    assert_eq!(parse_frame(&with_tags(3)), Err(Error::TooManyTags));
}

#[test]
fn sixty_four_msti_records() {
    let bytes = mst(CORE, CORE, ACCESS, &[DESIGNATED; 64]);
    assert_eq!(bytes.len(), 102 + 64 * 16);
    let frame = standard_frame(&bytes);
    let f = parse_frame(&frame).unwrap();
    let m = f.bpdu.mst().unwrap();
    assert_eq!(m.declared_mstis, 64);
    let ids: Vec<u16> = m.mstis().map(|r| r.mstid()).collect();
    assert_eq!(ids, (1..=64).collect::<Vec<u16>>());
    assert!(f.bpdu.deviations.is_empty());
}

#[test]
fn trailing_octets_inside_the_length() {
    let mut body = Spec::rst(CORE, ACCESS).bytes();
    body.push(0);
    let frame = standard_frame(&body);
    let f = parse_frame(&frame).unwrap();
    assert_eq!(f.bpdu.trailing_octets, 1);
    assert!(f.bpdu.deviations.contains(Deviation::TrailingOctets));
}

#[test]
fn pvst_length_matches_the_vendor_example() {
    // Cisco document 24063 shows 0x0032 for a configuration BPDU.
    let body = Spec::configuration(CORE, ACCESS).bytes();
    assert_eq!(snap(&body, Some(1)).len(), 0x32);
    let body = Spec::rst(CORE, ACCESS).bytes();
    assert_eq!(snap(&body, Some(1)).len(), 0x32);
}

#[test]
fn pvst_vlan_sources() {
    let rst = Spec::rst(CORE, ACCESS).bytes();
    let configuration = Spec::configuration(CORE, ACCESS).bytes();
    for body in [&rst, &configuration] {
        let frame = pvst_frame(body, Some(20), Some(20));
        let f = parse_frame(&frame).unwrap();
        assert_eq!(f.tree, TreeId::Vlan(20));
        assert!(f.bpdu.deviations.is_empty());
    }
    // Untagged on the native VLAN.
    let frame = pvst_frame(&rst, None, Some(1));
    assert_eq!(parse_frame(&frame).unwrap().tree, TreeId::Vlan(1));
    // The record wins, and the difference is reported.
    let frame = pvst_frame(&rst, Some(10), Some(20));
    let f = parse_frame(&frame).unwrap();
    assert_eq!(f.tree, TreeId::Vlan(20));
    assert!(f.bpdu.deviations.contains(Deviation::PvstVlanMismatch));
    // No record: the tag decides. Neither: unknown.
    for (tag, tree) in [(Some(10), TreeId::Vlan(10)), (None, TreeId::VlanUnknown)] {
        let frame = pvst_frame(&rst, tag, None);
        let f = parse_frame(&frame).unwrap();
        assert_eq!(f.tree, tree);
        assert!(f.bpdu.deviations.contains(Deviation::PvstVlanMissing));
    }
    // VLAN 0 and 4095 are not valid.
    for (vlan, valid) in [(0, false), (1, true), (4094, true), (4095, false)] {
        let frame = pvst_frame(&rst, None, Some(vlan));
        let f = parse_frame(&frame).unwrap();
        assert_eq!(f.tree == TreeId::Vlan(vlan), valid, "vlan {vlan}");
    }
}

#[test]
fn pvst_notification_uses_the_tag() {
    let frame = pvst_frame(&[0, 0, 0, 0x80], Some(30), None);
    let f = parse_frame(&frame).unwrap();
    assert_eq!(f.tree, TreeId::Vlan(30));
    assert!(f.bpdu.deviations.is_empty());
}
