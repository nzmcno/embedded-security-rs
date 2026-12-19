//! Parser and analyzer integration tests over synthetic LoRaWAN messages.
//!
//! DevAddr 0x26010203, DevEUI/JoinEUI 0x02000000000000xx and all MICs are
//! synthetic; MICs are arbitrary because they are never verified.

use embedded_sec_lora_metadata::{
    mac_commands, parse_phy_payload, Analyzer, Direction, Error, Evidence, FindingClass,
    FindingCode, LorawanVersion, MType, MacCommandKind, PhyPayload, Policy,
};

/// Unconfirmed data up with two cleartext MAC commands in FOpts.
const UPLINK: [u8; 19] = [
    0x40, // MHDR: MType 010 (unconfirmed data up), RFU 000, Major 00
    0x03, 0x02, 0x01, 0x26, // DevAddr 0x26010203, little-endian
    0x83, // FCtrl: ADR (bit 7), FOptsLen 3
    0x0A, 0x00, // FCnt 10
    0x02, // FOpts: LinkCheckReq (CID 0x02, no payload)
    0x03, 0x07, // FOpts: LinkADRAns (CID 0x03, status 0x07)
    0x01, // FPort 1
    0xAA, 0xBB, 0xCC, // FRMPayload (encrypted, opaque)
    0x11, 0x22, 0x33, 0x44, // MIC (not verified)
];

/// Build an uplink like `UPLINK` with a different FCnt.
fn uplink_with_fcnt(fcnt: u16) -> [u8; 19] {
    let mut m = UPLINK;
    let [lo, hi] = fcnt.to_le_bytes();
    m[6] = lo;
    m[7] = hi;
    m
}

/// Join-request: MHDR | JoinEUI | DevEUI | DevNonce | MIC (23 octets).
fn join_request(dev_nonce: u16) -> [u8; 23] {
    let mut m = [0u8; 23];
    m[0] = 0x00; // MType 000
    m[1..9].copy_from_slice(&0x0200_0000_0000_0001u64.to_le_bytes()); // JoinEUI
    m[9..17].copy_from_slice(&0x0200_0000_0000_0002u64.to_le_bytes()); // DevEUI
    m[17..19].copy_from_slice(&dev_nonce.to_le_bytes());
    m[19..23].copy_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4]); // MIC
    m
}

#[test]
fn uplink_fields() {
    let PhyPayload::Data(d) = parse_phy_payload(&UPLINK, LorawanVersion::V1_0).unwrap() else {
        panic!("expected data message");
    };
    assert_eq!(d.mhdr.mtype(), MType::UnconfirmedDataUp);
    assert_eq!(d.direction, Direction::Uplink);
    assert!(!d.confirmed);
    assert_eq!(d.dev_addr.get(), 0x2601_0203);
    assert!(d.fctrl.adr());
    assert!(!d.fctrl.adr_ack_req());
    assert_eq!(d.fctrl.fopts_len(), 3);
    assert_eq!(d.fcnt, 10);
    assert_eq!(d.fopts.as_bytes(), &[0x02, 0x03, 0x07]);
    assert_eq!(d.fport, Some(1));
    assert_eq!(d.frm_payload.len(), 3);
    assert_eq!(d.mic, [0x11, 0x22, 0x33, 0x44]);
    assert_eq!(d.mac_payload_len, 14);

    let kinds: Vec<_> = d.fopts_commands().map(|c| c.unwrap().kind).collect();
    assert_eq!(kinds, [MacCommandKind::LinkCheckReq, MacCommandKind::LinkAdrAns]);
}

#[test]
fn every_prefix_never_panics_and_short_ones_fail() {
    let uplink = UPLINK; // local copy: views below borrow it
    for len in 0..=uplink.len() {
        let r = parse_phy_payload(&uplink[..len], LorawanVersion::V1_0);
        // < 12: below the data minimum; 12..=14: FHDR + 3 FOpts octets do not fit.
        if len < 15 {
            assert_eq!(r, Err(Error::Truncated), "prefix {len}");
        } else {
            assert!(r.is_ok(), "prefix {len}");
        }
    }
}

#[test]
fn join_request_fields_and_length() {
    let m = join_request(0x0001);
    let PhyPayload::JoinRequest(jr) = parse_phy_payload(&m, LorawanVersion::V1_0).unwrap() else {
        panic!("expected join-request");
    };
    assert_eq!(jr.join_eui.get(), 0x0200_0000_0000_0001);
    assert_eq!(jr.dev_eui.get(), 0x0200_0000_0000_0002);
    assert_eq!(jr.dev_nonce, 1);
    assert!(!format!("{jr:?}").contains("0200"));
    assert_eq!(parse_phy_payload(&m[..22], LorawanVersion::V1_0), Err(Error::InvalidLength));
    let mut long = [0u8; 24];
    long[..23].copy_from_slice(&m);
    assert_eq!(parse_phy_payload(&long, LorawanVersion::V1_0), Err(Error::InvalidLength));
}

#[test]
fn join_accept_lengths() {
    let mut ja = [0u8; 33];
    ja[0] = 0x20; // MType 001
    assert!(matches!(
        parse_phy_payload(&ja[..17], LorawanVersion::V1_0),
        Ok(PhyPayload::JoinAccept { cf_list: false, .. })
    ));
    assert!(matches!(
        parse_phy_payload(&ja, LorawanVersion::V1_0),
        Ok(PhyPayload::JoinAccept { cf_list: true, .. })
    ));
    assert_eq!(parse_phy_payload(&ja[..18], LorawanVersion::V1_0), Err(Error::InvalidLength));
}

#[test]
fn mac_command_iterator_public_api() {
    // Downlink: DutyCycleReq (04 0F) then DevStatusReq (06).
    let kinds: Vec<MacCommandKind> = mac_commands(&[0x04, 0x0F, 0x06], Direction::Downlink)
        .map(|c| c.unwrap().kind)
        .collect();
    assert_eq!(
        kinds,
        [MacCommandKind::DutyCycleReq, MacCommandKind::DevStatusReq]
    );
}

#[test]
fn analyzer_clean_uplink_then_counter_findings() {
    let mut a = Analyzer::<8, 4, 4>::new(Policy::new());
    let r = a.analyze(&UPLINK);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.mac_commands.len(), 2);

    let msg = uplink_with_fcnt(11);
    let r = a.analyze(&msg);
    assert!(r.findings.is_empty());

    let msg = uplink_with_fcnt(11);
    let r = a.analyze(&msg);
    let f = r.findings.iter().next().unwrap();
    assert_eq!(f.code, FindingCode::FrameCounterNotIncreasing);
    assert_eq!(f.evidence, Evidence::Counter { previous: 11, current: 11 });
    assert_eq!(f.class, FindingClass::Advisory);

    // Counter restarted at 0 (device reset or replay of an old frame).
    let msg = uplink_with_fcnt(0);
    let r = a.analyze(&msg);
    assert_eq!(
        r.findings.iter().next().unwrap().evidence,
        Evidence::Counter { previous: 11, current: 0 }
    );

    // Large forward jump.
    let msg = uplink_with_fcnt(40000);
    let r = a.analyze(&msg);
    assert!(r.findings.contains(FindingCode::FrameCounterGap));
    assert_eq!(a.frame_counters().len(), 1);
}

#[test]
fn fopts_with_fport_zero_is_invalid() {
    let m = [
        0x40, // unconfirmed data up
        0x03, 0x02, 0x01, 0x26, // DevAddr
        0x01, // FCtrl: FOptsLen 1
        0x01, 0x00, // FCnt 1
        0x02, // FOpts: LinkCheckReq
        0x00, // FPort 0: FRMPayload would carry MAC commands too
        0x5A, 0x5A, // FRMPayload (encrypted)
        0x11, 0x22, 0x33, 0x44, // MIC
    ];
    let mut a = Analyzer::<8, 4, 4>::new(Policy::new());
    let r = a.analyze(&m);
    let f = r
        .findings
        .iter()
        .find(|f| f.code == FindingCode::MacCommandsInFoptsAndPort0)
        .unwrap();
    assert_eq!(f.evidence, Evidence::Value(1));
    assert_eq!(f.class, FindingClass::Malformed);
}

#[test]
fn regional_max_and_rfu_port() {
    let mut p = Policy::new();
    p.max_mac_payload_len = Some(10);
    let mut a = Analyzer::<8, 4, 4>::new(p);
    let r = a.analyze(&UPLINK);
    let f = r
        .findings
        .iter()
        .find(|f| f.code == FindingCode::MacPayloadExceedsRegionalMax)
        .unwrap();
    assert_eq!(f.evidence, Evidence::Length { actual: 14, limit: 10 });

    // Exactly at the limit: no finding.
    let mut p = Policy::new();
    p.max_mac_payload_len = Some(14);
    let r = Analyzer::<8, 4, 4>::new(p).analyze(&UPLINK);
    assert!(!r.findings.contains(FindingCode::MacPayloadExceedsRegionalMax));

    let mut m = UPLINK;
    m[11] = 230; // FPort in the RFU range
    let r = Analyzer::<8, 4, 4>::new(Policy::new()).analyze(&m);
    assert!(r.findings.contains(FindingCode::RfuFPort));
}

#[test]
fn unknown_and_truncated_mac_commands() {
    // Uplink FOpts: 0x0B (not modelled) 0x01.
    let up = [
        0x40, 0x03, 0x02, 0x01, 0x26, 0x02, 0x05, 0x00, 0x0B, 0x01, 0x11, 0x22, 0x33, 0x44,
    ];
    let r = Analyzer::<8, 4, 4>::new(Policy::new()).analyze(&up);
    let f = r
        .findings
        .iter()
        .find(|f| f.code == FindingCode::UnknownMacCommand)
        .unwrap();
    assert_eq!(f.evidence, Evidence::Value(0x0B));

    // Downlink (MHDR 0x60) FOpts: LinkADRReq (needs 4 octets) with only 1.
    let down = [
        0x60, 0x03, 0x02, 0x01, 0x26, 0x02, 0x05, 0x00, 0x03, 0x01, 0x11, 0x22, 0x33, 0x44,
    ];
    let r = Analyzer::<8, 4, 4>::new(Policy::new()).analyze(&down);
    assert!(r.findings.contains(FindingCode::MacCommandTruncated));

    // LoRaWAN 1.1: FOpts are encrypted and not parsed.
    let mut p = Policy::new();
    p.version = LorawanVersion::V1_1;
    let r = Analyzer::<8, 4, 4>::new(p).analyze(&up);
    assert!(r.mac_commands.is_empty());
    assert!(!r.findings.contains(FindingCode::UnknownMacCommand));
}

#[test]
fn dev_nonce_reuse() {
    let mut a = Analyzer::<8, 4, 4>::new(Policy::new());
    assert!(a.analyze(&join_request(1)).findings.is_empty());
    assert!(a.analyze(&join_request(2)).findings.is_empty());
    let msg = join_request(1);
    let r = a.analyze(&msg);
    let f = r.findings.iter().next().unwrap();
    assert_eq!(f.code, FindingCode::DevNonceReused);
    assert_eq!(f.evidence, Evidence::Value(1));
    assert_eq!(a.dev_nonces().len(), 1);

    let mut p = Policy::new();
    p.track_dev_nonces = false;
    let mut a = Analyzer::<8, 4, 4>::new(p);
    a.analyze(&join_request(1));
    assert!(a.analyze(&join_request(1)).findings.is_empty());
}

#[test]
fn major_proprietary_rfu() {
    let mut a = Analyzer::<8, 4, 4>::new(Policy::new());
    let mut m = UPLINK;
    m[0] = 0x41; // Major 01
    let f = *a.analyze(&m).findings.iter().next().unwrap();
    assert_eq!(f.code, FindingCode::UnknownMajorVersion);
    assert_eq!(f.evidence, Evidence::Value(1));

    let r = a.analyze(&[0xE0, 0x01, 0x02]);
    assert!(r.findings.contains(FindingCode::ProprietaryMessage));
    assert!(matches!(r.phy, Some(PhyPayload::Proprietary { .. })));

    let r = a.analyze(&[0xC0, 0x00, 0x00]);
    assert!(r.findings.contains(FindingCode::RfuMessageType));

    let r = a.analyze(&[]);
    assert!(r.findings.contains(FindingCode::Malformed));
}

#[test]
fn v1_1_downlink_streams_are_separate() {
    let mut p = Policy::new();
    p.version = LorawanVersion::V1_1;
    let mut a = Analyzer::<8, 4, 4>::new(p);
    // Unconfirmed data down (MHDR 0x60), FCnt 1, FPort 0 (NFCntDown).
    let nwk = [0x60, 0x03, 0x02, 0x01, 0x26, 0x00, 0x01, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44];
    // Same FCnt 1 on FPort 5 (AFCntDown).
    let app = [0x60, 0x03, 0x02, 0x01, 0x26, 0x00, 0x01, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44];
    assert!(a.analyze(&nwk).findings.is_empty());
    assert!(a.analyze(&app).findings.is_empty());
    assert_eq!(a.frame_counters().len(), 2);
    a.reset();
    assert!(a.frame_counters().is_empty());
}
