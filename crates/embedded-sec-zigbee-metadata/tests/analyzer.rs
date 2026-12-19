//! Analyzer integration tests: every finding code is exercised with a
//! synthetic frame (synthetic PAN 0x1A2B and synthetic addresses only).

use embedded_sec_zigbee_metadata::{
    crc16_kermit, Analyzer, Evidence, FcsMode, FcsStatus, FindingClass, FindingCode, Policy,
    Severity,
};

fn with_fcs(body: &[u8]) -> Vec<u8> {
    let mut v = body.to_vec();
    v.extend_from_slice(&crc16_kermit(body).to_le_bytes());
    v
}

/// MAC header (2003, data, compression, short/short) used by the Zigbee frames below.
const MHR: [u8; 9] = [
    0x41, 0x88, // FC 0x8841
    0x05, // seq
    0x2B, 0x1A, // dst PAN 0x1A2B
    0x00, 0x00, // dst 0x0000
    0x01, 0x00, // src 0x0001
];

/// Concatenate byte-slice-like parts into one frame.
macro_rules! frame {
    ($($part:expr),* $(,)?) => {{
        let mut v: Vec<u8> = Vec::new();
        $(v.extend_from_slice(&$part[..]);)*
        v
    }};
}

/// NWK data header without security (FC 0x0008), then APS unicast data header.
const NWK_PLAIN: [u8; 8] = [0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1E, 0x07];
const APS_DATA: [u8; 8] = [0x00, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x10];

/// NWK data header with security (FC 0x0208) + aux header with frame counter `counter`.
fn nwk_secured(counter: u32) -> Vec<u8> {
    let mut v = vec![0x08, 0x02, 0x00, 0x00, 0x01, 0x00, 0x1E, 0x08];
    v.push(0x28); // security control: network key, extended nonce
    v.extend_from_slice(&counter.to_le_bytes());
    v.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0x02]); // source IEEE (synthetic)
    v.push(0x00); // key sequence number
    v.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]); // ciphertext + MIC, opaque
    v
}

#[test]
fn unsecured_nwk_is_reported() {
    let mut a = Analyzer::<8>::new(Policy::new());
    let f = frame!(&MHR, &NWK_PLAIN, &APS_DATA, &[0x01]);
    let r = a.analyze(&f, FcsMode::Absent);
    assert!(r.nwk.is_some());
    assert!(r.aps.is_some());
    assert_eq!(r.findings.len(), 1);
    let finding = r.findings.iter().next().unwrap();
    assert_eq!(finding.code, FindingCode::NwkUnsecured);
    assert_eq!(finding.class, FindingClass::Weak);
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.evidence, Evidence::Value(0x0008));
}

#[test]
fn aps_security_policy() {
    let mut p = Policy::new();
    p.require_aps_security = true;
    p.require_nwk_security = false;
    let mut a = Analyzer::<8>::new(p);
    let f = frame!(&MHR, &NWK_PLAIN, &APS_DATA);
    let r = a.analyze(&f, FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::ApsUnsecured));
    assert!(!r.findings.contains(FindingCode::NwkUnsecured));

    // APS security bit set (FC 0x20): no finding.
    let mut aps_sec = APS_DATA;
    aps_sec[0] = 0x20;
    let f = frame!(&MHR, &NWK_PLAIN, &aps_sec, &[0x00, 0x00]);
    let r = a.analyze(&f, FcsMode::Absent);
    assert!(!r.findings.contains(FindingCode::ApsUnsecured));
}

#[test]
fn aps_reserved_and_inter_pan() {
    let mut a = Analyzer::<8>::new(Policy::new());
    let f = frame!(&MHR, &NWK_PLAIN, &[0x04, 0x01]);
    assert!(a
        .analyze(&f, FcsMode::Absent)
        .findings
        .contains(FindingCode::ApsReservedDeliveryMode));
    let f = frame!(&MHR, &NWK_PLAIN, &[0x03]);
    assert!(a
        .analyze(&f, FcsMode::Absent)
        .findings
        .contains(FindingCode::ApsNotDecoded));
    let f = frame!(&MHR, &NWK_PLAIN, &[0x00, 0x01]);
    assert!(a
        .analyze(&f, FcsMode::Absent)
        .findings
        .contains(FindingCode::ApsMalformed));
}

#[test]
fn nwk_counter_regression_and_repeat() {
    let mut a = Analyzer::<8>::new(Policy::new());
    let first = frame!(&MHR, &nwk_secured(100)[..]);
    let r = a.analyze(&first, FcsMode::Absent);
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.nwk_security.map(|s| s.frame_counter), Some(100));

    let r = a.analyze(&frame!(&MHR, &nwk_secured(101)[..]), FcsMode::Absent);
    assert!(r.findings.is_empty());

    // Same counter again: repeated.
    let r = a.analyze(&frame!(&MHR, &nwk_secured(101)[..]), FcsMode::Absent);
    let f = r.findings.iter().next().unwrap();
    assert_eq!(f.code, FindingCode::NwkFrameCounterNotIncreasing);
    assert_eq!(f.evidence, Evidence::Counter { previous: 101, current: 101 });
    assert_eq!(f.class, FindingClass::Advisory);

    // Lower counter: decreased.
    let r = a.analyze(&frame!(&MHR, &nwk_secured(5)[..]), FcsMode::Absent);
    let f = r.findings.iter().next().unwrap();
    assert_eq!(f.evidence, Evidence::Counter { previous: 101, current: 5 });
    assert_eq!(a.nwk_counters().len(), 1);
}

#[test]
fn counter_tracking_can_be_disabled() {
    let mut p = Policy::new();
    p.track_counters = false;
    let mut a = Analyzer::<8>::new(p);
    let f = frame!(&MHR, &nwk_secured(7)[..]);
    a.analyze(&f, FcsMode::Absent);
    let r = a.analyze(&f, FcsMode::Absent);
    assert!(r.findings.is_empty());
    assert!(a.nwk_counters().is_empty());
}

#[test]
fn fcs_mismatch_reported_and_counters_not_updated() {
    let mut a = Analyzer::<8>::new(Policy::new());
    let good = with_fcs(&frame!(&MHR, &nwk_secured(50)[..]));
    let r = a.analyze(&good, FcsMode::Present);
    assert_eq!(r.fcs, FcsStatus::Valid);
    assert!(r.findings.is_empty());

    let mut bad = with_fcs(&frame!(&MHR, &nwk_secured(50)[..]));
    let n = bad.len();
    bad[n - 1] ^= 0x01;
    let r = a.analyze(&bad, FcsMode::Present);
    assert!(r.findings.contains(FindingCode::MacFcsMismatch));
    // Not tracked: no repeated-counter finding on the corrupt frame.
    assert!(!r.findings.contains(FindingCode::NwkFrameCounterNotIncreasing));
}

#[test]
fn mac_counter_and_security_levels() {
    // 2006 data frame, security, compression, dst short broadcast, src extended.
    let make = |sec_control: u8, counter: u32, mic: &[u8]| {
        let mut v = vec![
            0x49, 0xD8, 0x10, 0x2B, 0x1A, 0xFF, 0xFF, // FC, seq, dst PAN, dst
            0x01, 0, 0, 0, 0, 0, 0, 0x02, // src extended (synthetic)
        ];
        v.push(sec_control);
        v.extend_from_slice(&counter.to_le_bytes());
        v.push(0x01); // key index (key id mode 1)
        v.extend_from_slice(&[0x11, 0x22]);
        v.extend_from_slice(mic);
        v
    };
    let mut a = Analyzer::<8>::new(Policy::new());
    // Level 5, key id mode 1 -> 0x0D.
    let r = a.analyze(&make(0x0D, 9, &[1, 2, 3, 4]), FcsMode::Absent);
    assert!(r.findings.is_empty());
    assert!(r.nwk.is_none(), "encrypted payload must not be decoded");
    let r = a.analyze(&make(0x0D, 9, &[1, 2, 3, 4]), FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacFrameCounterNotIncreasing));
    assert_eq!(a.mac_counters().len(), 1);

    // Level 4 (ENC without MIC), key id mode 1 -> 0x0C.
    let r = a.analyze(&make(0x0C, 20, &[]), FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacEncryptionWithoutIntegrity));

    // Level 0 with security enabled, key id mode 1 -> 0x08.
    let r = a.analyze(&make(0x08, 21, &[]), FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacSecurityLevelNone));
}

#[test]
fn legacy_2003_security_not_decoded() {
    let mut mhr = MHR;
    mhr[0] = 0x49; // FC 0x8849: security enabled, version 2003
    let f = frame!(&mhr, &[0xDE, 0xAD, 0xBE, 0xEF]);
    let r = Analyzer::<4>::new(Policy::new()).analyze(&f, FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacLegacySecurityNotDecoded));
    assert!(r.nwk.is_none());
}

#[test]
fn beacon_permit_join() {
    let f = [
        0x00, 0x80, // FC 0x8000: beacon, src short, version 2003
        0x01, // seq
        0x2B, 0x1A, // source PAN 0x1A2B
        0x00, 0x00, // source short 0x0000
        0xFF, 0xCF, // superframe spec: BO 15, SO 15, PAN coordinator, association permit
        0x00, // GTS spec
        0x00, // pending address spec
        0x00, 0x22, 0x84, // Zigbee: protocol 0, stack profile 2 / version 2, capacities
        0x01, 0, 0, 0, 0, 0, 0, 0x02, // extended PAN ID (synthetic)
        0xFF, 0xFF, 0xFF, // TX offset
        0x00, // update id
    ];
    let mut a = Analyzer::<4>::new(Policy::new());
    let r = a.analyze(&f, FcsMode::Absent);
    let beacon = r.beacon.unwrap();
    assert!(beacon.superframe.association_permit());
    assert!(beacon.zigbee.unwrap().router_capacity);
    assert!(r.findings.contains(FindingCode::BeaconPermitJoin));

    // Permit cleared (superframe 0x4FFF): no finding.
    let mut closed = f;
    closed[8] = 0x4F;
    let r = a.analyze(&closed, FcsMode::Absent);
    assert!(r.findings.is_empty());

    // Truncated pending list in the beacon payload.
    let r = a.analyze(&[0x00, 0x80, 0x01, 0x2B, 0x1A, 0x00, 0x00, 0xFF, 0xCF, 0x00, 0x70], FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::BeaconMalformed));
}

#[test]
fn mac_error_mapping() {
    let mut a = Analyzer::<4>::new(Policy::new());
    let r = a.analyze(&[0x01, 0x30, 0x00], FcsMode::Absent);
    let f = r.findings.iter().next().unwrap();
    assert_eq!(f.code, FindingCode::MacUnknownFrameVersion);
    assert_eq!(f.evidence, Evidence::Value(3));

    let r = a.analyze(&[0x01, 0x04, 0x00], FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacReservedAddressingMode));

    let r = a.analyze(&[0x05, 0x00, 0x00], FcsMode::Absent);
    let f = r.findings.iter().next().unwrap();
    assert_eq!(f.code, FindingCode::MacFrameLayoutNotDecoded);
    assert_eq!(f.evidence, Evidence::Value(5));

    let r = a.analyze(&[0x41, 0x88, 0x05, 0x2B], FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacMalformed));
}

#[test]
fn pan_id_compression_unusual() {
    // FC 0x1841: data, compression, dst short, version 2006, no source.
    let f = [0x41, 0x18, 0x01, 0x2B, 0x1A, 0x00, 0x00];
    let mut p = Policy::new();
    p.decode_nwk = false;
    let r = Analyzer::<4>::new(p).analyze(&f, FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::MacPanIdCompressionUnusual));
    assert!(r.nwk.is_none());
}

#[test]
fn nwk_reserved_type_and_version() {
    let mut a = Analyzer::<4>::new(Policy::new());
    let f = frame!(&MHR, &[0x0A, 0x00]);
    let r = a.analyze(&f, FcsMode::Absent);
    assert!(r.findings.contains(FindingCode::NwkReservedFrameType));

    // Protocol version 1 (FC 0x0004), otherwise plain data.
    let mut nwk_v1 = NWK_PLAIN;
    nwk_v1[0] = 0x04;
    let f = frame!(&MHR, &nwk_v1, &APS_DATA);
    let r = a.analyze(&f, FcsMode::Absent);
    let unexpected = r
        .findings
        .iter()
        .find(|x| x.code == FindingCode::NwkUnexpectedProtocolVersion)
        .unwrap();
    assert_eq!(unexpected.evidence, Evidence::Value(1));

    let f = frame!(&MHR, &[0x08, 0x00, 0x00]);
    assert!(a
        .analyze(&f, FcsMode::Absent)
        .findings
        .contains(FindingCode::NwkMalformed));
}

#[test]
fn inter_pan_has_no_nwk_findings() {
    let f = frame!(&MHR, &[0x0B, 0x00, 0x21, 0x00]);
    let r = Analyzer::<4>::new(Policy::new()).analyze(&f, FcsMode::Absent);
    assert!(r.nwk.is_some());
    assert!(r.findings.is_empty());
}

#[test]
fn counter_table_capacity_is_bounded() {
    let mut a = Analyzer::<2>::new(Policy::new());
    // Three distinct NWK sources (short addresses, no IEEE): MAC src 1/2/3,
    // NWK src matches. Remove extended nonce (security control 0x08).
    for src in 1u8..=3 {
        let mut v = MHR.to_vec();
        v[7] = src;
        v.extend_from_slice(&[0x08, 0x02, 0x00, 0x00, src, 0x00, 0x1E, 0x01]);
        v.push(0x08); // network key, no extended nonce
        v.extend_from_slice(&1u32.to_le_bytes());
        v.push(0x00); // key seq
        v.extend_from_slice(&[0x00; 4]);
        a.analyze(&v, FcsMode::Absent);
    }
    assert_eq!(a.nwk_counters().len(), 2);
    assert_eq!(a.nwk_counters().evictions(), 1);
    a.reset();
    assert!(a.nwk_counters().is_empty());
}
