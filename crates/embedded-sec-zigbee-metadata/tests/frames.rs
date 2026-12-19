//! Parser integration tests over synthetic frames (public API only).
//!
//! All addresses are synthetic: PAN 0x1A2B, short addresses 0x0000/0x0001,
//! extended address 0x0200_0000_0000_0001 (locally administered style).

use embedded_sec_zigbee_metadata::{
    crc16_kermit, parse_aps_frame, parse_mac_frame, parse_nwk_frame, AddressingMode, ApsFrameType,
    Error, FcsMode, FcsStatus, FrameType, FrameVersion, IeTermination, KeyIdMode, MacAddress,
    MacSecurity, NwkFrameType, SecurityLevel,
};

/// Zigbee data frame, no MAC security, no NWK security, APS unicast data.
const ZIGBEE_DATA: [u8; 28] = [
    // --- MAC header (9 octets) ---
    0x41, 0x88, // FC 0x8841: data, PAN ID compression, dst short, version 2003, src short
    0x05, // sequence number
    0x2B, 0x1A, // destination PAN 0x1A2B
    0x00, 0x00, // destination short 0x0000 (coordinator)
    0x01, 0x00, // source short 0x0001 (source PAN elided by compression)
    // --- NWK header (8 octets) ---
    0x08, 0x00, // NWK FC 0x0008: data, protocol version 2, no security
    0x00, 0x00, // NWK destination 0x0000
    0x01, 0x00, // NWK source 0x0001
    0x1E, // radius 30
    0x07, // NWK sequence number
    // --- APS header (8 octets) ---
    0x00, // APS FC: data, unicast
    0x01, // destination endpoint 1
    0x06, 0x00, // cluster 0x0006
    0x04, 0x01, // profile 0x0104
    0x01, // source endpoint 1
    0x10, // APS counter
    // --- APS payload (3 octets, opaque here) ---
    0x01, 0x02, 0x00,
];

fn with_fcs(body: &[u8]) -> Vec<u8> {
    let mut v = body.to_vec();
    v.extend_from_slice(&crc16_kermit(body).to_le_bytes());
    v
}

#[test]
fn zigbee_data_frame_layers() {
    let mac = parse_mac_frame(&ZIGBEE_DATA, FcsMode::Absent).unwrap();
    let h = mac.header;
    assert_eq!(h.frame_control.frame_type(), FrameType::Data);
    assert_eq!(h.frame_control.frame_version(), FrameVersion::Ieee2003);
    assert_eq!(h.frame_control.dst_addressing_mode(), AddressingMode::Short);
    assert!(h.frame_control.pan_id_compression());
    assert_eq!(h.sequence_number, Some(5));
    assert_eq!(h.dst_pan, Some(0x1A2B));
    assert_eq!(h.dst_addr, Some(MacAddress::Short(0x0000)));
    assert_eq!(h.src_pan, None);
    assert_eq!(h.src_pan_effective(), Some(0x1A2B));
    assert_eq!(h.src_addr, Some(MacAddress::Short(0x0001)));
    assert_eq!(h.security, MacSecurity::Disabled);
    assert_eq!(h.header_len, 9);
    assert_eq!(mac.payload.len(), 19);
    assert!(mac.mic.is_empty());
    assert_eq!(mac.fcs, FcsStatus::NotPresent);

    let nwk = parse_nwk_frame(mac.payload).unwrap();
    assert_eq!(nwk.header.frame_control.frame_type(), NwkFrameType::Data);
    assert_eq!(nwk.header.frame_control.protocol_version(), 2);
    assert!(!nwk.header.frame_control.security());
    assert_eq!(nwk.header.dst_addr, Some(0x0000));
    assert_eq!(nwk.header.src_addr, Some(0x0001));
    assert_eq!(nwk.header.radius, Some(30));
    assert_eq!(nwk.header.sequence_number, Some(7));
    assert!(nwk.security.is_none());

    let aps = parse_aps_frame(nwk.payload).unwrap();
    assert_eq!(aps.header.frame_control.frame_type(), ApsFrameType::Data);
    assert_eq!(aps.header.cluster_id, Some(0x0006));
    assert_eq!(aps.header.profile_id, Some(0x0104));
    assert_eq!(aps.header.counter, 0x10);
    assert_eq!(aps.payload, &[0x01, 0x02, 0x00]);
}

#[test]
fn fcs_valid_and_mismatch() {
    let framed = with_fcs(&ZIGBEE_DATA);
    let mac = parse_mac_frame(&framed, FcsMode::Present).unwrap();
    assert_eq!(mac.fcs, FcsStatus::Valid);
    assert_eq!(mac.payload.len(), 19);

    let mut corrupted = framed.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    let mac = parse_mac_frame(&corrupted, FcsMode::Present).unwrap();
    assert!(matches!(mac.fcs, FcsStatus::Mismatch { .. }));
}

#[test]
fn fcs_requires_two_octets() {
    assert_eq!(parse_mac_frame(&[], FcsMode::Present), Err(Error::Truncated));
    assert_eq!(parse_mac_frame(&[0x02], FcsMode::Present), Err(Error::Truncated));
    // Two octets: all FCS, no frame control left.
    assert_eq!(parse_mac_frame(&[0x00, 0x00], FcsMode::Present), Err(Error::Truncated));
}

#[test]
fn imm_ack_frame() {
    // FC 0x0002: acknowledgment, no addressing, version 2003; seq 0x05.
    let framed = with_fcs(&[0x02, 0x00, 0x05]);
    let mac = parse_mac_frame(&framed, FcsMode::Present).unwrap();
    assert_eq!(mac.header.frame_control.frame_type(), FrameType::Ack);
    assert_eq!(mac.header.sequence_number, Some(5));
    assert_eq!(mac.header.dst_addr, None);
    assert_eq!(mac.header.src_addr, None);
    assert!(mac.payload.is_empty());
    assert_eq!(mac.fcs, FcsStatus::Valid);
}

#[test]
fn every_prefix_is_truncated_or_ok() {
    let data = ZIGBEE_DATA; // local copy: views below borrow it
    for len in 0..=data.len() {
        let r = parse_mac_frame(&data[..len], FcsMode::Absent);
        if len < 9 {
            assert_eq!(r, Err(Error::Truncated), "prefix {len}");
        } else {
            assert!(r.is_ok(), "prefix {len}");
        }
    }
    // NWK: header is 8 octets.
    let nwk_bytes = &data[9..];
    for len in 0..8 {
        assert_eq!(parse_nwk_frame(&nwk_bytes[..len]), Err(Error::Truncated));
    }
    // APS data header is 8 octets.
    let aps_bytes = &data[17..];
    for len in 0..8 {
        assert_eq!(parse_aps_frame(&aps_bytes[..len]), Err(Error::Truncated));
    }
}

/// 2006 data frame with MAC security (ENC-MIC-32, key id mode 1).
const MAC_SECURED_2006: [u8; 28] = [
    0x49, 0xD8, // FC 0xD849: data, security, compression, dst short, version 2006, src extended
    0x10, // sequence number
    0x2B, 0x1A, // destination PAN 0x1A2B
    0xFF, 0xFF, // destination broadcast 0xFFFF
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // source extended 0x0200000000000001
    0x0D, // security control: level 5 (ENC-MIC-32), key id mode 1
    0x01, 0x00, 0x00, 0x00, // frame counter 1
    0x01, // key index 1
    0x11, 0x22, 0x33, // encrypted payload (opaque)
    0xA1, 0xA2, 0xA3, 0xA4, // MIC-32 (not verified)
];

#[test]
fn mac_auxiliary_security_header() {
    let mac = parse_mac_frame(&MAC_SECURED_2006, FcsMode::Absent).unwrap();
    let h = mac.header;
    assert_eq!(h.frame_control.frame_version(), FrameVersion::Ieee2006);
    assert_eq!(
        h.src_addr.map(|a| match a {
            MacAddress::Extended(e) => e.get(),
            MacAddress::Short(s) => u64::from(s),
        }),
        Some(0x0200_0000_0000_0001)
    );
    let MacSecurity::Auxiliary(aux) = h.security else {
        panic!("expected auxiliary security header");
    };
    assert_eq!(aux.security_level, SecurityLevel::EncMic32);
    assert_eq!(aux.key_id_mode, KeyIdMode::Index);
    assert_eq!(aux.frame_counter, Some(1));
    assert_eq!(aux.key_index, Some(1));
    assert_eq!(aux.len, 6);
    assert_eq!(h.header_len, 21);
    assert_eq!(mac.payload, &[0x11, 0x22, 0x33]);
    assert_eq!(mac.mic, &[0xA1, 0xA2, 0xA3, 0xA4]);
}

#[test]
fn mic_longer_than_body_is_truncated() {
    let secured = MAC_SECURED_2006;
    // Cut the secured frame after the aux header + 2 octets: MIC-32 cannot fit.
    assert_eq!(
        parse_mac_frame(&secured[..23], FcsMode::Absent),
        Err(Error::Truncated)
    );
    // Exactly MIC length after the aux header: empty payload.
    let mac = parse_mac_frame(&secured[..25], FcsMode::Absent).unwrap();
    assert!(mac.payload.is_empty());
    assert_eq!(mac.mic.len(), 4);
}

#[test]
fn key_id_mode_lengths() {
    // Base: 2006 data frame, no addressing at all is not useful; use dst short only.
    // FC 0x1809: data, security, dst short, version 2006, src none.
    for (mode, extra) in [(0u8, 0usize), (1, 1), (2, 5), (3, 9)] {
        let mut f = vec![0x09, 0x18, 0x01, 0x2B, 0x1A, 0x00, 0x00];
        // Security level 1 (MIC-32) with key id mode `mode`.
        f.push(0x01 | (mode << 3));
        f.extend_from_slice(&[0x05, 0x00, 0x00, 0x00]);
        f.extend(core::iter::repeat(0x00).take(extra));
        f.extend_from_slice(&[0xAA, 0xB1, 0xB2, 0xB3, 0xB4]); // 1 payload + MIC-32
        let mac = parse_mac_frame(&f, FcsMode::Absent).unwrap();
        let MacSecurity::Auxiliary(aux) = mac.header.security else {
            panic!("expected aux header");
        };
        assert_eq!(aux.len, 5 + extra);
        assert_eq!(mac.payload, &[0xAA]);
        assert_eq!(aux.frame_counter, Some(5));
        assert_eq!(aux.key_index.is_some(), mode != 0);
    }
}

#[test]
fn reserved_values_and_unsupported_layouts() {
    // Frame version 0b11 (FC 0x3001).
    assert_eq!(
        parse_mac_frame(&[0x01, 0x30, 0x00], FcsMode::Absent),
        Err(Error::ReservedFrameVersion)
    );
    // Destination addressing mode 0b01 (FC 0x0401).
    assert_eq!(
        parse_mac_frame(&[0x01, 0x04, 0x00], FcsMode::Absent),
        Err(Error::ReservedAddressingMode)
    );
    // Source addressing mode 0b01 (FC 0x4001).
    assert_eq!(
        parse_mac_frame(&[0x01, 0x40, 0x00], FcsMode::Absent),
        Err(Error::ReservedAddressingMode)
    );
    // Frame types 4..=7.
    for t in 4u8..8 {
        assert_eq!(
            parse_mac_frame(&[t, 0x00, 0x00], FcsMode::Absent),
            Err(Error::UnsupportedFrameLayout)
        );
    }
}

#[test]
fn ieee_2015_sequence_suppression_and_header_ies() {
    let frame = [
        0x41, 0xAB, // FC 0xAB41: data, compression, seq suppressed, IE present,
        //             dst short, version 2015, src short
        0x2B, 0x1A, // destination PAN (Table 7-2: short/short, compression -> dst PAN only)
        0x34, 0x12, // destination 0x1234
        0x78, 0x56, // source 0x5678
        0x01, 0x0D, 0x99, // header IE: len 1, element ID 0x1A, content 0x99
        0x80, 0x3F, // HT2 (element ID 0x7F, len 0)
        0xC0, 0xFF, // MAC payload
    ];
    let mac = parse_mac_frame(&frame, FcsMode::Absent).unwrap();
    let h = mac.header;
    assert_eq!(h.frame_control.frame_version(), FrameVersion::Ieee2015);
    assert_eq!(h.sequence_number, None);
    assert_eq!(h.dst_pan, Some(0x1A2B));
    assert_eq!(h.src_pan, None);
    let ies = h.header_ies.unwrap();
    assert_eq!(ies.count, 2);
    assert_eq!(ies.termination, IeTermination::PayloadFollows);
    assert_eq!(h.header_len, 13);
    assert_eq!(mac.payload, &[0xC0, 0xFF]);
    assert!(!h.payload_ies_follow());
}

#[test]
fn nwk_with_ieee_addresses_multicast_and_source_route() {
    let bytes = [
        0x08, 0x1D, // NWK FC 0x1D08: data, v2, multicast (8), source route (10),
        //             dst IEEE (11), src IEEE (12)
        0xFE, 0xFF, // dst 0xFFFE
        0x01, 0x00, // src 0x0001
        0x05, // radius
        0x09, // seq
        0x02, 0, 0, 0, 0, 0, 0, 0x02, // dst IEEE 0x0200000000000002
        0x01, 0, 0, 0, 0, 0, 0, 0x02, // src IEEE 0x0200000000000001
        0x0A, // multicast control (raw)
        0x02, 0x01, // relay count 2, relay index 1
        0x10, 0x00, 0x20, 0x00, // relay list
        0x77, // payload
    ];
    let f = parse_nwk_frame(&bytes).unwrap();
    let h = f.header;
    assert_eq!(h.dst_ieee.map(|a| a.get()), Some(0x0200_0000_0000_0002));
    assert_eq!(h.src_ieee.map(|a| a.get()), Some(0x0200_0000_0000_0001));
    assert_eq!(h.multicast_control, Some(0x0A));
    let sr = h.source_route.unwrap();
    assert_eq!(sr.relay_count, 2);
    assert_eq!(sr.relay_index, 1);
    // 8 fixed + 8 + 8 IEEE + 1 multicast + 2 route header + 4 relay list.
    assert_eq!(h.header_len, 31);
    assert_eq!(f.payload, &[0x77]);
}
