//! Synthetic fixtures per documented format, built only from the documented
//! field layouts (see `specifications/ble-tracker-detect.md`). Identifier
//! octets use obvious synthetic fills (0xAA, 0xBB, 0xCC); no real device
//! payloads, keys or addresses.

use embedded_sec_ble_tracker_detect::{
    classify, Confidence, CorrelationKey, KeyBasis, Selector, SeparationState, SessionSalt,
    TrackerFormat,
};

const FLAGS: [u8; 3] = [0x02, 0x01, 0x06]; // Flags AD: LE General Discoverable, BR/EDR not supported

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

// ---------------------------------------------------------------- DULT ----

/// DULT accessory (draft-ietf-dult-accessory-protocol-01 Table 1):
/// Len | 0x16 | B2 FC (UUID 0xFCB2, LE) | Network ID | near-owner octet |
/// proprietary payload.
fn dult(network_id: u8, near_owner_octet: u8, payload: &[u8]) -> Vec<u8> {
    let len = u8::try_from(1 + 2 + 2 + payload.len()).unwrap();
    concat(&[
        &[len, 0x16, 0xB2, 0xFC, network_id, near_owner_octet],
        payload,
    ])
}

#[test]
fn dult_separated() {
    // 0D 16 B2 FC 01 00 AA AA AA AA AA AA AA AA
    let adv = concat(&[&FLAGS, &dult(0x01, 0x00, &[0xAA; 8])]);
    let c = classify(&adv).unwrap();
    assert_eq!(c.format(), TrackerFormat::DultAccessory);
    assert_eq!(c.state(), SeparationState::Separated);
    assert_eq!(c.confidence(), Confidence::High);
    assert_eq!(c.network_id(), Some(0x01));
    assert!(c.has_stable_fragment());
    assert_eq!(CorrelationKey::basis_for(&c), KeyBasis::StableFragment);
}

#[test]
fn dult_near_owner() {
    let adv = dult(0x02, 0x01, &[0xAA; 8]);
    let c = classify(&adv).unwrap();
    assert_eq!(c.state(), SeparationState::NearOwner);
    assert_eq!(c.network_id(), Some(0x02));
}

#[test]
fn dult_reserved_bits_ignored() {
    // Bits 1..7 are reserved; only bit 0 is the near-owner bit.
    assert_eq!(
        classify(&dult(0x01, 0xFE, &[0xAA; 4])).unwrap().state(),
        SeparationState::Separated
    );
    assert_eq!(
        classify(&dult(0x01, 0xFF, &[0xAA; 4])).unwrap().state(),
        SeparationState::NearOwner
    );
}

#[test]
fn dult_without_payload_uses_address() {
    // 05 16 B2 FC 02 00
    let adv = dult(0x02, 0x00, &[]);
    let c = classify(&adv).unwrap();
    assert_eq!(c.format(), TrackerFormat::DultAccessory);
    assert!(!c.has_stable_fragment());
    assert_eq!(CorrelationKey::basis_for(&c), KeyBasis::Address);
}

#[test]
fn dult_payload_is_a_fragment_only_from_six_octets() {
    // draft-ietf-dult-accessory-protocol-01 §3.8: identifying payload value
    // is "6 bytes minimum"; shorter payloads correlate per address.
    for n in 1..=5usize {
        let adv = dult(0x01, 0x00, &vec![0xAA; n]);
        let c = classify(&adv).unwrap();
        assert_eq!(c.format(), TrackerFormat::DultAccessory, "payload {n}");
        assert!(!c.has_stable_fragment(), "payload {n}");
        assert_eq!(CorrelationKey::basis_for(&c), KeyBasis::Address, "payload {n}");
    }
    for n in [6usize, 7, 21, 22] {
        let adv = dult(0x01, 0x00, &vec![0xAA; n]);
        let c = classify(&adv).unwrap();
        assert!(c.has_stable_fragment(), "payload {n}");
        assert_eq!(CorrelationKey::basis_for(&c), KeyBasis::StableFragment, "payload {n}");
    }
}

#[test]
fn dult_short_identical_payloads_do_not_merge_accessories() {
    // Two accessories (different addresses) with the same constant 4-octet
    // payload must get different keys (address basis).
    let salt = SessionSalt::new([0x44; 16]);
    let adv = dult(0x01, 0x00, &[0xAA; 4]);
    let c = classify(&adv).unwrap();
    let k1 = CorrelationKey::derive(&salt, &c, &[0x02, 0, 0, 0, 0, 0x01]);
    let k2 = CorrelationKey::derive(&salt, &c, &[0x02, 0, 0, 0, 0, 0x02]);
    assert_ne!(k1, k2);
    // With a >= 6-octet payload the key follows the payload (documented
    // residual: byte-identical payloads in one rotation period merge).
    let long = dult(0x01, 0x00, &[0xAA; 6]);
    let c = classify(&long).unwrap();
    let k1 = CorrelationKey::derive(&salt, &c, &[0x02, 0, 0, 0, 0, 0x01]);
    let k2 = CorrelationKey::derive(&salt, &c, &[0x02, 0, 0, 0, 0, 0x02]);
    assert_eq!(k1, k2);
}

#[test]
fn dult_length_boundaries() {
    // Body 24 (22-octet payload) is the documented maximum.
    assert_eq!(
        classify(&dult(0x01, 0x00, &[0xAA; 22])).unwrap().format(),
        TrackerFormat::DultAccessory
    );
    // Body 25: undocumented -> unknown registered, never guessed.
    let long = dult(0x01, 0x00, &[0xAA; 23]);
    let u = classify(&long).unwrap();
    assert_eq!(
        u.format(),
        TrackerFormat::UnknownRegistered(Selector::ServiceData16 { uuid: 0xFCB2 })
    );
    assert_eq!(u.state(), SeparationState::NotIndicated);
    assert_eq!(u.confidence(), Confidence::Low);
    // Body 1 (Network ID only): unknown registered.
    let short = [0x04, 0x16, 0xB2, 0xFC, 0x01];
    assert!(matches!(
        classify(&short).unwrap().format(),
        TrackerFormat::UnknownRegistered(_)
    ));
    // Body 0.
    let empty = [0x03, 0x16, 0xB2, 0xFC];
    assert!(matches!(
        classify(&empty).unwrap().format(),
        TrackerFormat::UnknownRegistered(_)
    ));
}

#[test]
fn dult_uuid_byte_order_matters() {
    // FC B2 on the wire is UUID 0xB2FC, not DULT.
    let adv = [0x05, 0x16, 0xFC, 0xB2, 0x01, 0x00];
    assert!(classify(&adv).is_none());
}

// ------------------------------------------------------------- Find My ----

/// Find My separated (Heinrich et al. PoPETs 2021 Table 2):
/// 1E FF | 4C 00 | 12 | 19 | status | key[6..28] (22, synthetic `fill`) |
/// key bits | hint.
fn find_my_full(fill: u8, status: u8) -> Vec<u8> {
    concat(&[
        &[0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19, status],
        &[fill; 22],
        &[0x00, 0x00],
    ])
}

#[test]
fn find_my_full_is_separated() {
    let adv = concat(&[&FLAGS, &find_my_full(0xAA, 0x10)]);
    assert_eq!(adv.len(), 3 + 31);
    let c = classify(&adv).unwrap();
    assert_eq!(c.format(), TrackerFormat::AppleFindMy);
    assert_eq!(c.state(), SeparationState::Separated);
    assert_eq!(c.confidence(), Confidence::High);
    assert!(c.has_stable_fragment());
    assert_eq!(c.network_id(), None);
}

#[test]
fn find_my_nearby_short_form_is_near_owner_low() {
    // 07 FF 4C 00 12 02 00 00: body `12 02 00 00` (4 octets), the only
    // short form accepted (data-length octet 0x02 = 2 following octets).
    let adv = [0x07, 0xFF, 0x4C, 0x00, 0x12, 0x02, 0x00, 0x00];
    let c = classify(&adv).unwrap();
    assert_eq!(c.format(), TrackerFormat::AppleFindMy);
    assert_eq!(c.state(), SeparationState::NearOwner);
    assert_eq!(c.confidence(), Confidence::Low);
    assert!(!c.has_stable_fragment());
}

#[test]
fn find_my_undocumented_layouts_are_unknown() {
    let apple = Selector::ManufacturerData { company_id: 0x004C };
    // Type 0x12 with a one-octet body.
    let one = [0x04, 0xFF, 0x4C, 0x00, 0x12];
    assert_eq!(
        classify(&one).unwrap().format(),
        TrackerFormat::UnknownRegistered(apple)
    );
    // Full-length body whose length octet is not 0x19.
    let mut odd = find_my_full(0xAA, 0x00);
    odd[5] = 0x18;
    assert_eq!(
        classify(&odd).unwrap().format(),
        TrackerFormat::UnknownRegistered(apple)
    );
    // Short forms other than `12 02 xx xx` carry no state any more:
    // body 2 (`12 02`), body 3 (`12 02 00`), body 5 (`12 02 00 00 00`),
    // body 4 with another length octet (`12 03 00 00`).
    let others: [&[u8]; 4] = [
        &[0x05, 0xFF, 0x4C, 0x00, 0x12, 0x02],
        &[0x06, 0xFF, 0x4C, 0x00, 0x12, 0x02, 0x00],
        &[0x08, 0xFF, 0x4C, 0x00, 0x12, 0x02, 0x00, 0x00, 0x00],
        &[0x07, 0xFF, 0x4C, 0x00, 0x12, 0x03, 0x00, 0x00],
    ];
    for adv in others {
        let c = classify(adv).unwrap();
        assert_eq!(c.format(), TrackerFormat::UnknownRegistered(apple), "{adv:02x?}");
        assert_eq!(c.state(), SeparationState::NotIndicated);
        assert_eq!(c.confidence(), Confidence::Low);
    }
}

#[test]
fn find_my_truncated_full_frame_with_consistent_length_is_unknown() {
    // A full frame cut after 10 key octets whose AD Length octet was
    // rewritten to match: 10 FF | 4C 00 | 12 19 00 | AA x10 (Length 0x10 =
    // 1 type + 2 company + 13 body). body[1] is still 0x19, so neither Apple
    // rule matches fully: unknown registered, no state (previously reported
    // near-owner).
    let adv = concat(&[&[0x10, 0xFF, 0x4C, 0x00, 0x12, 0x19, 0x00], &[0xAA; 10]]);
    assert_eq!(usize::from(adv[0]), adv.len() - 1);
    let c = classify(&adv).unwrap();
    assert_eq!(
        c.format(),
        TrackerFormat::UnknownRegistered(Selector::ManufacturerData { company_id: 0x004C })
    );
    assert_eq!(c.state(), SeparationState::NotIndicated);
    assert!(!c.has_stable_fragment());
}

#[test]
fn find_my_truncated_is_not_a_structure() {
    let mut adv = find_my_full(0xAA, 0x00);
    adv.pop(); // Length octet now overruns the input.
    assert!(classify(&adv).is_none());
}

#[test]
fn ibeacon_is_not_a_tracker() {
    // iBeacon: 1A FF 4C 00 02 15 | UUID (16 x CC) | major 0001 | minor 0002 | tx C5
    let adv = concat(&[
        &FLAGS,
        &[0x1A, 0xFF, 0x4C, 0x00, 0x02, 0x15],
        &[0xCC; 16],
        &[0x00, 0x01, 0x00, 0x02, 0xC5],
    ]);
    assert!(classify(&adv).is_none());
}

#[test]
fn other_apple_message_types_are_not_trackers() {
    // Company 0x004C with a non-0x12 type octet (synthetic 0x10 body).
    let adv = [0x07, 0xFF, 0x4C, 0x00, 0x10, 0x02, 0xAA, 0xAA];
    assert!(classify(&adv).is_none());
}

// ------------------------------------------------------------ SmartTag ----

/// SmartTag (Yu et al. §4.5.1 Fig. 6): 17 16 | 5A FD | byte0 | aging[3] |
/// privacy ID[8] | flags | reserved[3] | signature[4].
fn smarttag(byte0: u8, aging: [u8; 3], privacy_fill: u8) -> Vec<u8> {
    concat(&[
        &[0x17, 0x16, 0x5A, 0xFD, byte0],
        &aging,
        &[privacy_fill; 8],
        &[0x00, 0x00, 0x00, 0x00],
        &[0xBB; 4],
    ])
}

#[test]
fn smarttag_states() {
    let cases = [
        (0x11, SeparationState::Separated),    // premature offline
        (0x12, SeparationState::Separated),    // offline
        (0x13, SeparationState::Separated),    // overmature offline
        (0x14, SeparationState::NearOwner),    // paired
        (0x15, SeparationState::NearOwner),    // connected (one device)
        (0x16, SeparationState::NearOwner),    // connected (two devices)
        (0x10, SeparationState::NotIndicated), // undocumented value 0
        (0x17, SeparationState::NotIndicated), // undocumented value 7
    ];
    for (byte0, want) in cases {
        let adv = smarttag(byte0, [0, 0, 1], 0xAA);
        assert_eq!(adv.len(), 24);
        let c = classify(&adv).unwrap();
        assert_eq!(c.format(), TrackerFormat::SamsungSmartTag, "byte0 {byte0:#04x}");
        assert_eq!(c.state(), want, "byte0 {byte0:#04x}");
        assert_eq!(c.confidence(), Confidence::Medium);
        assert!(c.has_stable_fragment());
    }
}

#[test]
fn smarttag_undocumented_version_or_length_is_unknown() {
    let samsung = Selector::ServiceData16 { uuid: 0xFD5A };
    // Version 2 in the high nibble.
    let v2 = smarttag(0x22, [0, 0, 1], 0xAA);
    assert_eq!(
        classify(&v2).unwrap().format(),
        TrackerFormat::UnknownRegistered(samsung)
    );
    // Advertisement-type bit set.
    let t1 = smarttag(0x1A, [0, 0, 1], 0xAA);
    assert_eq!(
        classify(&t1).unwrap().format(),
        TrackerFormat::UnknownRegistered(samsung)
    );
    // 19-octet body.
    let mut short = smarttag(0x12, [0, 0, 1], 0xAA);
    short.pop();
    short[0] = 0x16;
    assert_eq!(
        classify(&short).unwrap().format(),
        TrackerFormat::UnknownRegistered(samsung)
    );
}

#[test]
fn smarttag_key_follows_privacy_id_not_aging_counter() {
    let salt = SessionSalt::new([0x11; 16]);
    let a = smarttag(0x12, [0, 0, 1], 0xAA);
    let b = smarttag(0x12, [0, 0, 2], 0xAA); // aging counter changed
    let c = smarttag(0x12, [0, 0, 1], 0xCC); // privacy ID changed
    let addr1 = [0x02, 0, 0, 0, 0, 0x01];
    let addr2 = [0x02, 0, 0, 0, 0, 0x02];
    let ka = CorrelationKey::derive(&salt, &classify(&a).unwrap(), &addr1);
    let kb = CorrelationKey::derive(&salt, &classify(&b).unwrap(), &addr2);
    let kc = CorrelationKey::derive(&salt, &classify(&c).unwrap(), &addr1);
    assert_eq!(ka, kb);
    assert_ne!(ka, kc);
}

// ---------------------------------------------------------------- Tile ----

#[test]
fn tile_has_no_state_and_uses_address() {
    // 07 16 ED FE 02 00 AA AA (UUID 0xFEED, synthetic body).
    let adv = [0x07, 0x16, 0xED, 0xFE, 0x02, 0x00, 0xAA, 0xAA];
    let c = classify(&adv).unwrap();
    assert_eq!(c.format(), TrackerFormat::Tile);
    assert_eq!(c.state(), SeparationState::NotIndicated);
    assert_eq!(c.confidence(), Confidence::Medium);
    assert!(!c.has_stable_fragment());
    // Empty body still carries the registered UUID.
    let empty = [0x03, 0x16, 0xED, 0xFE];
    assert_eq!(classify(&empty).unwrap().format(), TrackerFormat::Tile);
}

#[test]
fn tile_second_uuid_feec_has_no_state_low_confidence() {
    // 07 16 EC FE 02 00 AA AA (UUID 0xFEEC, also Tile, Inc. in the SIG
    // member UUID list; synthetic body).
    let adv = [0x07, 0x16, 0xEC, 0xFE, 0x02, 0x00, 0xAA, 0xAA];
    let c = classify(&adv).unwrap();
    assert_eq!(c.format(), TrackerFormat::Tile);
    assert_eq!(c.state(), SeparationState::NotIndicated);
    assert_eq!(c.confidence(), Confidence::Low);
    assert!(!c.has_stable_fragment());
    assert_eq!(CorrelationKey::basis_for(&c), KeyBasis::Address);
    // Same address and format as a 0xFEED sighting: same key (one Tile).
    let salt = SessionSalt::new([0x55; 16]);
    let feed = classify(&[0x07, 0x16, 0xED, 0xFE, 0x02, 0x00, 0xAA, 0xAA]).unwrap();
    let a = [0x02, 0, 0, 0, 0, 0x09];
    assert_eq!(
        CorrelationKey::derive(&salt, &c, &a),
        CorrelationKey::derive(&salt, &feed, &a)
    );
    // 0xFEEE (neighbouring UUID, not Tile) is not a tracker.
    assert!(classify(&[0x05, 0x16, 0xEE, 0xFE, 0x02, 0x00]).is_none());
}

// ---------------------------------------------------------------- FMDN ----

/// FMDN frame (Google FHN spec, Tables 16/17): Len | 16 | AA FE | frame type
/// | EID (20 or 32 octets, synthetic `fill`) | optional hashed flags.
fn fmdn(frame: u8, eid_len: usize, fill: u8, flags: Option<u8>) -> Vec<u8> {
    let extra = usize::from(flags.is_some());
    let len = u8::try_from(1 + 2 + 1 + eid_len + extra).unwrap();
    let mut v = vec![len, 0x16, 0xAA, 0xFE, frame];
    v.extend(std::iter::repeat(fill).take(eid_len));
    if let Some(f) = flags {
        v.push(f);
    }
    v
}

#[test]
fn fmdn_utp_is_separated_and_per_address() {
    for (eid_len, flags) in [(20, None), (20, Some(0x80)), (32, None), (32, Some(0x00))] {
        let adv = concat(&[&FLAGS, &fmdn(0x41, eid_len, 0xAA, flags)]);
        let c = classify(&adv).unwrap();
        assert_eq!(c.format(), TrackerFormat::GoogleFmdn);
        assert_eq!(c.state(), SeparationState::Separated);
        assert_eq!(c.confidence(), Confidence::High);
        // EID rotates in UTP while the address is fixed: address basis.
        assert!(!c.has_stable_fragment());
    }
    // Length octets match the spec tables: 0x18 / 0x19 / 0x24 / 0x25.
    assert_eq!(fmdn(0x41, 20, 0xAA, None)[0], 0x18);
    assert_eq!(fmdn(0x41, 20, 0xAA, Some(0))[0], 0x19);
    assert_eq!(fmdn(0x41, 32, 0xAA, None)[0], 0x24);
    assert_eq!(fmdn(0x41, 32, 0xAA, Some(0))[0], 0x25);
}

#[test]
fn fmdn_normal_state_not_indicated_low_with_eid_fragment() {
    // The FHN spec defines 0x40 only as "not in UTP"; it does not say the
    // tag is near its owner, so no state is assigned.
    for (eid_len, flags) in [(20, None), (20, Some(0x00)), (32, None), (32, Some(0x7F))] {
        let adv = fmdn(0x40, eid_len, 0xAA, flags);
        let c = classify(&adv).unwrap();
        assert_eq!(c.format(), TrackerFormat::GoogleFmdn);
        assert_eq!(c.state(), SeparationState::NotIndicated);
        assert_eq!(c.confidence(), Confidence::Low);
        assert!(!c.is_separated());
        assert!(c.has_stable_fragment());
    }
}

#[test]
fn fmdn_undocumented_lengths_are_unknown() {
    let fmdn_sel = Selector::ServiceData16 { uuid: 0xFEAA };
    for eid_len in [0, 19, 21, 25, 31, 33, 40] {
        let adv = fmdn(0x41, eid_len, 0xAA, None);
        let c = classify(&adv).unwrap();
        // eid_len 21 = 20-octet EID + 1 => same body length as "EID + flags".
        if eid_len == 21 || eid_len == 33 {
            assert_eq!(c.format(), TrackerFormat::GoogleFmdn, "eid_len {eid_len}");
        } else {
            assert_eq!(
                c.format(),
                TrackerFormat::UnknownRegistered(fmdn_sel),
                "eid_len {eid_len}"
            );
        }
    }
}

#[test]
fn eddystone_frames_are_not_trackers() {
    // Eddystone-UID: 03 03 AA FE | 17 16 AA FE 00 E7 | ns (10 x AA) | inst (6 x BB) | 00 00
    let uid = concat(&[
        &[0x03, 0x03, 0xAA, 0xFE],
        &[0x17, 0x16, 0xAA, 0xFE, 0x00, 0xE7],
        &[0xAA; 10],
        &[0xBB; 6],
        &[0x00, 0x00],
    ]);
    assert!(classify(&uid).is_none());
    // Eddystone-TLM (unencrypted, version 0): 11 16 AA FE 20 00 + 12 octets.
    let tlm = concat(&[&[0x11, 0x16, 0xAA, 0xFE, 0x20, 0x00], &[0x00; 12]]);
    assert!(classify(&tlm).is_none());
}

// ----------------------------------------------------- general negatives ----

#[test]
fn random_manufacturer_data_is_not_a_tracker() {
    // Company 0xFFFF (Bluetooth SIG: reserved for testing), synthetic body.
    let adv = concat(&[&FLAGS, &[0x05, 0xFF, 0xFF, 0xFF, 0x01, 0x02]]);
    assert!(classify(&adv).is_none());
    // Complete Local Name "TAG" only.
    assert!(classify(&[0x04, 0x09, b'T', b'A', b'G']).is_none());
}

#[test]
fn first_full_match_wins_over_unknown_marker() {
    // Unknown SmartTag version first, then a Tile structure.
    let adv = concat(&[
        &smarttag(0x22, [0, 0, 1], 0xAA),
        &[0x05, 0x16, 0xED, 0xFE, 0x02, 0x00],
    ]);
    assert_eq!(classify(&adv).unwrap().format(), TrackerFormat::Tile);
}

#[test]
fn tracker_bytes_inside_another_structure_are_not_matched() {
    // Length 0x05 makes `09 41 07 16 ED` one Complete Local Name structure;
    // the remaining `FE 02 00 AA AA` starts with Length 0xFE, which overruns
    // the input, so walking stops. The Tile-like octets are never framed as
    // a Service Data structure.
    let adv = [0x05, 0x09, 0x41, 0x07, 0x16, 0xED, 0xFE, 0x02, 0x00, 0xAA, 0xAA];
    assert!(classify(&adv).is_none());
}

#[test]
fn tracker_before_a_malformed_tail_is_still_found() {
    // Tile structure, then a truncated structure (Length 0x09, 1 octet left).
    let adv = [0x05, 0x16, 0xED, 0xFE, 0x02, 0x00, 0x09, 0xFF];
    assert_eq!(classify(&adv).unwrap().format(), TrackerFormat::Tile);
}

#[test]
fn zero_length_terminates_significant_part() {
    let adv = concat(&[&FLAGS, &[0x00], &[0x05, 0x16, 0xED, 0xFE, 0x02, 0x00]]);
    assert!(classify(&adv).is_none());
}

#[test]
fn candidate_debug_never_prints_payload() {
    let adv = find_my_full(0xAA, 0x00);
    let c = classify(&adv).unwrap();
    let s = format!("{c:?}");
    assert!(s.contains("AppleFindMy"));
    assert!(s.contains("fragment_len"));
    assert!(!s.contains("170"));
    assert!(!s.contains("0xaa") && !s.contains("0xAA"));
}

#[test]
fn find_my_key_survives_address_change_within_rotation() {
    let salt = SessionSalt::new([0x22; 16]);
    let adv = find_my_full(0xAA, 0x00);
    let c = classify(&adv).unwrap();
    let k1 = CorrelationKey::derive(&salt, &c, &[0xC0, 0, 0, 0, 0, 0x01]);
    let k2 = CorrelationKey::derive(&salt, &c, &[0xC0, 0, 0, 0, 0, 0x02]);
    assert_eq!(k1, k2);
    let other = find_my_full(0xBB, 0x00);
    let k3 = CorrelationKey::derive(&salt, &classify(&other).unwrap(), &[0xC0, 0, 0, 0, 0, 0x01]);
    assert_ne!(k1, k3);
}

#[test]
fn fmdn_utp_key_follows_address_not_eid() {
    let salt = SessionSalt::new([0x33; 16]);
    let addr = [0x40, 0, 0, 0, 0, 0x01];
    let a = fmdn(0x41, 20, 0xAA, None);
    let b = fmdn(0x41, 20, 0xBB, None); // EID rotated, address fixed in UTP
    let ka = CorrelationKey::derive(&salt, &classify(&a).unwrap(), &addr);
    let kb = CorrelationKey::derive(&salt, &classify(&b).unwrap(), &addr);
    assert_eq!(ka, kb);
}
