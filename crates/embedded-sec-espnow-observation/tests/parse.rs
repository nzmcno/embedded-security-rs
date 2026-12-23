//! Classification of single frames.

mod common;

use common::*;
use embedded_sec_espnow_observation::{
    inspect_frame, ActionFrame, Address3, Content, EspNowInfo, Fcs, Field, FrameError, Issues,
    MacAddr, ProtectedGuess, ProtectedInfo, Version, ELEMENT_WALK_LIMIT,
};

fn inspect(frame: &[u8]) -> ActionFrame {
    inspect_frame(frame, Fcs::Absent).expect("a readable action frame")
}

fn espnow(frame: &[u8]) -> (EspNowInfo, Issues) {
    let frame = inspect(frame);
    match frame.content {
        Content::EspNow(info) => (info, frame.issues),
        other => panic!("not ESP-NOW: {other:?}"),
    }
}

fn protected_info(frame: &[u8]) -> ProtectedInfo {
    match inspect(frame).content {
        Content::Protected(info) => info,
        other => panic!("not protected: {other:?}"),
    }
}

/// Written out octet by octet, independent of the helpers.
const BROADCAST_V1: [u8; 44] = [
    0xd0, 0x00, // Frame Control: type 0, subtype 13, no flags
    0x00, 0x00, // Duration
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Address 1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x0a, // Address 2
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Address 3
    0xe0, 0x0c, // Sequence Control 0x0ce0: fragment 0, sequence 0x0ce = 206
    0x7f, 0x18, 0xfe, 0x34, // category, OUI
    0x01, 0x02, 0x03, 0x04, // random value
    0xdd, 0x0a, 0x18, 0xfe, 0x34, 0x04, 0x01, // element, length 10 = 5 + 5
    0x5a, 0x5a, 0x5a, 0x5a, 0x5a, // body
];

#[test]
fn every_field_of_a_plain_frame() {
    let frame = inspect(&BROADCAST_V1);
    assert_eq!(frame.receiver, MacAddr::BROADCAST);
    assert_eq!(frame.sender, A);
    assert_eq!(frame.address3, Address3::Broadcast);
    assert_eq!(frame.sequence, 206);
    assert_eq!(frame.fragment, 0);
    assert!(!frame.retry);
    assert!(!frame.protected_bit);
    assert_eq!(frame.issues, Issues::NONE);
    let (info, _) = espnow(&BROADCAST_V1);
    assert_eq!(info.random_value, 0x0102_0304);
    assert_eq!(info.version, Version::V1);
    assert_eq!(info.elements, 1);
    assert_eq!(info.body_len, 5);
    assert_eq!(info.trailing_len, 0);
    // The helper builds the same octets.
    assert_eq!(plain(A, ALL, 206, 0x0102_0304), BROADCAST_V1);
}

#[test]
fn every_truncation() {
    for len in 0..BROADCAST_V1.len() {
        let result = inspect_frame(&BROADCAST_V1[..len], Fcs::Absent);
        let field = match len {
            0..=1 => Field::FrameControl,
            2..=3 => Field::Duration,
            4..=9 => Field::Address1,
            10..=15 => Field::Address2,
            16..=21 => Field::Address3,
            22..=23 => Field::SequenceControl,
            24 => Field::Category,
            25..=27 => Field::OrganizationId,
            28..=31 => Field::RandomValue,
            _ => {
                // The elements start at 32. OUI, type and version need the
                // octets 34 to 38.
                let frame = result.expect("classified");
                match frame.content {
                    Content::EspressifOther { first_type } => {
                        assert!(len <= 38, "length {len}");
                        // Type 4 is ESP-NOW and never reported as another type.
                        assert_eq!(first_type, None);
                        assert_eq!(frame.issues.is_empty(), len == 32, "length {len}");
                    }
                    Content::EspNow(info) => {
                        assert!(len >= 39, "length {len}");
                        assert_eq!(usize::from(info.body_len), len - 39);
                        assert!(frame.issues.contains(Issues::ELEMENT_TRUNCATED));
                    }
                    other => panic!("length {len}: {other:?}"),
                }
                continue;
            }
        };
        assert_eq!(result, Err(FrameError::Truncated { field }), "length {len}");
    }
}

#[test]
fn fcs_is_removed_only_if_announced() {
    let mut frame = BROADCAST_V1.to_vec();
    frame.extend([0x11, 0x22, 0x33, 0x44]);
    assert_eq!(
        inspect_frame(&frame, Fcs::Present),
        inspect_frame(&BROADCAST_V1, Fcs::Absent)
    );
    // Not announced: 4 trailing octets.
    let (info, issues) = espnow(&frame);
    assert_eq!(info.trailing_len, 4);
    assert_eq!(issues, Issues::TRAILING_BYTES);
    // Announced, but not there.
    for len in 0..4 {
        assert_eq!(
            inspect_frame(&frame[..len], Fcs::Present),
            Err(FrameError::Truncated { field: Field::Fcs })
        );
    }
}

#[test]
fn other_frames_are_rejected() {
    let mut frame = BROADCAST_V1;
    for (octet, frame_type, subtype) in [
        (0x80, 0, 8),  // beacon
        (0xc0, 0, 12), // deauthentication
        (0xd4, 1, 13), // acknowledgement
        (0x08, 2, 0),  // data
        (0x00, 0, 0),  // association request, or the start of a radiotap header
    ] {
        frame[0] = octet;
        assert_eq!(
            inspect_frame(&frame, Fcs::Absent),
            Err(FrameError::NotAction {
                frame_type,
                subtype
            })
        );
    }
    frame[0] = 0xd1;
    assert_eq!(
        inspect_frame(&frame, Fcs::Absent),
        Err(FrameError::UnsupportedProtocolVersion(1))
    );
}

#[test]
fn deviations_in_the_header() {
    let mut frame = BROADCAST_V1;
    frame[0] = 0xe0; // subtype 14
    assert_eq!(espnow(&frame).1, Issues::ACTION_NO_ACK);

    for flags in [0x01, 0x02, 0x03] {
        let mut frame = BROADCAST_V1;
        frame[1] = flags;
        assert_eq!(espnow(&frame).1, Issues::DS_BITS);
    }

    let mut frame = BROADCAST_V1;
    frame[1] = 0x04; // More Fragments
    assert_eq!(espnow(&frame).1, Issues::FRAGMENTED);

    for sender in [[0x03, 0, 0, 0, 0, 0x0a], [0; 6]] {
        let mut frame = BROADCAST_V1;
        frame[10..16].copy_from_slice(&sender);
        assert_eq!(espnow(&frame).1, Issues::INVALID_SENDER);
    }
}

#[test]
fn a_later_fragment_cannot_be_classified() {
    let mut frame = BROADCAST_V1;
    frame[22] = 0xe1; // fragment 1
    let frame = inspect(&frame);
    assert_eq!(frame.fragment, 1);
    assert_eq!(frame.sequence, 206);
    assert_eq!(frame.content, Content::Fragment);
    assert!(frame.issues.contains(Issues::FRAGMENTED));
}

#[test]
fn ht_control_is_skipped() {
    let mut frame = BROADCAST_V1[..24].to_vec();
    frame[1] = 0x80; // +HTC/Order
    frame.extend([1, 2, 3, 4]);
    frame.extend(&BROADCAST_V1[24..]);
    let (info, issues) = espnow(&frame);
    assert_eq!(info.body_len, 5);
    assert!(issues.is_empty());
    assert_eq!(
        inspect_frame(&frame[..26], Fcs::Absent),
        Err(FrameError::Truncated {
            field: Field::HtControl
        })
    );
}

#[test]
fn address_3() {
    for (octets, expected) in [
        (ALL, Address3::Broadcast),
        (B, Address3::Receiver), // seen with ESP8266 senders
        (A, Address3::Sender),
        (C, Address3::Other),
    ] {
        let mut frame = plain(A, B, 1, 1);
        frame[16..22].copy_from_slice(&octets.octets());
        let frame = inspect(&frame);
        assert_eq!(frame.address3, expected);
        assert!(frame.issues.is_empty());
    }
    // Receiver and Address 3 both broadcast: documented value first.
    assert_eq!(inspect(&plain(A, ALL, 1, 1)).address3, Address3::Broadcast);
}

#[test]
fn other_vendor_and_category() {
    let mut frame = BROADCAST_V1;
    frame[24] = 4; // public action
    assert_eq!(
        inspect(&frame).content,
        Content::OtherAction {
            category: 4,
            oui: None
        }
    );
    let mut frame = BROADCAST_V1;
    frame[27] = 0x35;
    assert_eq!(
        inspect(&frame).content,
        Content::OtherAction {
            category: 127,
            oui: Some([0x18, 0xfe, 0x35])
        }
    );
    let mut frame = BROADCAST_V1;
    frame[37] = 1; // element type
    assert_eq!(
        inspect(&frame).content,
        Content::EspressifOther {
            first_type: Some(1)
        }
    );
}

#[test]
fn body_length_limits() {
    for len in [0, 1, 249, 250] {
        let frame = with_elements(A, B, 0, 1, 1, &[element(1, len)]);
        let (info, issues) = espnow(&frame);
        assert_eq!(usize::from(info.body_len), len);
        assert!(issues.is_empty(), "length {len}: {issues}");
    }
}

/// Version 2 elements; "more data" (0x10) on all but the last.
fn split(lengths: &[usize]) -> Vec<Vec<u8>> {
    let last = lengths.len().saturating_sub(1);
    lengths
        .iter()
        .enumerate()
        .map(|(index, len)| element(if index == last { 0x02 } else { 0x12 }, *len))
        .collect()
}

#[test]
fn version_2_with_several_elements() {
    // 1470 = 5 * 250 + 220
    let longest = split(&[250, 250, 250, 250, 250, 220]);
    let (info, issues) = espnow(&with_elements(A, B, 0, 1, 1, &longest));
    assert_eq!(info.version, Version::V2);
    assert_eq!(info.elements, 6);
    assert_eq!(info.body_len, 1470);
    assert!(issues.is_empty(), "{issues}");

    // 1490 was allowed by ESP-IDF v5.4; 1491 never was.
    let early = split(&[250, 250, 250, 250, 250, 240]);
    assert!(espnow(&with_elements(A, B, 0, 1, 1, &early)).1.is_empty());
    let long = split(&[250, 250, 250, 250, 250, 241]);
    let (info, issues) = espnow(&with_elements(A, B, 0, 1, 1, &long));
    assert_eq!(info.body_len, 1491);
    assert_eq!(issues, Issues::BODY_TOO_LONG);

    let seven = split(&[1; 7]);
    let (info, issues) = espnow(&with_elements(A, B, 0, 1, 1, &seven));
    assert_eq!(info.elements, 7);
    assert_eq!(issues, Issues::TOO_MANY_ELEMENTS);
}

#[test]
fn more_data_bit() {
    let cases: [(&[u8], Issues); 4] = [
        (&[0x02], Issues::NONE),
        (&[0x12], Issues::MORE_DATA_MISMATCH), // announces more, none follows
        (&[0x02, 0x02], Issues::MORE_DATA_MISMATCH), // announces none, one follows
        (&[0x12, 0x02], Issues::NONE),
    ];
    for (octets, expected) in cases {
        let elements: Vec<Vec<u8>> = octets.iter().map(|octet| element(*octet, 3)).collect();
        let (_, issues) = espnow(&with_elements(A, B, 0, 1, 1, &elements));
        assert_eq!(issues, expected, "{octets:02x?}");
    }
}

#[test]
fn versions_and_reserved_bits() {
    let issues = |octet| espnow(&with_elements(A, B, 0, 1, 1, &[element(octet, 3)])).1;
    // Bits 4 to 7 are reserved in version 1.0, bits 5 to 7 in version 2.0.
    for bit in [0x10, 0x20, 0x40, 0x80] {
        assert_eq!(issues(0x01 | bit), Issues::RESERVED_BITS);
    }
    for bit in [0x20, 0x40, 0x80] {
        assert_eq!(issues(0x02 | bit), Issues::RESERVED_BITS);
    }
    for value in [0u8, 3, 15] {
        let frame = with_elements(A, B, 0, 1, 1, &[element(value, 3)]);
        let (info, issues) = espnow(&frame);
        assert_eq!(info.version, Version::Unknown(value));
        assert!(info.versions.has_unknown());
        assert!(issues.is_empty());
    }

    let two_v1 = [element(1, 3), element(1, 3)];
    let (info, issues) = espnow(&with_elements(A, B, 0, 1, 1, &two_v1));
    assert_eq!(info.elements, 2);
    assert_eq!(issues, Issues::EXTRA_ELEMENT);

    let mixed = [element(1, 3), element(2, 3)];
    let (info, issues) = espnow(&with_elements(A, B, 0, 1, 1, &mixed));
    assert_eq!(info.version, Version::V1);
    assert!(info.versions.contains(Version::V2));
    assert_eq!(issues, Issues::MIXED_VERSIONS);
}

#[test]
fn damaged_and_foreign_elements() {
    // Length 4: OUI and type, but no version.
    let short = vec![221, 4, 0x18, 0xfe, 0x34, 4];
    let frame = inspect(&with_elements(A, B, 0, 1, 1, &[short]));
    assert_eq!(frame.content, Content::EspressifOther { first_type: None });
    assert_eq!(frame.issues, Issues::ELEMENT_TOO_SHORT);

    // A foreign element in front does not hide the ESP-NOW element.
    let foreign = vec![221, 5, 0x02, 0x00, 0x00, 4, 1];
    let (info, issues) = espnow(&with_elements(A, B, 0, 1, 1, &[foreign, element(1, 3)]));
    assert_eq!(info.elements, 1);
    assert_eq!(issues, Issues::FOREIGN_ELEMENT);

    // Another element ID in front ends the walk: visible, not silent.
    let frame = inspect(&with_elements(A, B, 0, 1, 1, &[vec![0, 0], element(1, 3)]));
    assert_eq!(frame.content, Content::EspressifOther { first_type: None });
    assert_eq!(frame.issues, Issues::TRAILING_BYTES);
}

#[test]
fn the_element_walk_is_bounded() {
    let mut elements = vec![vec![221, 3, 0x02, 0x00, 0x00]; ELEMENT_WALK_LIMIT];
    elements.push(element(1, 3));
    let frame = inspect(&with_elements(A, B, 0, 1, 1, &elements));
    assert_eq!(frame.content, Content::EspressifOther { first_type: None });
    assert!(frame.issues.contains(Issues::TOO_MANY_ELEMENTS));

    elements.remove(0);
    let (info, _) = espnow(&with_elements(A, B, 0, 1, 1, &elements));
    assert_eq!(info.elements, 1);
}

#[test]
fn guess_for_protected_frames() {
    let info = protected_info(&protected(A, B, 1, 0x0605_0403_0201));
    assert_eq!(info.guess, ProtectedGuess::Likely);
    assert_eq!(info.content_len, Some(20));
    let header = info.header.expect("a CCMP header");
    assert_eq!(header.packet_number, 0x0605_0403_0201);
    assert_eq!(header.key_id, 3);

    for key_id in 0..3 {
        let info = protected_info(&protected_with(A, B, 0, 1, 1, key_id, 20));
        assert_eq!(info.guess, ProtectedGuess::Possible);
    }
    // 15 octets are the shortest possible ESP-NOW content.
    let info = protected_info(&protected_with(A, B, 0, 1, 1, 3, 15));
    assert_eq!(info.guess, ProtectedGuess::Likely);
    let info = protected_info(&protected_with(A, B, 0, 1, 1, 3, 14));
    assert_eq!(info.guess, ProtectedGuess::CannotTell);
}

#[test]
fn protected_frames_that_say_nothing() {
    // ESP-NOW does not protect group frames.
    let info = protected_info(&protected(A, ALL, 1, 1));
    assert_eq!(info.guess, ProtectedGuess::CannotTell);
    // Address 3 is the receiver, as between a station and its access point.
    let mut frame = protected(A, B, 1, 1);
    frame[16..22].copy_from_slice(&B.octets());
    assert_eq!(protected_info(&frame).guess, ProtectedGuess::CannotTell);
    // No valid CCMP header.
    let mut frame = protected(A, B, 1, 1);
    frame[26] = 1;
    let info = protected_info(&frame);
    assert_eq!(info.guess, ProtectedGuess::CannotTell);
    assert_eq!(info.header, None);
    // Nothing after the header.
    let info = protected_info(&header(A, B, PROTECTED, 1));
    assert_eq!(info.guess, ProtectedGuess::CannotTell);
    assert_eq!(info.content_len, None);
}

#[test]
fn protected_bit_on_a_readable_body() {
    let frame = with_elements(A, B, PROTECTED, 1, 1, &[element(1, 5)]);
    let (info, issues) = espnow(&frame);
    assert_eq!(info.body_len, 5);
    assert_eq!(issues, Issues::PROTECTED_BUT_READABLE);
    assert!(inspect(&frame).protected_bit);
}

#[test]
fn debug_output_has_no_body_and_no_full_address() {
    let sender = MacAddr::new([0x02, 0, 0, 0xab, 0xcd, 0xef]);
    let text = format!("{:?}", inspect(&plain(sender, B, 1, 1)));
    // 0x5a = 90 is the body filler, 0xcd = 205 an address octet.
    for secret in ["5a", "90", "cd", "205"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}
