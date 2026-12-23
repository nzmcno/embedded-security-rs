//! Decoding through the public API: known answers, truncation, wrong lengths,
//! extended lengths, duplicates and hexadecimal input.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_thread_dataset_audit::{
    parse_dataset, parse_dataset_hex, Channel, Dataset, Element, Error, SecretStatus, Timestamp,
    MAX_DATASET_LEN,
};
use test_support::{extended_tlv, hex, tlv, Fields};

fn parse(fields: &Fields) -> Dataset {
    parse_dataset(&fields.encode()).unwrap()
}

/// OpenThread v2026.12.0, src/cli/README_DATASET.md:761. Decoded by hand; the
/// same page prints the values in lines 47 to 56.
const README_ACTIVE: &str = concat!(
    "0e080000000000010000", // active timestamp: 6 bytes seconds = 1, 2 bytes ticks and flag
    "000300000f",           // channel: page 0, 15
    "35060004001fffe0",     // channel mask: page 0, 4 bytes, channels 11 to 26
    "020839758ec8144b07fb", // extended PAN ID
    "0708fdf1f1add0797dc0", // mesh-local prefix fdf1:f1ad:d079:7dc0::/64
    "0510f366cec7a446bab978d90d27abe38f23", // network key
    "030f4f70656e5468726561642d35393338",   // "OpenThread-5938"
    "01025938",             // PAN ID
    "04103ca67c969efb0d0c74a4d8ee923b576c", // PSKc
    "0c0402a0f7f8",         // security policy: 0x02a0 = 672 hours, flags f7 f8
);

/// README_DATASET.md:768, a pending dataset.
const README_PENDING: &str = concat!(
    "0e080000000000010000",
    "33080000000000020000", // pending timestamp: 2 seconds
    "34040000b512",         // delay timer: 0xb512 = 46354 ms
    "000300001a",           // channel 26
    "35060004001fffe0",
    "0208a74182f4d3f4de41",
    "0708fd46c1b9e1595574",
    "0510ed916e454d96fd00184f10a6f5c9e1d3",
    "030f4f70656e5468726561642d62666638", // "OpenThread-bff8"
    "0102bff8",
    "0410264f78414adc683191863d968f72d1b7",
    "0c0402a0f7f8",
);

/// ESP-IDF v5.5.1, examples/openthread/ot_cli/README.md:102. The beacon bit of
/// the policy is still set here: flags ff f8.
const ESP_IDF_ACTIVE: &str = concat!(
    "0e080000000000010000",
    "0003000018", // channel 24
    "35060004001fffe0",
    "0208fe7bb701f5f1125d",
    "0708fd75cbde7c6647bd",
    "0510b3914792d44f45b6c7d76eb9306eec94",
    "030f4f70656e5468726561642d35383332", // "OpenThread-5832"
    "01025832",
    "0410e35c581af5029b054fc904a24c2b2770",
    "0c0402a0fff8",
);

#[test]
fn known_active_dataset() {
    let dataset = parse_dataset_hex(README_ACTIVE).unwrap();
    let one_second = Timestamp {
        seconds: 1,
        ticks: 0,
        authoritative: false,
    };
    assert_eq!(dataset.active_timestamp(), Some(one_second));
    assert_eq!(dataset.pending_timestamp(), None);
    assert_eq!(dataset.delay_timer_ms(), None);
    assert_eq!(dataset.channel(), Some(Channel { page: 0, number: 15 }));
    assert_eq!(dataset.wake_up_channel(), None);
    let mask = dataset.channel_mask().unwrap();
    assert_eq!(mask.channels_2_4_ghz(), 0x07FF_F800);
    assert_eq!(dataset.pan_id(), Some(0x5938));
    assert_eq!(
        dataset.extended_pan_id(),
        Some([0x39, 0x75, 0x8E, 0xC8, 0x14, 0x4B, 0x07, 0xFB])
    );
    let name = dataset.network_name().unwrap();
    assert_eq!(name.as_str(), Some("OpenThread-5938"));
    assert_eq!(
        dataset.mesh_local_prefix(),
        Some([0xFD, 0xF1, 0xF1, 0xAD, 0xD0, 0x79, 0x7D, 0xC0])
    );
    assert_eq!(dataset.network_key(), SecretStatus::DocumentedExample);
    assert_eq!(dataset.pskc(), SecretStatus::DocumentedExample);

    // The page prints this policy as "672 onrc 0".
    let policy = dataset.security_policy().unwrap();
    assert_eq!(policy.rotation_hours(), 672);
    assert!(policy.obtain_network_key_enabled());
    assert!(policy.native_commissioning_enabled());
    assert!(policy.legacy_routers_enabled());
    assert!(policy.external_commissioning_enabled());
    assert!(!policy.commercial_commissioning_enabled());
    assert!(!policy.autonomous_enrollment_enabled());
    assert!(!policy.network_key_provisioning_enabled());
    assert!(!policy.non_ccm_routers_enabled());
    assert_eq!(policy.version_threshold(), 0);

    assert_eq!(dataset.unknown_tlv_count(), 0);
    assert_eq!(dataset.extended_length_offset(), None);
}

#[test]
fn known_pending_dataset() {
    let dataset = parse_dataset_hex(README_PENDING).unwrap();
    assert_eq!(dataset.active_timestamp().unwrap().seconds, 1);
    assert_eq!(dataset.pending_timestamp().unwrap().seconds, 2);
    assert_eq!(dataset.delay_timer_ms(), Some(46_354));
    assert_eq!(dataset.channel().unwrap().number, 26);
    assert_eq!(dataset.pan_id(), Some(0xBFF8));
    assert_eq!(dataset.network_key(), SecretStatus::DocumentedExample);
    assert_eq!(dataset.pskc(), SecretStatus::DocumentedExample);
}

#[test]
fn known_esp_idf_dataset() {
    let dataset = parse_dataset_hex(ESP_IDF_ACTIVE).unwrap();
    assert_eq!(dataset.channel().unwrap().number, 24);
    assert_eq!(dataset.pan_id(), Some(0x5832));
    assert_eq!(dataset.network_key(), SecretStatus::DocumentedExample);
    assert_eq!(dataset.pskc(), SecretStatus::DocumentedExample);
    let policy = dataset.security_policy().unwrap();
    assert_eq!(policy.raw_flags(), [0xFF, 0xF8]);
    assert!(!policy.commercial_commissioning_enabled());
}

#[test]
fn synthetic_dataset_reads_back() {
    let dataset = parse(&Fields::PENDING);
    let active = Timestamp {
        seconds: 1_700_000_000,
        ticks: 12,
        authoritative: true,
    };
    assert_eq!(dataset.active_timestamp(), Some(active));
    assert_eq!(dataset.delay_timer_ms(), Some(300_000));
    assert_eq!(dataset.network_key(), SecretStatus::Set);
    assert_eq!(dataset.pskc(), SecretStatus::Set);
    assert_eq!(dataset.pan_id(), Fields::PENDING.pan_id);
    assert_eq!(dataset.extended_pan_id(), Fields::PENDING.extended_pan_id);
    assert_eq!(dataset.mesh_local_prefix(), Fields::PENDING.prefix);
}

#[test]
fn truncation_at_every_byte() {
    let bytes = Fields::PENDING.encode();
    // Offsets at which a TLV starts, found from the length bytes.
    let mut starts = vec![0];
    while let Some(&len) = bytes.get(starts[starts.len() - 1] + 1) {
        starts.push(starts[starts.len() - 1] + 2 + usize::from(len));
    }
    assert_eq!(starts.pop(), Some(bytes.len()));
    assert_eq!(starts.len(), 12);

    assert_eq!(parse_dataset(&[]).unwrap_err(), Error::Empty);
    for end in 1..bytes.len() {
        let result = parse_dataset(&bytes[..end]);
        if starts.contains(&end) {
            assert!(result.is_ok(), "cut at {end}");
        } else {
            let offset = *starts.iter().rfind(|start| **start < end).unwrap();
            assert_eq!(result.unwrap_err(), Error::Truncated { offset }, "cut at {end}");
        }
    }
}

#[test]
fn every_wrong_length_is_refused() {
    // Type, element, smallest and largest accepted length.
    for (tlv_type, element, min, max) in [
        (0, Element::Channel, 3, 3),
        (1, Element::PanId, 2, 2),
        (2, Element::ExtendedPanId, 8, 8),
        (3, Element::NetworkName, 0, 16),
        (4, Element::Pskc, 16, 16),
        (5, Element::NetworkKey, 16, 16),
        (7, Element::MeshLocalPrefix, 8, 8),
        (12, Element::SecurityPolicy, 3, 40),
        (14, Element::ActiveTimestamp, 8, 8),
        (51, Element::PendingTimestamp, 8, 8),
        (52, Element::DelayTimer, 4, 4),
    ] {
        for len in 0..=40 {
            // An unknown TLV in front, so that the offset is not 0.
            let mut bytes = tlv(200, &[]);
            bytes.extend(tlv(tlv_type, &vec![0x41; len]));
            let result = parse_dataset(&bytes);
            if (min..=max).contains(&len) {
                assert!(result.is_ok(), "{element} with {len} bytes");
            } else {
                let expected = Error::WrongLength { element, offset: 2 };
                assert_eq!(result.unwrap_err(), expected, "{element} with {len} bytes");
            }
        }
    }
}

#[test]
fn shortened_key_stops_the_decoding() {
    // The key's length byte says 14. Without the error, the last two bytes of
    // the key would be read as the type and length of an unknown TLV.
    let mut bytes = tlv(5, &[1; 14]);
    bytes.extend([0x66, 0x00]);
    let expected = Error::WrongLength {
        element: Element::NetworkKey,
        offset: 0,
    };
    assert_eq!(parse_dataset(&bytes).unwrap_err(), expected);
}

#[test]
fn malformed_channel_mask() {
    let cases: [&[u8]; 3] = [&[], &[0, 4, 0, 0], &[0, 2, 0, 0]];
    for value in cases {
        let mut bytes = tlv(200, &[]);
        bytes.extend(tlv(53, value));
        let expected = Error::MalformedChannelMask { offset: 2 };
        assert_eq!(parse_dataset(&bytes).unwrap_err(), expected);
    }
}

#[test]
fn duplicates_are_refused_for_known_and_unknown_types() {
    let pan = tlv(1, &[0x12, 0x35]);
    assert_eq!(
        parse_dataset(&[pan.clone(), pan].concat()).unwrap_err(),
        Error::DuplicateTlv { offset: 4 }
    );
    assert_eq!(
        parse_dataset(&[tlv(200, &[]), tlv(201, &[1]), tlv(200, &[2])].concat()).unwrap_err(),
        Error::DuplicateTlv { offset: 5 }
    );
    // A second network key, short form then extended form.
    let key = [0x41; 16];
    assert_eq!(
        parse_dataset(&[tlv(5, &key), extended_tlv(5, &key)].concat()).unwrap_err(),
        Error::DuplicateTlv { offset: 18 }
    );
}

#[test]
fn extended_length_form_is_decoded() {
    let mut bytes = tlv(200, &[]);
    bytes.extend(extended_tlv(1, &[0x59, 0x38]));
    bytes.extend(extended_tlv(5, &[0x41; 16]));
    bytes.extend(tlv(52, &[0, 0, 0, 9]));
    let dataset = parse_dataset(&bytes).unwrap();
    assert_eq!(dataset.extended_length_offset(), Some(2));
    assert_eq!(dataset.pan_id(), Some(0x5938));
    assert_eq!(dataset.network_key(), SecretStatus::Set);
    // The TLV after the extended ones is found.
    assert_eq!(dataset.delay_timer_ms(), Some(9));
}

#[test]
fn extended_length_beyond_the_end() {
    for bytes in [
        &[1, 0xFF][..],
        &[1, 0xFF, 0],
        &[1, 0xFF, 0, 2, 0x59],
        &[1, 0xFF, 0xFF, 0xFF, 0x59, 0x38],
    ] {
        let expected = Error::Truncated { offset: 0 };
        assert_eq!(parse_dataset(bytes).unwrap_err(), expected);
    }
}

#[test]
fn unknown_types_keep_type_offset_and_length_only() {
    let extra = [tlv(60, b"value"), tlv(255, &[])].concat();
    let fields = Fields {
        extra: &extra,
        ..Fields::CLEAN
    };
    let start = Fields::CLEAN.encode().len();
    let dataset = parse(&fields);
    let unknown: Vec<_> = dataset
        .unknown_tlvs()
        .map(|tlv| (tlv.tlv_type, tlv.offset, tlv.len))
        .collect();
    assert_eq!(unknown, [(60, start, 5), (255, start + 7, 0)]);
}

#[test]
fn wake_up_channel_needs_three_bytes() {
    let dataset = parse_dataset(&tlv(74, &[0, 0, 21])).unwrap();
    assert_eq!(dataset.wake_up_channel(), Some(Channel { page: 0, number: 21 }));
    assert_eq!(dataset.unknown_tlv_count(), 0);

    let dataset = parse_dataset(&tlv(74, &[0, 0, 21, 0])).unwrap();
    assert_eq!(dataset.wake_up_channel(), None);
    assert_eq!(dataset.unknown_tlv_count(), 1);
}

#[test]
fn length_limit() {
    // Two bytes of header in front of the value.
    assert!(parse_dataset(&tlv(200, &[0; MAX_DATASET_LEN - 2])).is_ok());
    let too_long = tlv(200, &[0; MAX_DATASET_LEN - 1]);
    assert_eq!(too_long.len(), MAX_DATASET_LEN + 1);
    assert_eq!(parse_dataset(&too_long).unwrap_err(), Error::TooLong);
    assert_eq!(parse_dataset_hex(&hex(&too_long)).unwrap_err(), Error::TooLong);
    assert_eq!(parse_dataset(&[0; 100_000]).unwrap_err(), Error::TooLong);
}

#[test]
fn hexadecimal_text() {
    let lower = hex(&Fields::CLEAN.encode());
    let expected = format!("{:?}", parse(&Fields::CLEAN));
    for text in [
        lower.clone(),
        lower.to_uppercase(),
        format!("{lower}\r\n"),
        format!(" \t{lower} "),
    ] {
        assert_eq!(format!("{:?}", parse_dataset_hex(&text).unwrap()), expected);
    }
}

#[test]
fn hexadecimal_errors() {
    for (text, error) in [
        ("", Error::Empty),
        (" \n", Error::Empty),
        ("0", Error::OddHexLength),
        ("01025", Error::OddHexLength),
        ("01g2", Error::InvalidHexDigit { position: 2 }),
        // Offsets count from the start of the text, before trimming.
        ("  0x0102", Error::InvalidHexDigit { position: 3 }),
        ("0102 5938", Error::InvalidHexDigit { position: 4 }),
        ("0102\u{e9}", Error::InvalidHexDigit { position: 4 }),
        // What ot-ctl prints after the dataset does not belong to it.
        ("01025938\nDone", Error::InvalidHexDigit { position: 8 }),
        // Offsets of structural errors count dataset bytes, not digits.
        ("c8000102", Error::Truncated { offset: 2 }),
    ] {
        assert_eq!(parse_dataset_hex(text).unwrap_err(), error, "{text:?}");
    }
}
