//! One frame at a time.

mod common;

use common::*;
use embedded_sec_wmbus_metadata::{
    analyze, probe_framing, Authentication, CrcStatus, Direction, EncryptedPart, Error, Evidence,
    FindingCode, FragmentPosition, Framing, LinkEncryption, Protection, Report, SecurityMode,
    Severity, UnknownReason,
};

fn read(frame: &[u8]) -> Report {
    analyze(frame, Framing::CrcRemoved)
}

fn codes(report: &Report) -> Vec<FindingCode> {
    report.findings.iter().map(|finding| finding.code).collect()
}

fn mode_5(blocks: u16, data: &[u8]) -> Report {
    read(&sent(&short_header(1, 0x0500 | (blocks << 4), data)))
}

#[test]
fn mode_0_is_clear() {
    let report = read(&sent(&short_header(1, 0, &[0xAA; 7])));
    assert_eq!(report.protection, Protection::Clear);
    assert_eq!(report.encrypted, EncryptedPart::Nothing);
    assert_eq!(report.authentication, Authentication::Absent);
    assert_eq!(report.security_mode(), Some(SecurityMode::None));
    assert_eq!(codes(&report), [FindingCode::ApplicationDataNotEncrypted]);
    assert_eq!(report.findings.worst(), Some(Severity::High));
}

#[test]
fn no_header_is_clear_and_has_no_mode() {
    for ci in [0x78, 0x79] {
        let report = read(&sent(&[ci, 0xAA, 0xAA]));
        assert_eq!(report.protection, Protection::Clear);
        assert_eq!(report.security_mode(), None);
        assert!(report.findings.contains(FindingCode::ApplicationDataNotEncrypted));
    }
}

#[test]
fn protocols_that_can_protect_themselves() {
    // DLMS, SML and security transfer, each with mode 0.
    for ci in [0x7D, 0x7F, 0xC4] {
        let mut upper = short_header(1, 0, &[0xAA; 7]);
        upper[0] = ci;
        let report = read(&sent(&upper));
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::ApplicationProtocol));
        assert_eq!(report.encrypted, EncryptedPart::Unknown);
        assert_eq!(report.authentication, Authentication::NotVisible);
        assert_eq!(codes(&report), [FindingCode::ApplicationProtectionNotJudged]);
        // With mode 5 the transport layer decides.
        let mut upper = short_header(1, 0x0510, &cipher(16, 1));
        upper[0] = ci;
        assert_eq!(read(&sent(&upper)).protection, Protection::EncryptedOnly);
    }
}

#[test]
fn mode_5_encrypts_but_does_not_authenticate() {
    // One block, and "all" with two blocks.
    for (blocks, len) in [(1, 16), (15, 32)] {
        let report = mode_5(blocks, &cipher(len, 1));
        assert_eq!(report.protection, Protection::EncryptedOnly);
        assert_eq!(report.encrypted, EncryptedPart::All);
        assert_eq!(codes(&report), [FindingCode::NoMessageAuthentication]);
    }
}

#[test]
fn mode_5_with_zero_blocks_is_clear() {
    let report = mode_5(0, &[0xAA; 16]);
    assert_eq!(report.protection, Protection::Clear);
    assert_eq!(codes(&report), [FindingCode::ApplicationDataNotEncrypted]);
}

#[test]
fn clear_data_behind_the_encrypted_part() {
    let mut data = cipher(16, 1);
    data.extend_from_slice(&[0xAA, 0xAA, 0x2F]);
    let report = mode_5(1, &data);
    assert_eq!(report.protection, Protection::Partial);
    assert_eq!(report.encrypted, EncryptedPart::Part { encrypted: 16, clear: 3 });
    assert!(report.findings.contains(FindingCode::PartlyEncrypted));

    // Only filler behind it: nothing is disclosed.
    let mut data = cipher(16, 1);
    data.extend_from_slice(&[0x2F; 3]);
    let report = mode_5(1, &data);
    assert_eq!(report.protection, Protection::EncryptedOnly);
    assert!(!report.findings.contains(FindingCode::PartlyEncrypted));
}

#[test]
fn configuration_that_does_not_fit() {
    // Two blocks stated, one there.
    let report = mode_5(2, &cipher(16, 1));
    assert!(report.findings.contains(FindingCode::ConfigurationInconsistent));
    // "All" or one block, but not a whole number of blocks: CBC cannot give that.
    for (blocks, len) in [(15, 17), (15, 5), (1, 15)] {
        let report = mode_5(blocks, &cipher(len, 1));
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::Contradiction));
        assert!(report.findings.contains(FindingCode::ConfigurationInconsistent));
    }
    // Mode 0 with a block count.
    let report = read(&sent(&short_header(1, 0x0010, &[0xAA; 16])));
    assert_eq!(report.protection, Protection::Clear);
    assert!(report.findings.contains(FindingCode::ConfigurationInconsistent));
}

#[test]
fn clear_text_that_claims_to_be_encrypted() {
    let mut data = vec![0xAA; 16];
    data[0] = 0x2F;
    data[1] = 0x2F;
    let report = mode_5(1, &data);
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::Contradiction));
    assert!(report.findings.contains(FindingCode::PlaintextMarkerVisible));
    // One filler byte alone is no marker.
    data[1] = 0xAA;
    assert_eq!(mode_5(1, &data).protection, Protection::EncryptedOnly);
}

#[test]
fn mode_7_with_code_and_counter() {
    let report = read(&mode_7(5, 1));
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);
    assert_eq!(report.authentication, Authentication::CodePresent { bytes: 8 });
    assert_eq!(report.message_counter().map(|counter| counter.get()), Some(5));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mode_7_without_the_authentication_layer() {
    let mut data = vec![0x10];
    data.extend(cipher(16, 1));
    let report = read(&sent(&short_header(1, 0x0710, &data)));
    assert_eq!(report.protection, Protection::EncryptedOnly);
    assert_eq!(codes(&report), [FindingCode::AuthenticationLayerIncomplete]);
}

#[test]
fn mode_7_without_data() {
    // "All blocks", but nothing behind the extension.
    let report = read(&sent(&short_header(1, 0x07F0, &[0x10])));
    assert_eq!(report.protection, Protection::NoApplicationData);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mode_7_without_counter() {
    // Flags 0x2400: control and code, no counter.
    let mut upper = vec![0x90, 11, 0x00, 0x24, 0x05];
    upper.extend_from_slice(&[0xC0; 8]);
    let mut data = vec![0x10];
    data.extend(cipher(16, 1));
    upper.extend(short_header(1, 0x0710, &data));
    let report = read(&sent(&upper));
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);
    assert_eq!(codes(&report), [FindingCode::AuthenticationLayerIncomplete]);
}

#[test]
fn short_and_unknown_authentication() {
    // Type 4: four bytes.
    let mut upper = vec![0x90, 7, 0x00, 0x24, 0x04, 0xC0, 0xC0, 0xC0, 0xC0];
    upper.extend(short_header(1, 0x0510, &cipher(16, 1)));
    let report = read(&sent(&upper));
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);
    assert_eq!(codes(&report), [FindingCode::ShortAuthenticationCode]);

    // Type 3 is reserved.
    upper[4] = 0x03;
    let report = read(&sent(&upper));
    assert_eq!(report.authentication, Authentication::NotVisible);
    assert_eq!(report.protection, Protection::EncryptedAuthenticationNotVisible);
    assert_eq!(codes(&report), [FindingCode::AuthenticationTypeNotJudged]);

    // Type 5 means eight bytes, but there are four.
    upper[4] = 0x05;
    assert_eq!(
        codes(&read(&sent(&upper))),
        [FindingCode::AuthenticationLayerInconsistent, FindingCode::ShortAuthenticationCode]
    );
}

#[test]
fn clear_data_with_a_code_is_still_clear() {
    let mut upper = authentication_layer(5);
    upper.extend(short_header(1, 0, &[0xAA; 4]));
    let report = read(&sent(&upper));
    assert_eq!(report.protection, Protection::Clear);
    assert_eq!(report.authentication, Authentication::CodePresent { bytes: 8 });
}

/// Mode 10: extension, counter, `encrypted` bytes, `clear` bytes, tag.
fn read_mode_10(configuration: u16, extension: u16, encrypted: usize, clear: usize) -> Report {
    let mut data = extension.to_le_bytes().to_vec();
    data.extend_from_slice(&7u32.to_le_bytes());
    data.extend(cipher(encrypted, 1));
    data.extend(vec![0xAA; clear]);
    data.extend_from_slice(&[0xC0; 8]);
    read(&sent(&short_header(1, configuration, &data)))
}

#[test]
fn mode_10() {
    // Bit 13 set, mode 10, all encrypted; OO = 01, key derivation 01.
    let report = read_mode_10(0x2AFF, 0x0110, 20, 0);
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);
    assert_eq!(report.authentication, Authentication::TagPresent { bytes: 8 });
    assert_eq!(report.message_counter().map(|counter| counter.get()), Some(7));
    assert!(report.findings.is_empty());

    let report = read_mode_10(0x2A14, 0x0110, 20, 3);
    assert_eq!(report.protection, Protection::Partial);
    assert_eq!(report.encrypted, EncryptedPart::Part { encrypted: 20, clear: 3 });

    // Another tag length, or no counter bit: the layout is not known.
    for (configuration, extension) in [(0x2AFF, 0x0210), (0x0AFF, 0x0110)] {
        let report = read_mode_10(configuration, extension, 20, 0);
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::SecurityMode));
        assert_eq!(codes(&report), [FindingCode::ModeNotJudged]);
    }
}

#[test]
fn mode_10_with_key_version_and_cut_tag() {
    // Extension bit 6: a key version, then counter 7, 4 bytes, tag.
    let mut data = vec![0x50, 0x01, 0x03, 7, 0, 0, 0];
    data.extend(cipher(4, 1));
    data.extend_from_slice(&[0xC0; 8]);
    let report = read(&sent(&short_header(1, 0x2A04, &data)));
    assert_eq!(report.encrypted, EncryptedPart::All);
    assert_eq!(report.message_counter().map(|counter| counter.get()), Some(7));

    // Counter, then only seven bytes: no room for the tag.
    let cut = [0x10, 0x01, 7, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7];
    let report = read(&sent(&short_header(1, 0x2AFF, &cut)));
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::Malformed));
}

#[test]
fn mode_13_only_for_application_data_records() {
    // Protocol type, record type, major version and length of the record. Four
    // bytes follow the record header.
    let tls = |protocol: u8, record: u8, major: u8, length: u8| {
        let mut data = vec![protocol, record, major, 0x03, 0x00, length];
        data.extend(cipher(4, 1));
        read(&sent(&short_header(1, 0x0DFF, &data)))
    };
    let report = tls(1, 23, 3, 4);
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);
    assert_eq!(report.authentication, Authentication::Tls);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    // Another protocol type, a handshake (22), another version, a record that is
    // longer than the frame, and bytes behind a record that are no record.
    for report in
        [tls(0, 23, 3, 4), tls(1, 22, 3, 4), tls(1, 23, 0, 4), tls(1, 23, 3, 5), tls(1, 23, 3, 3)]
    {
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::SecurityMode));
        assert_eq!(codes(&report), [FindingCode::ModeNotJudged]);
    }
}

#[test]
fn mode_13_with_several_records_and_in_a_first_fragment() {
    // Two records of two bytes each.
    let mut data = vec![0x01];
    for _ in 0..2 {
        data.extend_from_slice(&[23, 3, 3, 0, 2, 0x81, 0x81]);
    }
    let report = read(&sent(&short_header(1, 0x0DFF, &data)));
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);

    // First fragment: flags 0x4001. The record has 256 bytes, four are here.
    let mut upper = vec![0x90, 2, 0x01, 0x40];
    let mut data = vec![0x01, 23, 3, 3, 1, 0];
    data.extend(cipher(4, 1));
    upper.extend(short_header(1, 0x0DFF, &data));
    let report = read(&sent(&upper));
    assert_eq!(report.authentication, Authentication::NotVisible);
    assert_eq!(report.protection, Protection::EncryptedAuthenticationNotVisible);
}

#[test]
fn obsolete_modes() {
    for (configuration, mode) in [(0x0210, 2), (0x0310, 3), (0x0410, 4)] {
        let report = read(&sent(&short_header(1, configuration, &cipher(16, 1))));
        assert_eq!(report.protection, Protection::Obsolete);
        let first = report.findings.iter().next().expect("a finding");
        assert_eq!(first.code, FindingCode::ObsoleteMode);
        assert_eq!(first.evidence, Evidence::Value(mode));
    }
}

#[test]
fn modes_that_are_not_judged() {
    for mode in [1u16, 6, 8, 9, 11, 12, 14, 15, 16, 31] {
        let report = read(&sent(&short_header(1, mode << 8, &cipher(16, 1))));
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::SecurityMode));
        assert_eq!(codes(&report), [FindingCode::ModeNotJudged], "mode {mode}");
        assert_eq!(report.authentication, Authentication::NotVisible);
    }
}

#[test]
fn unknown_ci_fields() {
    // Manufacturer specific, unknown, and an extended link layer out of order.
    for upper in [&[0xA2, 1, 2][..], &[0x86, 1, 2], &[0x8C, 0x20, 1, 0x8C, 0x20, 1]] {
        let report = read(&sent(upper));
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::CiField));
        assert_eq!(codes(&report), [FindingCode::CiNotJudged]);
    }
}

#[test]
fn service_data_and_no_data() {
    let report = read(&sent(&[0x74, 1, 0, 0, 0, 0xAA]));
    assert_eq!(report.protection, Protection::ClearServiceData);
    assert_eq!(codes(&report), [FindingCode::ServiceDataNotEncrypted]);
    assert_eq!(report.findings.worst(), Some(Severity::Info));

    // Pure transport layer, and an extended link layer with nothing behind it.
    for upper in [&[0x8A, 1, 0, 0, 0][..], &[0x8C, 0x20, 1]] {
        let report = read(&sent(upper));
        assert_eq!(report.protection, Protection::NoApplicationData);
        assert!(report.findings.is_empty());
    }
    // Data behind a CI field that announces none.
    let report = read(&sent(&[0x8A, 1, 0, 0, 0, 0xAA]));
    assert_eq!(report.protection, Protection::Clear);
}

#[test]
fn link_encryption() {
    // Session number 0x2000_0100: AES-CTR.
    let mut upper = vec![0x8D, 0x20, 1, 0x00, 0x01, 0x00, 0x20];
    upper.extend(cipher(12, 1));
    let report = read(&sent(&upper));
    assert_eq!(report.protection, Protection::EncryptedAuthenticationNotVisible);
    assert_eq!(codes(&report), [FindingCode::LinkEncryptionWithoutAuthentication]);
    assert_eq!(report.security_mode(), None);

    // Encryption value 2 is unknown.
    upper[6] = 0x40;
    let report = read(&sent(&upper));
    assert_eq!(report.extended_link.unwrap().encryption(), LinkEncryption::Unknown(2));
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::LinkEncryption));
    assert_eq!(codes(&report), [FindingCode::LinkEncryptionNotJudged]);

    // Value 0: payload CRC, then the next layer in clear.
    let mut upper = vec![0x8D, 0x20, 1, 0x00, 0x01, 0x00, 0x00, 0xEE, 0xEE];
    upper.extend(short_header(1, 0, &[0xAA]));
    assert_eq!(read(&sent(&upper)).protection, Protection::Clear);

    // Encrypted, but only the payload CRC is there.
    let report = read(&sent(&[0x8D, 0x20, 1, 0, 1, 0, 0x20, 0xEE, 0xEE]));
    assert_eq!(report.protection, Protection::NoApplicationData);
}

#[test]
fn fragments() {
    // First fragment: flags 0x7801 (more, control, length, counter).
    let mut upper = vec![0x90, 9, 0x01, 0x78, 0x65, 5, 0, 0, 0, 0x00, 0x02];
    let mut data = vec![0x10];
    data.extend(cipher(21, 1));
    upper.extend(short_header(1, 0x07F0, &data));
    let report = read(&sent(&upper));
    assert_eq!(report.authentication, Authentication::InLastFragment);
    assert_eq!(report.protection, Protection::EncryptedAuthenticationNotVisible);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    // Last fragment: flags 0x0402 with a code. The header is not repeated.
    let mut upper = vec![0x90, 10, 0x02, 0x04];
    upper.extend_from_slice(&[0xC0; 8]);
    upper.extend(cipher(9, 1));
    let report = read(&sent(&upper));
    let layer = report.authentication_layer.expect("layer");
    assert_eq!(layer.fragment, FragmentPosition::Last);
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::Fragment));
    assert_eq!(codes(&report), [FindingCode::FragmentNotJudged]);

    // Last fragment without a code: flags 0x0003. In mode 10 the tag is at the end
    // of the data, so this is not "no authentication".
    let mut upper = vec![0x90, 2, 0x03, 0x00];
    upper.extend(cipher(17, 1));
    let report = read(&sent(&upper));
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::Fragment));
    assert_eq!(report.authentication, Authentication::NotVisible);

    // Middle fragment: flags 0x4002.
    let mut upper = vec![0x90, 2, 0x02, 0x40];
    upper.extend(cipher(9, 1));
    let report = read(&sent(&upper));
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::Fragment));
    assert_eq!(report.authentication, Authentication::NotVisible);
}

#[test]
fn wired_meter_behind_an_adapter() {
    let mut upper = vec![0x72];
    upper.extend_from_slice(&METER_IN_HEADER);
    upper.extend_from_slice(&[1, 0, 0, 0, 0xAA]);
    let report = read(&frame(RSP_UD, ADAPTER, &upper));
    assert_eq!(report.protection, Protection::Clear);
    assert_eq!(
        codes(&report),
        [FindingCode::ApplicationDataNotEncrypted, FindingCode::DataFromAnotherDevice]
    );
    assert_eq!(report.meter_address().map(|meter| meter.to_link_bytes()), Some(METER));
    assert!(report.link.unwrap().sender.device_type().is_adapter());
    // The meter sends for itself: no such finding.
    let report = read(&frame(RSP_UD, METER, &upper));
    assert!(!report.findings.contains(FindingCode::DataFromAnotherDevice));
}

#[test]
fn status_of_the_meter() {
    // Low power, permanent error, alarm and a manufacturer bit.
    let mut upper = short_header(1, 0x0510, &cipher(16, 1));
    upper[2] = 0b0010_1111;
    let report = read(&sent(&upper));
    assert_eq!(
        codes(&report)[1..],
        [
            FindingCode::MeterReportsLowPower,
            FindingCode::MeterReportsPermanentError,
            FindingCode::MeterReportsAlarm,
            FindingCode::MeterReportsManufacturerStatus,
        ]
    );

    // Temporary error and application error.
    upper[2] = 0b0001_0010;
    assert_eq!(
        codes(&read(&sent(&upper)))[1..],
        [FindingCode::MeterReportsTemporaryError, FindingCode::MeterReportsApplicationError]
    );

    // The same byte in a command to the meter is not a status.
    upper[0] = 0x5A;
    let report = read(&frame(0x53, METER, &upper));
    assert_eq!(report.direction(), Direction::ToMeter);
    assert_eq!(report.meter_status(), None);
    assert_eq!(report.meter_address(), None);
    assert_eq!(codes(&report), [FindingCode::NoMessageAuthentication]);

    // C field and CI field disagree: the status is not read.
    let report = read(&frame(SND_NR, METER, &upper));
    assert_eq!(report.direction(), Direction::Unknown);
    assert!(report.findings.contains(FindingCode::DirectionConflict));
    assert_eq!(report.meter_status(), None);
}

#[test]
fn unusual_addresses() {
    let mut local = METER;
    local[1] |= 0x80;
    let report = read(&frame(SND_NR, local, &[0x8C, 0x20, 1]));
    assert_eq!(codes(&report), [FindingCode::AddressNotUnique]);
    let mut hexadecimal = METER;
    hexadecimal[2] = 0xFA;
    let report = read(&frame(SND_NR, hexadecimal, &[0x8C, 0x20, 1]));
    assert_eq!(codes(&report), [FindingCode::AddressUnusual]);
}

#[test]
fn all_framings_give_the_same_judgement() {
    for plain in [
        sent(&short_header(1, 0, &[0xAA; 30])),
        sent(&short_header(1, 0x05F0, &cipher(160, 1))),
        mode_7(5, 1),
    ] {
        let bare = read(&plain);
        let a = analyze(&format_a(&plain), Framing::FormatA);
        let b = analyze(&format_b(&plain), Framing::FormatB);
        assert_eq!(bare.crc, CrcStatus::RemovedByReceiver);
        for report in [a, b] {
            assert_eq!(report.crc, CrcStatus::Valid);
            assert_eq!(report.protection, bare.protection);
            assert_eq!(report.encrypted, bare.encrypted);
            assert_eq!(report.transport, bare.transport);
            assert_eq!(report.findings, bare.findings);
        }
        assert_eq!(probe_framing(&format_a(&plain)), Framing::FormatA);
        assert_eq!(probe_framing(&format_b(&plain)), Framing::FormatB);
        assert_eq!(probe_framing(&plain), Framing::Unknown);
    }
}

#[test]
fn wrong_framing_never_looks_fine() {
    let plain = mode_7(5, 1);
    let (a, b) = (format_a(&plain), format_b(&plain));
    for (bytes, framing) in [
        (&a, Framing::CrcRemoved),
        (&a, Framing::FormatB),
        (&b, Framing::CrcRemoved),
        (&b, Framing::FormatA),
        (&plain, Framing::FormatA),
        (&plain, Framing::FormatB),
    ] {
        let report = analyze(bytes, framing);
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::Malformed));
        assert_eq!(report.link, None);
        let contradicted = report.findings.contains(FindingCode::FramingContradicted);
        assert_eq!(contradicted, framing == Framing::CrcRemoved);
        assert!(!report.findings.is_empty());
    }
}

#[test]
fn unknown_framing_reads_only_the_first_block() {
    let report = analyze(&format_a(&mode_7(5, 1)), Framing::Unknown);
    assert_eq!(report.protection, Protection::Unknown(UnknownReason::Framing));
    assert_eq!(report.crc, CrcStatus::NotChecked);
    assert_eq!(report.link.unwrap().sender.to_link_bytes(), METER);
    assert_eq!(report.ci, None);
    assert_eq!(codes(&report), [FindingCode::FramingUnknown]);
}

#[test]
fn damaged_crc_hides_everything() {
    let mut bytes = format_a(&mode_7(5, 1));
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let report = analyze(&bytes, Framing::FormatA);
    assert_eq!(report.link, None);
    assert_eq!(codes(&report), [FindingCode::CrcMismatch]);
}

#[test]
fn trailing_bytes_are_reported_and_ignored() {
    let mut bytes = format_a(&mode_7(5, 1));
    bytes.extend_from_slice(&[0x55, 0x66]);
    let report = analyze(&bytes, Framing::FormatA);
    assert_eq!(report.protection, Protection::EncryptedWithAuthentication);
    assert_eq!(codes(&report), [FindingCode::TrailingBytes]);
}

#[test]
fn cut_input_and_cut_content() {
    let plain = mode_7(5, 1);
    // The radio delivered too little.
    for len in 0..plain.len() {
        let report = read(&plain[..len]);
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::Malformed), "{len}");
        assert!(report.findings.contains(FindingCode::FrameMalformed));
    }
    // The length byte agrees, but a header is incomplete: up to the end of the
    // configuration field extension there is no data and no judgement.
    let headers = 10 + 17 + 5 + 1;
    for len in 11..headers {
        let mut short = plain[..len].to_vec();
        short[0] = u8::try_from(len - 1).unwrap();
        let report = read(&short);
        assert_eq!(report.protection, Protection::Unknown(UnknownReason::Malformed), "{len}");
        assert_eq!(
            report.findings.iter().next().map(|finding| finding.evidence),
            Some(Evidence::Error(Error::HeaderTruncated))
        );
    }
}

#[test]
fn debug_shows_no_identifiers() {
    // Number 87654321 and counter 0x5A5A5A5A = 1515870810.
    let sender = [0x21, 0x04, 0x21, 0x43, 0x65, 0x87, 0x01, 0x07];
    let mut upper = authentication_layer(0x5A5A_5A5A);
    upper.extend(short_header(1, 0, &[0xAA; 4]));
    let report = read(&frame(SND_NR, sender, &upper));
    let text = format!("{report:?}");
    // Bytes of the number in decimal: 33, 67, 101, 135.
    for secret in ["87654321", "1515870810", "33, 67", "135, 101", "170"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert!(text.contains("<redacted>"));
}
