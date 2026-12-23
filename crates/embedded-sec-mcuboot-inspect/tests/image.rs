//! Header and TLV records of image files.

mod common;

use common::*;
use embedded_sec_mcuboot_inspect::{
    inspect, tlvs, Content, Context, EncryptionKind, Error, Finding, HashKind, NextBoot, Severity,
    SignatureKind, Signing, TlvArea, TlvKind, TlvValue, TrailerNotChecked, TrailerStatus,
};

#[test]
fn signed_image() {
    let data = Image::signed().build();
    assert_eq!(data.len(), SIGNED_END);
    let report = inspect(&data, &image_context()).unwrap();
    assert_eq!(codes(&report), [""; 0]);
    assert_eq!(report.content, Content::Image);
    assert_eq!(report.signing, Signing::SignaturePresent);
    assert_eq!(
        report.trailer,
        TrailerStatus::NotChecked(TrailerNotChecked::ImageOnly)
    );
    assert_eq!(report.next_boot, NextBoot::Undetermined);
    assert_eq!(report.header.unwrap().version.to_string(), "1.2.3+4");

    let summary = report.tlvs.unwrap();
    assert!(summary.complete);
    assert_eq!((summary.count, summary.protected_count), (4, 1));
    assert_eq!(summary.signature, Some(SignatureKind::Ecdsa));
    assert_eq!(summary.hash, Some(HashKind::Sha256));
    assert_eq!(summary.encryption, None);
    assert_eq!(summary.security_counter, Some(5));
}

#[test]
fn without_a_statement_the_trailer_is_reported_as_not_checked() {
    let data = Image::signed().build();
    let report = inspect(&data, &Context::new()).unwrap();
    assert_eq!(codes(&report), ["TRAILER_NOT_CHECKED"]);
    assert_eq!(report.findings.max_severity(), Some(Severity::Info));
}

#[test]
fn hash_only_and_unsigned() {
    // What `imgtool sign` without a key writes.
    let mut image = Image::signed();
    image.unprotected = vec![hash()];
    let result = report(&image);
    assert_eq!(result.signing, Signing::HashOnly);
    assert_eq!(codes(&result), ["HASH_ONLY"]);
    assert_eq!(result.findings.max_severity(), Some(Severity::High));

    image.unprotected.clear();
    let result = report(&image);
    assert_eq!(result.signing, Signing::Unsigned);
    assert_eq!(codes(&result), ["UNSIGNED"]);

    // A key hash is no signature.
    image.unprotected = vec![hash(), key_hash()];
    assert_eq!(report(&image).signing, Signing::HashOnly);
}

#[test]
fn hash_missing() {
    let mut image = Image::signed();
    image.unprotected = vec![key_hash(), ecdsa()];
    assert_eq!(codes(&report(&image)), ["HASH_MISSING"]);
}

#[test]
fn a_known_low_byte_does_not_make_a_known_type() {
    let mut image = Image::signed();
    image.unprotected[0] = record(0x0110, &marker(32));
    let result = report(&image);
    assert_eq!(result.tlvs.unwrap().hash, None);
    assert_eq!(
        codes(&result),
        ["TLV_NOT_ON_ALLOW_LIST", "UNKNOWN_TLVS", "HASH_MISSING"]
    );

    image.unprotected = vec![hash(), key_hash(), record(0x0122, &marker(70))];
    assert_eq!(report(&image).signing, Signing::HashOnly);
}

#[test]
fn security_counter_missing_zero_and_unprotected() {
    let mut image = Image::signed();
    image.protected.clear();
    assert_eq!(codes(&report(&image)), ["SECURITY_COUNTER_MISSING"]);

    image.protected = vec![counter(0)];
    let result = report(&image);
    assert_eq!(codes(&result), ["SECURITY_COUNTER_ZERO"]);
    assert_eq!(result.tlvs.unwrap().security_counter, Some(0));

    image.protected.clear();
    image.unprotected.push(counter(9));
    let result = report(&image);
    assert_eq!(
        codes(&result),
        ["TLV_NOT_ON_ALLOW_LIST", "SECURITY_COUNTER_UNPROTECTED"]
    );
    assert_eq!(result.tlvs.unwrap().security_counter, None);
}

#[test]
fn the_first_protected_counter_counts() {
    let mut image = Image::signed();
    image.protected = vec![counter(5), counter(9)];
    let result = report(&image);
    assert_eq!(result.tlvs.unwrap().security_counter, Some(5));
    assert_eq!(codes(&result), ["SECURITY_COUNTER_DUPLICATE"]);

    image.protected = vec![counter(5)];
    image.unprotected.push(counter(9));
    let result = report(&image);
    assert_eq!(result.tlvs.unwrap().security_counter, Some(5));
    assert!(codes(&result).contains(&"SECURITY_COUNTER_UNPROTECTED"));
    assert!(codes(&result).contains(&"SECURITY_COUNTER_DUPLICATE"));

    // MCUboot refuses the first one because of its length and does not look at the second.
    image.unprotected.pop();
    image.protected = vec![record(COUNTER, &[1, 0]), counter(9)];
    let result = report(&image);
    assert_eq!(result.tlvs.unwrap().security_counter, None);
    assert_eq!(
        codes(&result),
        ["TLV_LENGTH_UNEXPECTED", "SECURITY_COUNTER_DUPLICATE"]
    );
}

#[test]
fn dependencies() {
    // Image 1, at least version 2.3.4+5.
    let dependency = record(DEPENDENCY, &[1, 0, 0, 0, 2, 3, 4, 0, 5, 0, 0, 0]);
    let mut image = Image::signed();
    image.protected.push(dependency.clone());
    let data = image.build();
    let result = report(&image);
    assert_eq!(codes(&result), [""; 0]);
    assert_eq!(result.tlvs.unwrap().dependency_count, 1);
    let found = tlvs(&data, &image_context())
        .unwrap()
        .find(|tlv| tlv.kind == TlvKind::Dependency)
        .unwrap();
    assert_eq!(found.area, TlvArea::Protected);
    let TlvValue::Dependency { image: 1, version } = found.value else {
        panic!("{:?}", found.value);
    };
    assert_eq!(version.to_string(), "2.3.4+5");

    let mut image = Image::signed();
    image.unprotected.push(dependency);
    let result = report(&image);
    assert_eq!(result.tlvs.unwrap().dependency_count, 0);
    assert_eq!(
        codes(&result),
        ["TLV_NOT_ON_ALLOW_LIST", "DEPENDENCY_UNPROTECTED"]
    );
}

#[test]
fn signatures_need_a_key_in_front() {
    let mut image = Image::signed();
    image.unprotected = vec![hash(), ecdsa()];
    assert_eq!(codes(&report(&image)), ["KEY_ID_MISSING"]);

    // The key is used up by the first signature of the same type.
    image.unprotected = vec![hash(), key_hash(), ecdsa(), ecdsa()];
    let result = report(&image);
    assert_eq!(codes(&result), ["KEY_ID_MISSING", "MULTIPLE_SIGNATURES"]);
    assert!(result
        .findings
        .iter()
        .any(|finding| *finding == Finding::KeyIdMissing { count: 1 }));

    // A bootloader for ECDSA skips the Ed25519 record and keeps the key.
    image.unprotected = vec![
        hash(),
        key_hash(),
        record(ED25519, &marker(64)),
        ecdsa(),
    ];
    let result = report(&image);
    assert_eq!(codes(&result), ["MULTIPLE_SIGNATURES"]);
    assert_eq!(result.tlvs.unwrap().signature, Some(SignatureKind::Ed25519));
}

#[test]
fn signature_types_with_a_remark() {
    let mut image = Image::signed();
    image.unprotected[2] = record(RSA2048, &marker(256));
    assert_eq!(codes(&report(&image)), ["RSA_2048_SIGNATURE"]);
    image.unprotected[2] = record(ECDSA224, &marker(60));
    assert_eq!(codes(&report(&image)), ["OBSOLETE_SIGNATURE_TYPE"]);
    // Also behind a good signature.
    image.unprotected = vec![
        hash(),
        key_hash(),
        ecdsa(),
        key_hash(),
        record(RSA2048, &marker(256)),
    ];
    assert_eq!(
        codes(&report(&image)),
        ["RSA_2048_SIGNATURE", "MULTIPLE_SIGNATURES"]
    );
}

#[test]
fn pure_signatures() {
    let signature = || [key_hash(), record(ED25519, &marker(64))];
    let with = |front: Vec<Vec<u8>>| {
        let mut image = Image::signed();
        image.unprotected = front;
        image.unprotected.extend(signature());
        report(&image)
    };
    assert_eq!(
        codes(&with(vec![hash(), record(PURE, &[1])])),
        ["PURE_SIGNATURE"]
    );
    assert_eq!(codes(&with(vec![record(PURE, &[1])])), ["PURE_SIGNATURE"]);
    assert_eq!(
        codes(&with(vec![record(PURE, &[0])])),
        ["HASH_MISSING", "PURE_MARKER_INVALID"]
    );
    // The first marker counts.
    assert_eq!(
        codes(&with(vec![hash(), record(PURE, &[2]), record(PURE, &[1])])),
        ["PURE_MARKER_INVALID"]
    );
    assert_eq!(
        codes(&with(vec![hash(), record(PURE, &[1, 1])])),
        ["TLV_LENGTH_UNEXPECTED", "PURE_MARKER_INVALID"]
    );
}

#[test]
fn more_than_one_hash() {
    let mut image = Image::signed();
    image.unprotected.push(record(0x11, &marker(48)));
    let result = report(&image);
    assert_eq!(codes(&result), ["MULTIPLE_HASHES"]);
    assert_eq!(result.tlvs.unwrap().hash, Some(HashKind::Sha256));
}

#[test]
fn encryption_flag_and_key() {
    let mut image = Image::signed();
    image.flags = AES128;
    assert_eq!(
        codes(&report(&image)),
        ["ENCRYPTED_NOT_CHECKED", "ENCRYPTED_WITHOUT_KEY"]
    );

    image.unprotected.push(record(ENC_KW, &marker(24)));
    let result = report(&image);
    assert_eq!(codes(&result), ["ENCRYPTED_NOT_CHECKED"]);
    assert_eq!(
        result.tlvs.unwrap().encryption,
        Some(EncryptionKind::AesKeyWrap)
    );

    // Key for AES-128, flag for AES-256.
    image.flags = AES256;
    assert_eq!(
        codes(&report(&image)),
        ["ENCRYPTED_NOT_CHECKED", "TLV_LENGTH_UNEXPECTED"]
    );

    image.flags = 0;
    assert_eq!(codes(&report(&image)), ["KEY_WITHOUT_ENCRYPTED_FLAG"]);

    image.flags = AES128 | AES256;
    image.unprotected.push(record(ENC_KW, &marker(40)));
    assert_eq!(
        codes(&report(&image)),
        [
            "ENCRYPTION_FLAGS_CONFLICT",
            "ENCRYPTED_NOT_CHECKED",
            "MULTIPLE_ENCRYPTION_KEYS"
        ]
    );
}

#[test]
fn compression_flag_and_records() {
    let mut image = Image::signed();
    image.flags = LZMA2;
    assert_eq!(codes(&report(&image)), ["COMPRESSION_INCONSISTENT"]);
    image
        .protected
        .push(record(DECOMP_SIZE, &4096u32.to_le_bytes()));
    assert_eq!(codes(&report(&image)), ["COMPRESSION_INCONSISTENT"]);
    image.protected.push(record(DECOMP_SHA, &marker(32)));
    assert_eq!(codes(&report(&image)), [""; 0]);
    image.flags = 0;
    assert_eq!(codes(&report(&image)), ["COMPRESSION_INCONSISTENT"]);
}

#[test]
fn header_remarks() {
    let mut image = Image::signed();
    // Both LZMA flags, NON_BOOTABLE, PIC and an unknown bit.
    image.flags = 0x0600 | 0x10 | 0x1 | 0x8000_0000;
    image.version = [0, 0, 0, 0, 7, 0, 0, 0];
    let mut data = image.build();
    data[28] = 1;
    let result = inspect(&data, &image_context()).unwrap();
    assert_eq!(
        codes(&result),
        [
            "COMPRESSION_FLAGS_CONFLICT",
            "NON_BOOTABLE",
            "PIC_FLAG",
            "UNKNOWN_FLAGS",
            "VERSION_ZERO",
            "HEADER_PADDING",
            "COMPRESSION_INCONSISTENT"
        ]
    );
}

#[test]
fn vendor_and_unknown_records_in_the_protected_area() {
    let mut image = Image::signed();
    image.protected.push(record(0x00A0, &marker(7)));
    image.protected.push(record(0x0099, &marker(3)));
    assert_eq!(codes(&report(&image)), ["UNKNOWN_TLVS", "VENDOR_TLVS"]);
}

/// Report for the bytes of the signed image after `change`.
fn changed(change: impl Fn(&mut Vec<u8>)) -> embedded_sec_mcuboot_inspect::Report {
    let mut data = Image::signed().build();
    change(&mut data);
    inspect(&data, &image_context()).unwrap()
}

#[test]
fn damaged_framing_is_undetermined() {
    let cases: [(&str, fn(&mut Vec<u8>)); 8] = [
        ("HEADER_SIZE_INVALID", |data| data[8] = 31),
        ("SIZE_OVERFLOW", |data| data[12..16].fill(0xFF)),
        ("TRUNCATED", |data| data[13] = 0x10),
        ("TLV_AREA_MISSING", |data| data[96] = 0),
        ("TLV_AREA_MISSING", |data| data[108] = 0),
        ("PROTECTED_SIZE_MISMATCH", |data| data[10] = 0),
        ("PROTECTED_SIZE_MISMATCH", |data| data[98] = 13),
        // Length of the last record: header at 184, length at 186.
        ("TLV_MALFORMED", |data| data[186] = 71),
    ];
    for (code, change) in cases {
        let result = changed(change);
        assert_eq!(codes(&result), [code, "SIGNATURE_UNDETERMINED"], "{code}");
        assert_eq!(result.signing, Signing::Undetermined);
        assert_eq!(result.findings.max_severity(), Some(Severity::High));
    }
}

#[test]
fn header_states_a_protected_area_that_is_not_there() {
    let mut image = Image::signed();
    image.protected.clear();
    let mut data = image.build();
    data[10] = 12;
    let result = inspect(&data, &image_context()).unwrap();
    assert!(result.findings.iter().any(|finding| *finding
        == Finding::ProtectedSizeMismatch {
            header: 12,
            area: 0
        }));
}

#[test]
fn total_below_the_info_header() {
    let mut image = Image::signed();
    image.unprotected.clear();
    let mut data = image.build();
    data[110] = 0; // total of the unprotected area
    let result = inspect(&data, &image_context()).unwrap();
    // The bytes of the info header that the total leaves out lie behind the image.
    assert_eq!(
        codes(&result),
        ["TLV_TOTAL_INVALID", "UNSIGNED", "TRAILING_DATA"]
    );
}

#[test]
fn record_over_the_area_border() {
    // The length of the counter (at 102) covers the info header behind it as well.
    let data = {
        let mut data = Image::signed().build();
        data[102] = 8;
        data
    };
    let result = inspect(&data, &image_context()).unwrap();
    assert_eq!(
        codes(&result),
        [
            "TLV_CROSSES_AREAS",
            "TLV_LENGTH_UNEXPECTED",
            "SECURITY_COUNTER_UNPROTECTED"
        ]
    );
    assert_eq!(result.signing, Signing::SignaturePresent);
    assert_eq!(result.tlvs.unwrap().security_counter, None);

    let first = tlvs(&data, &image_context()).unwrap().next().unwrap();
    assert!(first.crosses_areas);
    assert_eq!((first.offset, first.len), (104, 8));
}

#[test]
fn empty_record_at_the_end_of_the_protected_area() {
    let mut image = Image::signed();
    image.protected.push(record(0x00A0, &[]));
    let data = image.build();
    let last = tlvs(&data, &image_context()).unwrap().nth(1).unwrap();
    // As in MCUboot: the position of the contents decides.
    assert_eq!(last.kind, TlvKind::Vendor(0x00A0));
    assert_eq!(last.area, TlvArea::Unprotected);
    assert!(!last.crosses_areas);
    // The records behind it are still read.
    assert_eq!(tlvs(&data, &image_context()).unwrap().count(), 5);
}

#[test]
fn other_contents() {
    let legacy = changed(|data| data[0] = 0x3C);
    assert_eq!(codes(&legacy), ["LEGACY_MAGIC"]);
    let big_endian = changed(|data| data[..4].reverse());
    assert_eq!(codes(&big_endian), ["BIG_ENDIAN_IMAGE"]);
    let other = changed(|data| data[0] = 0);
    assert_eq!(codes(&other), ["UNKNOWN_CONTENT"]);
    for result in [legacy, big_endian, other] {
        assert_eq!(result.signing, Signing::Undetermined);
        assert_eq!(result.header, None);
        assert_eq!(result.tlvs, None);
    }

    let erased = inspect(&[0xFF; 64], &image_context()).unwrap();
    assert_eq!(codes(&erased), ["NO_IMAGE"]);
    assert!(tlvs(&[0xFF; 64], &image_context()).is_none());
}

#[test]
fn data_around_the_image() {
    let result = changed(|data| data.extend([0xFF, 0x00, 0xFF, 0x41]));
    assert!(result.findings.iter().any(|finding| *finding
        == Finding::TrailingData {
            offset: 259,
            bytes: 2
        }));
    assert_eq!(codes(&changed(|data| data.extend([0xFF; 9]))), [""; 0]);

    let mut data = vec![0xFF; 16];
    data[3] = 0;
    data.extend(Image::signed().build());
    let context = image_context().with_image_offset(16);
    let result = inspect(&data, &context).unwrap();
    assert_eq!(codes(&result), ["LEADING_DATA"]);
    assert_eq!(result.signing, Signing::SignaturePresent);
    let first = tlvs(&data, &context).unwrap().next().unwrap();
    assert_eq!(first.offset, 16 + 104);
}

#[test]
fn slot_size_of_an_image_file() {
    let data = Image::signed().build();
    let end = u32::try_from(SIGNED_END).unwrap();
    // The input is cut to the stated slot, which does not hold the image.
    let small = inspect(&data, &image_context().with_slot_size(end - 1)).unwrap();
    assert_eq!(
        codes(&small),
        [
            "INPUT_BEYOND_SLOT",
            "IMAGE_EXCEEDS_SLOT",
            "SIGNATURE_UNDETERMINED"
        ]
    );
    let large = inspect(&data, &image_context().with_slot_size(end)).unwrap();
    assert_eq!(codes(&large), [""; 0]);
}

#[test]
fn too_short_for_a_header() {
    let data = Image::signed().build();
    assert_eq!(
        inspect(&data[..31], &Context::new()),
        Err(Error::Truncated {
            needed: 32,
            actual: 31
        })
    );
    assert_eq!(
        inspect(&data, &Context::new().with_image_offset(250)),
        Err(Error::Truncated {
            needed: 282,
            actual: 258
        })
    );
    assert!(inspect(&data, &Context::new().with_image_offset(u32::MAX)).is_err());
}

#[test]
fn a_signature_that_covers_itself_is_none() {
    let mut image = Image::signed();
    image.protected.push(ecdsa());
    image.unprotected = vec![hash(), key_hash()];
    let result = report(&image);
    assert_eq!(result.signing, Signing::Undetermined);
    assert_eq!(result.tlvs.unwrap().signature_count, 1);
    assert_eq!(
        codes(&result),
        [
            "RECORD_COVERS_ITSELF",
            "SIGNATURE_UNDETERMINED",
            "KEY_ID_MISSING"
        ]
    );
    assert!(result.findings.iter().any(|finding| *finding
        == Finding::RecordCoversItself {
            count: 1,
            offset: 112
        }));

    // The same record made 4 bytes longer, so that it takes in the second info header.
    // Its header is at 96 + 4 + 8 = 108, its length at 110.
    let mut data = image.build();
    data[110] = 74;
    let result = inspect(&data, &image_context()).unwrap();
    assert_eq!(result.signing, Signing::Undetermined);
    assert!(codes(&result).contains(&"TLV_CROSSES_AREAS"));

    // A second signature in the right place counts.
    image.unprotected.push(ecdsa());
    assert_eq!(report(&image).signing, Signing::SignaturePresent);
}

#[test]
fn a_hash_that_covers_itself() {
    let mut image = Image::signed();
    image.protected.push(hash());
    image.unprotected = vec![key_hash(), ecdsa()];
    let result = report(&image);
    assert_eq!(codes(&result), ["RECORD_COVERS_ITSELF"]);
    assert_eq!(result.signing, Signing::SignaturePresent);
}

#[test]
fn a_signature_with_an_impossible_length_is_none() {
    for signature in [
        record(ECDSA, &[]),
        record(ECDSA, &marker(129)),
        record(ED25519, &marker(63)),
        record(RSA2048, &marker(255)),
    ] {
        let mut image = Image::signed();
        image.unprotected[2] = signature;
        let result = report(&image);
        assert_eq!(result.signing, Signing::Undetermined);
        assert!(codes(&result).contains(&"TLV_LENGTH_UNEXPECTED"));
        assert!(codes(&result).contains(&"SIGNATURE_UNDETERMINED"));
        // A possible one behind it counts.
        image.unprotected.push(key_hash());
        image.unprotected.push(ecdsa());
        assert_eq!(report(&image).signing, Signing::SignaturePresent);
    }
}
