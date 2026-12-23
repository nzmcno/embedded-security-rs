//! Every finding present and absent, with its code and severity.

#[path = "../src/test_support.rs"]
mod test_support;

use embedded_sec_thread_dataset_audit::{
    audit_dataset_bytes, audit_dataset_hex, Error, FindingKind, Findings, Policy, Severity,
    MAX_FINDINGS,
};
use test_support::{extended_tlv, hex, tlv, Fields, ALL_CHANNELS};
use Severity::{High, Info, Low, Medium};

/// Codes and severities in the order of detection.
fn audit(fields: &Fields, policy: &Policy) -> Vec<(&'static str, Severity)> {
    let findings: Findings<MAX_FINDINGS> = audit_dataset_bytes(&fields.encode(), policy);
    assert_eq!(findings.dropped(), 0);
    findings
        .iter()
        .map(|finding| (finding.kind.code(), finding.severity))
        .collect()
}

fn active(fields: &Fields) -> Vec<(&'static str, Severity)> {
    audit(fields, &Policy::active())
}

fn pending(fields: &Fields) -> Vec<(&'static str, Severity)> {
    audit(fields, &Policy::pending())
}

fn key(hex_digits: &str) -> [u8; 16] {
    u128::from_str_radix(hex_digits, 16).unwrap().to_be_bytes()
}

#[test]
fn clean_datasets_have_no_findings() {
    assert_eq!(active(&Fields::CLEAN), []);
    assert_eq!(pending(&Fields::PENDING), []);
    let findings: Findings<0> =
        audit_dataset_bytes(&Fields::CLEAN.encode(), &Policy::active());
    assert!(findings.is_empty());
    assert_eq!(findings.highest_severity(), None);
}

#[test]
fn openthread_default_policy_is_not_clean() {
    let fields = Fields {
        policy: Some((672, &[0xF7, 0xF8])),
        ..Fields::CLEAN
    };
    assert_eq!(
        active(&fields),
        [
            ("TDA-SP-OBTAIN-KEY", Low),
            ("TDA-SP-NATIVE", Info),
            ("TDA-SP-EXTERNAL", Info),
            ("TDA-SP-LEGACY-ROUTERS", Info),
        ]
    );
}

#[test]
fn network_key() {
    for (network_key, expected) in [
        (None, &[("TDA-MISSING-KEY", High)][..]),
        (Some([0; 16]), &[("TDA-KEY-ZERO", High)]),
        // Published in the places listed in src/secret.rs.
        (
            Some(key("00112233445566778899aabbccddeeff")),
            &[("TDA-KEY-EXAMPLE", High)],
        ),
        (
            Some(key("11112233445566778899dead1111dead")),
            &[("TDA-KEY-EXAMPLE", High)],
        ),
        // One bit away from the first.
        (Some(key("00112233445566778899aabbccddeefe")), &[]),
        // A PSKc example is not a network key example.
        (Some(key("104810e2315100afd6bc9215a6bfac53")), &[]),
    ] {
        let fields = Fields {
            network_key,
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected);
    }
}

#[test]
fn pskc() {
    for (pskc, expected) in [
        (None, &[("TDA-MISSING-PSKC", Medium)][..]),
        (Some([0; 16]), &[("TDA-PSKC-ZERO", High)]),
        (
            Some(key("104810e2315100afd6bc9215a6bfac53")),
            &[("TDA-PSKC-EXAMPLE", High)],
        ),
        (
            Some(key("198886f519a8fd7c981fee95d72f4ba7")),
            &[("TDA-PSKC-EXAMPLE", High)],
        ),
        (
            Some(key("445f2b5ca6f2a93a55ce570a70efeecb")),
            &[("TDA-PSKC-EXAMPLE", High)],
        ),
        (Some(key("104810e2315100afd6bc9215a6bfac52")), &[]),
        (Some(key("00112233445566778899aabbccddeeff")), &[]),
    ] {
        let fields = Fields {
            pskc,
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected);
    }
}

#[test]
fn other_missing_elements() {
    let clean = Fields::CLEAN;
    for (fields, code) in [
        (Fields { active_timestamp: None, ..clean }, "TDA-MISSING-ACTIVE-TS"),
        (Fields { channel: None, ..clean }, "TDA-MISSING-CHANNEL"),
        (Fields { channels: None, ..clean }, "TDA-MISSING-MASK"),
        (Fields { pan_id: None, ..clean }, "TDA-MISSING-PAN"),
        (Fields { extended_pan_id: None, ..clean }, "TDA-MISSING-XPAN"),
        (Fields { name: None, ..clean }, "TDA-MISSING-NAME"),
        (Fields { prefix: None, ..clean }, "TDA-MISSING-PREFIX"),
        (Fields { policy: None, ..clean }, "TDA-MISSING-POLICY"),
    ] {
        assert_eq!(active(&fields), [(code, Low)]);
    }
}

#[test]
fn pan_id() {
    for (pan_id, expected) in [
        (0xFFFF, &[("TDA-PAN-BROADCAST", Medium)][..]),
        (0xFFFE, &[]),
        (0x1234, &[("TDA-PAN-DEFAULT", Low)]),
        (0xABCD, &[("TDA-PAN-DEFAULT", Low)]),
        (0x3412, &[]),
        (0x0000, &[]),
    ] {
        let fields = Fields {
            pan_id: Some(pan_id),
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected, "{pan_id:#06x}");
    }
}

#[test]
fn extended_pan_id() {
    for (id, expected) in [
        (0x0000_0000_0000_0000, &[("TDA-XPAN-INVALID", Medium)][..]),
        (0xFFFF_FFFF_FFFF_FFFF, &[("TDA-XPAN-INVALID", Medium)]),
        (0x0000_0000_0000_0001, &[]),
        (0xFFFF_FFFF_FFFF_FFFE, &[]),
        (0xDEAD_00BE_EF00_CAFE, &[("TDA-XPAN-DEFAULT", Low)]),
        (0x1111_1111_2222_2222, &[("TDA-XPAN-DEFAULT", Low)]),
        (0xDEAD_1111_DEAD_2222, &[("TDA-XPAN-DEFAULT", Low)]),
        (0xDEAD_00BE_EF00_CAFF, &[]),
    ] {
        let id: u64 = id;
        let fields = Fields {
            extended_pan_id: Some(id.to_be_bytes()),
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected, "{id:016x}");
    }
}

#[test]
fn network_name() {
    for (name, expected) in [
        (&b""[..], &[("TDA-NAME-INVALID", Medium)][..]),
        (b"Lab\n", &[("TDA-NAME-INVALID", Medium)]),
        (b"Lab\xFF", &[("TDA-NAME-INVALID", Medium)]),
        (b"OpenThread", &[("TDA-NAME-DEFAULT", Low)]),
        (b"OpenThread-ESP", &[("TDA-NAME-DEFAULT", Low)]),
        (b"OpenThreadDemo", &[("TDA-NAME-DEFAULT", Low)]),
        (b"OpenThreadGuide", &[("TDA-NAME-DEFAULT", Low)]),
        (b"ot_zephyr", &[("TDA-NAME-DEFAULT", Low)]),
        // Names that OpenThread generates end in the PAN ID.
        (b"OpenThread-5938", &[]),
        (b"openthread", &[]),
        (b"sixteen bytes ok", &[]),
    ] {
        let fields = Fields {
            name: Some(name),
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected, "{name:?}");
    }
}

#[test]
fn mesh_local_prefix() {
    for (prefix, expected) in [
        (
            [0xFC, 0x3E, 1, 2, 3, 4, 5, 6],
            &[("TDA-PREFIX-INVALID", Medium)][..],
        ),
        (
            [0xFE, 0x80, 0, 0, 0, 0, 0, 0],
            &[("TDA-PREFIX-INVALID", Medium)],
        ),
        ([0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0], &[("TDA-PREFIX-INVALID", Medium)]),
        (
            [0xFD, 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0, 0],
            &[("TDA-PREFIX-DEFAULT", Low)],
        ),
        (
            [0xFD, 0x00, 0x0D, 0xB8, 0x00, 0xA0, 0, 0],
            &[("TDA-PREFIX-DEFAULT", Low)],
        ),
        ([0xFD, 0xDE, 0xAD, 0x00, 0xBE, 0xEF, 0, 1], &[]),
    ] {
        let fields = Fields {
            prefix: Some(prefix),
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected, "{prefix:02x?}");
    }
}

#[test]
fn channel() {
    for (channel, channels, expected) in [
        ((0, 10), ALL_CHANNELS, &[("TDA-CHANNEL-RANGE", Medium)][..]),
        ((0, 11), ALL_CHANNELS, &[]),
        ((0, 26), ALL_CHANNELS, &[]),
        ((0, 27), ALL_CHANNELS, &[("TDA-CHANNEL-RANGE", Medium)]),
        ((0, 0), ALL_CHANNELS, &[("TDA-CHANNEL-RANGE", Medium)]),
        ((2, 5), ALL_CHANNELS, &[("TDA-CHANNEL-PAGE", Low)]),
        ((0, 15), 1 << 15, &[]),
        ((0, 15), 1 << 16, &[("TDA-CHANNEL-NOT-IN-MASK", Low)]),
        // An empty mask is reported once, not also for the channel.
        ((0, 15), 0, &[("TDA-MASK-EMPTY", Medium)]),
        ((0, 15), !ALL_CHANNELS, &[("TDA-MASK-EMPTY", Medium)]),
    ] {
        let fields = Fields {
            channel: Some(channel),
            channels: Some(channels),
            ..Fields::CLEAN
        };
        assert_eq!(active(&fields), expected, "{channel:?} {channels:#010x}");
    }
}

#[test]
fn mask_with_other_pages_only_is_not_empty() {
    let other_page = tlv(53, &[2, 4, 0x7F, 0xE0, 0, 0]);
    let fields = Fields {
        channels: None,
        extra: &other_page,
        ..Fields::CLEAN
    };
    // The channel is on page 0, for which the mask has no entry.
    assert_eq!(active(&fields), [("TDA-CHANNEL-NOT-IN-MASK", Low)]);
    let fields = Fields {
        channel: Some((2, 5)),
        ..fields
    };
    assert_eq!(active(&fields), [("TDA-CHANNEL-PAGE", Low)]);
}

#[test]
fn wake_up_channel() {
    let element = tlv(74, &[0, 0, 21]);
    let fields = Fields {
        extra: &element,
        ..Fields::CLEAN
    };
    assert_eq!(active(&fields), [("TDA-WAKE-UP-CHANNEL", Info)]);
}

const NO_TIMESTAMP: test_support::Time = (0xFFFF_FFFF_FFFF, 0x7FFF, true);

#[test]
fn timestamps() {
    let fields = Fields {
        active_timestamp: Some(NO_TIMESTAMP),
        ..Fields::CLEAN
    };
    assert_eq!(active(&fields), [("TDA-ACTIVE-TS-INVALID", Medium)]);

    let fields = Fields {
        pending_timestamp: Some(NO_TIMESTAMP),
        ..Fields::PENDING
    };
    assert_eq!(pending(&fields), [("TDA-PENDING-TS-INVALID", Medium)]);

    let fields = Fields {
        pending_timestamp: None,
        ..Fields::PENDING
    };
    assert_eq!(pending(&fields), [("TDA-MISSING-PENDING-TS", Medium)]);

    // Low in an active dataset, see `other_missing_elements`.
    let fields = Fields {
        active_timestamp: None,
        ..Fields::PENDING
    };
    assert_eq!(pending(&fields), [("TDA-MISSING-ACTIVE-TS", Medium)]);
}

#[test]
fn delay_timer() {
    for (delay_ms, expected) in [
        (None, &[("TDA-MISSING-DELAY", Medium)][..]),
        (Some(0), &[("TDA-DELAY-SHORT", Low)]),
        (Some(29_999), &[("TDA-DELAY-SHORT", Low)]),
        (Some(30_000), &[]),
        (Some(259_200_000), &[]),
        (Some(259_200_001), &[("TDA-DELAY-LONG", Low)]),
        (Some(u32::MAX), &[("TDA-DELAY-LONG", Low)]),
    ] {
        let fields = Fields {
            delay_ms,
            ..Fields::PENDING
        };
        assert_eq!(pending(&fields), expected, "{delay_ms:?}");
    }
}

#[test]
fn dataset_kind_decides_about_pending_elements() {
    assert_eq!(active(&Fields::PENDING), [("TDA-ACTIVE-HAS-PENDING", Low)]);
    // One of the two is enough, and its value is not judged.
    let delay_only = Fields {
        delay_ms: Some(0),
        ..Fields::CLEAN
    };
    assert_eq!(active(&delay_only), [("TDA-ACTIVE-HAS-PENDING", Low)]);
    assert_eq!(
        pending(&Fields::CLEAN),
        [
            ("TDA-MISSING-PENDING-TS", Medium),
            ("TDA-MISSING-DELAY", Medium),
        ]
    );
}

/// Findings for a policy with the given flag bytes.
fn flags(flags: &[u8]) -> Vec<(&'static str, Severity)> {
    active(&Fields {
        policy: Some((672, flags)),
        ..Fields::CLEAN
    })
}

#[test]
fn every_flag_bit_alone() {
    // 07 F8 yields nothing. Each line flips one bit of it: bits 7 to 3 of the
    // first byte are set, the inverted bits 2 to 0 are cleared.
    assert_eq!(flags(&[0x07, 0xF8]), []);
    for (first, second, expected) in [
        (0x87, 0xF8, &[("TDA-SP-OBTAIN-KEY", Low)][..]),
        (0x47, 0xF8, &[("TDA-SP-NATIVE", Info)]),
        (0x27, 0xF8, &[("TDA-SP-LEGACY-ROUTERS", Info)]),
        (0x17, 0xF8, &[("TDA-SP-EXTERNAL", Info)]),
        (0x0F, 0xF8, &[]),
        (0x03, 0xF8, &[("TDA-SP-COMMERCIAL", Low)]),
        (0x05, 0xF8, &[("TDA-SP-ENROLLMENT", Low)]),
        (0x06, 0xF8, &[("TDA-SP-PROVISIONING", Low)]),
        // ToBLE link off, then R on, then the reserved bits.
        (0x07, 0x78, &[]),
        (0x07, 0xB8, &[("TDA-SP-NON-CCM-ROUTERS", Info)]),
        (0x07, 0xD8, &[("TDA-SP-RESERVED", Low)]),
        (0x07, 0xE8, &[("TDA-SP-RESERVED", Low)]),
        (0x07, 0xF0, &[("TDA-SP-RESERVED", Low)]),
        // The version threshold, which applies because `r` is off.
        (0x07, 0xFC, &[]),
        (0x07, 0xFA, &[]),
        (0x07, 0xF9, &[]),
    ] {
        assert_eq!(flags(&[first, second]), expected, "{first:02x} {second:02x}");
    }
}

#[test]
fn combined_flags() {
    // R matters once commercial commissioning is on.
    assert_eq!(
        flags(&[0x03, 0xB8]),
        [
            ("TDA-SP-COMMERCIAL", Low),
            ("TDA-SP-NON-CCM-ROUTERS", Medium),
        ]
    );
    // A version threshold next to allowed old routers.
    assert_eq!(
        flags(&[0x27, 0xF9]),
        [
            ("TDA-SP-LEGACY-ROUTERS", Info),
            ("TDA-SP-THRESHOLD-UNUSED", Info),
        ]
    );
    // Software that writes 0 for "everything off".
    assert_eq!(
        flags(&[0x00, 0x00]),
        [
            ("TDA-SP-COMMERCIAL", Low),
            ("TDA-SP-ENROLLMENT", Low),
            ("TDA-SP-PROVISIONING", Low),
            ("TDA-SP-NON-CCM-ROUTERS", Medium),
            ("TDA-SP-RESERVED", Low),
        ]
    );
    // One flag byte (Thread 1.1), and three.
    assert_eq!(flags(&[0x07]), []);
    assert_eq!(flags(&[0x07, 0xF8, 0]), [("TDA-SP-EXTRA-FLAGS", Info)]);
}

#[test]
fn key_rotation_time() {
    let rotation = |hours, policy: Policy| {
        audit(
            &Fields {
                policy: Some((hours, &[0x07, 0xF8])),
                ..Fields::CLEAN
            },
            &policy,
        )
    };
    let default = Policy::active();
    assert_eq!(rotation(0, default), [("TDA-SP-ROTATION-SHORT", Medium)]);
    assert_eq!(rotation(1, default), [("TDA-SP-ROTATION-SHORT", Medium)]);
    assert_eq!(rotation(2, default), []);
    assert_eq!(rotation(672, default), []);
    assert_eq!(rotation(673, default), [("TDA-SP-ROTATION-LONG", Low)]);

    let strict = Policy::active().with_max_rotation_hours(24);
    assert_eq!(rotation(24, strict), []);
    assert_eq!(rotation(25, strict), [("TDA-SP-ROTATION-LONG", Low)]);
    // Never short and long at once.
    let zero = Policy::active().with_max_rotation_hours(0);
    assert_eq!(rotation(1, zero), [("TDA-SP-ROTATION-SHORT", Medium)]);
}

#[test]
fn structure() {
    let start = Fields::CLEAN.encode().len();
    let extra = [extended_tlv(100, &[1]), tlv(101, &[])].concat();
    let fields = Fields {
        extra: &extra,
        ..Fields::CLEAN
    };
    assert_eq!(
        active(&fields),
        [("TDA-EXTENDED-LENGTH", Medium), ("TDA-UNKNOWN-TLV", Info)]
    );
    let findings: Findings<4> = audit_dataset_bytes(&fields.encode(), &Policy::active());
    assert!(findings.contains(FindingKind::ExtendedLengthUsed { offset: start }));
    assert!(findings.contains(FindingKind::UnknownTlv { offset: start }));
}

#[test]
fn decoding_errors_are_findings() {
    for (text, error) in [
        ("", Error::Empty),
        ("0510", Error::Truncated { offset: 0 }),
        ("xx", Error::InvalidHexDigit { position: 0 }),
    ] {
        let findings: Findings<4> = audit_dataset_hex(text, &Policy::active());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings.highest_severity(), Some(High));
        assert!(findings.contains(FindingKind::Undecodable(error)));
        let finding = findings.iter().next().unwrap();
        assert_eq!(finding.kind.code(), error.code());
    }
}

/// A pending dataset with as many findings as possible.
fn worst() -> Vec<u8> {
    let extra = [tlv(74, &[0, 0, 11]), extended_tlv(100, &[])].concat();
    Fields {
        active_timestamp: Some(NO_TIMESTAMP),
        pending_timestamp: Some(NO_TIMESTAMP),
        delay_ms: Some(0),
        channel: Some((0, 1)),
        channels: Some(0),
        pan_id: Some(0xFFFF),
        extended_pan_id: Some([0; 8]),
        name: Some(b""),
        prefix: Some([0; 8]),
        network_key: Some([0; 16]),
        pskc: Some([0; 16]),
        // o, n, r, c, C, e, p and R on, reserved bits 0, threshold 1, one
        // more byte.
        policy: Some((0, &[0xF0, 0x01, 0x00])),
        extra: &extra,
    }
    .encode()
}

#[test]
fn max_findings_is_exact_and_smaller_capacities_drop() {
    let all: Findings<MAX_FINDINGS> = audit_dataset_bytes(&worst(), &Policy::pending());
    assert_eq!(all.len(), MAX_FINDINGS);
    assert_eq!(all.dropped(), 0);

    let few: Findings<3> = audit_dataset_bytes(&worst(), &Policy::pending());
    assert_eq!(few.len(), 3);
    assert_eq!(few.dropped(), MAX_FINDINGS - 3);
    assert_eq!(few.highest_severity(), all.highest_severity());
    assert!(few.iter().eq(all.iter().take(3)));
}

#[test]
fn hexadecimal_and_bytes_give_the_same_findings() {
    let bytes = worst();
    let from_bytes: Findings<MAX_FINDINGS> = audit_dataset_bytes(&bytes, &Policy::pending());
    let from_text: Findings<MAX_FINDINGS> = audit_dataset_hex(&hex(&bytes), &Policy::pending());
    assert_eq!(from_bytes, from_text);
}
