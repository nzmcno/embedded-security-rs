//! Methods, keys, vendor attributes and extended types.

mod common;

use common::{
    codes, findings, has, tls, udp, Wire, ACCESS_ACCEPT, ACCESS_REQUEST, ACCOUNTING_REQUEST,
    COA_REQUEST, STATUS_SERVER,
};
use embedded_sec_radius_observation::{Finding, Item, Packet, Severity, Summary, VendorTally};

const MICROSOFT: u32 = 311;
const PLAIN: &str = "RADIUS-PLAIN-TRANSPORT";

fn summary(payload: &[u8]) -> Summary {
    Summary::of(&Packet::parse(payload).unwrap())
}

/// A request with a Message-Authenticator, so that only the method is left.
fn request() -> Wire {
    Wire::new(ACCESS_REQUEST).ma()
}

#[test]
fn each_method_is_named() {
    let ms_chap2_response = [&[25u8, 52][..], &[0; 50]].concat();
    let cases = [
        (request().attr(2, &[0; 16]), "RADIUS-METHOD-PASSWORD"),
        (request().attr(3, &[0; 17]), "RADIUS-METHOD-CHAP"),
        (request().attr(70, &[0; 16]), "RADIUS-METHOD-ARAP"),
        (request().attr(103, &[0; 32]), "RADIUS-METHOD-DIGEST"),
        (
            request().vendor(MICROSOFT, &ms_chap2_response),
            "RADIUS-METHOD-MSCHAP",
        ),
        (request(), "RADIUS-METHOD-NONE"),
    ];
    for (wire, expected) in cases {
        assert_eq!(codes(&wire.bytes(), &udp()), [PLAIN, expected]);
    }
}

#[test]
fn ms_chap_is_reported_behind_a_protection_too() {
    let payload = request().vendor(MICROSOFT, &[25, 3, 0]).bytes();
    let open = findings(&payload, &udp());
    assert_eq!(open[1].severity(), Severity::High);
    assert_eq!(open[1].basis().draft, Some("section 3.3"));
    let over_tls = findings(&payload, &tls());
    assert_eq!(over_tls.len(), 1);
    assert_eq!(over_tls[0].code(), "RADIUS-METHOD-MSCHAP");
    assert_eq!(over_tls[0].severity(), Severity::Low);
    assert!(over_tls[0].basis().is_own_judgement());
}

#[test]
fn other_methods_are_quiet_behind_a_protection() {
    for wire in [
        request().attr(2, &[0; 16]),
        request().attr(3, &[0; 17]),
        request().attr(103, &[0; 32]),
    ] {
        assert!(codes(&wire.bytes(), &tls()).is_empty());
    }
}

#[test]
fn mixed_methods() {
    let mixed = request().attr(2, &[0; 16]).attr(79, b"\x02\x01\x00\x05\x01");
    assert!(has(&mixed.bytes(), &tls(), "RADIUS-METHOD-MIXED"));
    // The rule names four methods; MS-CHAP is not one of them.
    let other = request().attr(2, &[0; 16]).vendor(MICROSOFT, &[11, 3, 0]);
    assert!(!has(&other.bytes(), &tls(), "RADIUS-METHOD-MIXED"));
}

#[test]
fn every_sub_attribute_of_one_vendor_specific_is_read() {
    // MS-RAS-Version (18) first, then MS-CHAP-Challenge (11).
    let payload = request().vendor(MICROSOFT, &[18, 3, 1, 11, 4, 1, 2]).bytes();
    assert!(summary(&payload).methods.ms_chap);
}

#[test]
fn microsoft_types_have_their_meaning() {
    let of = |kind: u8| {
        let payload = request().vendor(MICROSOFT, &[kind, 3, 0]).bytes();
        summary(&payload)
    };
    for kind in [1, 2, 3, 4, 5, 6, 10, 11, 25, 26, 27] {
        assert!(of(kind).methods.ms_chap, "{kind}");
    }
    for kind in [12, 16, 17] {
        assert!(of(kind).keys.mppe, "{kind}");
    }
    for kind in [19, 20] {
        assert!(of(kind).methods.arap, "{kind}");
    }
    for kind in [7, 9, 13, 18, 21, 24, 28, 31, 33] {
        let found = of(kind);
        assert!(!found.methods.ms_chap && !found.keys.mppe, "{kind}");
        assert_eq!(found.vendor_not_assessed.count, 0, "{kind}");
    }
    for kind in [0, 32, 34, 255] {
        let found = of(kind).vendor_not_assessed;
        assert_eq!((found.count, found.first_vendor), (1, Some(MICROSOFT)));
    }
}

#[test]
fn broken_vendor_attributes_are_reported() {
    // Too short for a vendor number, and a vendor number without data.
    let values: [&[u8]; 3] = [&[], &[0, 0, 1], &[0, 0, 1, 55]];
    for value in values {
        let payload = request().attr(26, value).bytes();
        assert!(has(&payload, &tls(), "RADIUS-ATTRIBUTE-INVALID"));
    }
    // MS-CHAP2-Response with a length that does not fit cannot be recognised.
    let payload = request().vendor(MICROSOFT, &[25, 52, 0]).bytes();
    let found = summary(&payload);
    assert!(!found.methods.ms_chap);
    assert_eq!(found.invalid.count, 1);
}

#[test]
fn other_vendors_are_counted() {
    let payload = Wire::new(ACCESS_ACCEPT)
        .ma()
        .vendor(9, b"\x01\x08shell:")
        .vendor(14122, &[1, 3, 0])
        .bytes();
    let found: VendorTally = summary(&payload).vendor_not_assessed;
    assert_eq!((found.count, found.first_vendor), (2, Some(9)));
    let text = findings(&payload, &tls())[0].to_string();
    assert_eq!(text, "2 vendor attributes not assessed, first 9");
}

#[test]
fn keys_in_an_accept() {
    // Send and receive key, as an 802.1X server sends them.
    let payload = Wire::new(ACCESS_ACCEPT)
        .ma()
        .vendor(MICROSOFT, &[&[16u8, 52][..], &[0x80; 50]].concat())
        .vendor(MICROSOFT, &[&[17u8, 52][..], &[0x80; 50]].concat())
        .attr(69, &[0; 19])
        .bytes();
    assert_eq!(
        codes(&payload, &udp()),
        [PLAIN, "RADIUS-KEY-EXPOSED", "RADIUS-KEY-EXPOSED"]
    );
    assert!(codes(&payload, &tls()).is_empty());
}

#[test]
fn passwords_and_keys_in_the_wrong_packet() {
    let misplaced = |payload: &[u8]| -> Vec<Item> {
        findings(payload, &tls())
            .into_iter()
            .filter_map(|finding| match finding {
                Finding::Misplaced { item, .. } => Some(item),
                _ => None,
            })
            .collect()
    };

    let accept = Wire::new(ACCESS_ACCEPT)
        .ma()
        .attr(2, &[0; 16])
        .attr(3, &[0; 17])
        .attr(69, &[0; 19]);
    assert_eq!(
        misplaced(&accept.bytes()),
        [Item::UserPassword, Item::ChapPassword]
    );

    let with_key = request()
        .attr(69, &[0; 19])
        .vendor(MICROSOFT, &[16, 3, 0])
        .bytes();
    assert_eq!(misplaced(&with_key), [Item::TunnelPassword, Item::MppeKey]);

    let coa = Wire::new(COA_REQUEST).attr(69, &[0; 19]).bytes();
    assert!(misplaced(&coa).is_empty());

    let accounting = Wire::new(ACCOUNTING_REQUEST).attr(79, &[]).bytes();
    assert_eq!(misplaced(&accounting), [Item::EapMessage]);

    let status = Wire::new(STATUS_SERVER)
        .ma()
        .attr(1, b"x")
        .attr(2, &[0; 16])
        .bytes();
    assert_eq!(misplaced(&status), [Item::UserPassword, Item::UserName]);
}

#[test]
fn repeated_attributes() {
    let payload = request()
        .attr(1, b"@example.org")
        .attr(1, b"@example.org")
        .attr(2, &[0; 16])
        .attr(2, &[0; 16])
        .attr(2, &[0; 16])
        .bytes();
    assert_eq!(
        findings(&payload, &tls()),
        [
            Finding::Repeated {
                item: Item::UserName,
                count: 2
            },
            Finding::Repeated {
                item: Item::UserPassword,
                count: 3
            },
        ]
    );
}

#[test]
fn attributes_with_fixed_format() {
    for wire in [
        Wire::new(ACCESS_ACCEPT).attr(1, b""),
        Wire::new(ACCESS_ACCEPT).attr(3, &[0; 16]),
        Wire::new(ACCESS_ACCEPT).attr(3, &[0; 18]),
        Wire::new(ACCESS_ACCEPT).attr(55, &[0; 5]),
    ] {
        assert_eq!(summary(&wire.bytes()).invalid.count, 1);
    }
}

// Extended types. The bytes marked with a section are printed there.

/// RFC 6929 section 9.1: 241.1 "bob", 241.26.1.4 "test".
const EXTENDED: &[u8] = &[0xf1, 0x06, 0x01, 0x62, 0x6f, 0x62];
const EXTENDED_VENDOR: &[u8] = &[
    0xf1, 0x0c, 0x1a, 0x00, 0x00, 0x00, 0x01, 0x04, 0x74, 0x65, 0x73, 0x74,
];
/// RFC 6929 section 9.2: 245.1 "bob", 245.26.1.4 "test".
const LONG: &[u8] = &[0xf5, 0x07, 0x01, 0x00, 0x62, 0x6f, 0x62];
const LONG_VENDOR: &[u8] = &[
    0xf5, 0x0d, 0x1a, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x74, 0x65, 0x73, 0x74,
];

#[test]
fn extended_examples_of_the_rfc() {
    let payload = Wire::new(ACCESS_ACCEPT)
        .raw(EXTENDED)
        .raw(EXTENDED_VENDOR)
        .raw(LONG)
        .raw(LONG_VENDOR)
        .bytes();
    let packet = Packet::parse(&payload).unwrap();
    let ids: Vec<String> = packet
        .attributes()
        .map(|attribute| attribute.id().to_string())
        .collect();
    assert_eq!(ids, ["241.1", "241.26", "245.1", "245.26"]);

    let found = Summary::of(&packet);
    assert_eq!(found.invalid.count, 0);
    assert_eq!(found.unassigned.count, 0);
    assert_eq!(found.vendor_not_assessed.count, 2);
    assert_eq!(found.vendor_not_assessed.first_vendor, Some(1));
}

#[test]
fn extended_types_need_a_value() {
    let cases: [(u8, &[u8], u16); 9] = [
        (241, &[], 1),
        (241, &[1], 1),
        (241, &[1, 0], 0),
        (245, &[1], 1),
        (245, &[1, 0], 1),
        (245, &[1, 0, 0], 0),
        // Vendor number and type, without and with one byte of value.
        (241, &[26, 0, 0, 0, 1, 4], 1),
        (241, &[26, 0, 0, 0, 1, 4, 0], 0),
        (246, &[26, 0, 0, 0, 0, 1, 4], 1),
    ];
    for (kind, value, invalid) in cases {
        let payload = Wire::new(ACCESS_ACCEPT).attr(kind, value).bytes();
        assert_eq!(summary(&payload).invalid.count, invalid, "{kind} {value:?}");
    }
}

/// A full fragment with the More flag. Its value has 253 bytes.
fn fragment(extended: u8) -> Vec<u8> {
    let mut value = vec![0xAA; 253];
    value[0] = extended;
    value[1] = 0x80;
    value
}

#[test]
fn complete_fragments() {
    let first = fragment(4);
    // Form of the example in RFC 6929 section 9.2, with another type between
    // the fragments, which section 2.2 tells receivers to accept.
    let payload = Wire::new(ACCESS_ACCEPT)
        .attr(245, &first)
        .attr(18, b"between")
        .attr(245, &first)
        .attr(245, &[4, 0, 0xCC])
        .bytes();
    assert_eq!(summary(&payload).invalid.count, 0);
}

#[test]
fn unfinished_fragments() {
    let first = fragment(4);
    let alone = Wire::new(ACCESS_ACCEPT).attr(245, &first).bytes();
    assert_eq!(summary(&alone).invalid.count, 1);

    // The next one of the same type has another extended type.
    let interrupted = Wire::new(ACCESS_ACCEPT)
        .attr(245, &first)
        .attr(245, &[3, 0, 1])
        .bytes();
    let found = summary(&interrupted).invalid;
    assert_eq!(found.count, 1);
    assert_eq!(found.first.unwrap().to_string(), "245.4");

    // Types 245 and 246 do not continue each other: both stay unfinished.
    let both = Wire::new(ACCESS_ACCEPT)
        .attr(245, &first)
        .attr(246, &fragment(26))
        .bytes();
    assert_eq!(summary(&both).invalid.count, 2);

    // More flag on a fragment that is not full.
    let short = Wire::new(ACCESS_ACCEPT)
        .attr(245, &[4, 0x80, 1])
        .attr(245, &[4, 0, 1])
        .bytes();
    assert_eq!(summary(&short).invalid.count, 1);
}

#[test]
fn later_vendor_fragments_are_not_read_as_vendor_numbers() {
    let payload = Wire::new(ACCESS_ACCEPT)
        .attr(245, &fragment(26))
        .attr(245, &[26, 0, 0xCC])
        .bytes();
    let found = summary(&payload);
    assert_eq!(found.invalid.count, 0);
    assert_eq!(found.vendor_not_assessed.count, 1);
    assert_eq!(found.vendor_not_assessed.first_vendor, Some(0xAAAA_AAAA));
}

#[test]
fn unassigned_types_are_counted() {
    let payload = Wire::new(ACCESS_ACCEPT)
        .attr(191, b"x")
        .attr(224, b"x")
        .attr(241, &[200, 0])
        .attr(255, b"x")
        .bytes();
    let found = summary(&payload).unassigned;
    assert_eq!(found.count, 4);
    assert_eq!(found.first.unwrap().to_string(), "191");
}
