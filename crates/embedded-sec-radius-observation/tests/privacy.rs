//! Identities, and the promise that no value leaves the crate.

mod common;

use common::{codes, findings, has, tls, udp, Wire, ACCESS_ACCEPT, ACCESS_REQUEST};
use embedded_sec_radius_observation::{Identity, Packet, Summary};

const EAP: &[u8] = &[2, 1, 0, 5, 1];

fn identity(wire: Wire) -> Identity {
    let payload = wire.bytes();
    Summary::of(&Packet::parse(&payload).unwrap()).identity
}

#[test]
fn form_of_the_name_and_method_decide() {
    let eap = |name: &[u8]| identity(Wire::new(ACCESS_REQUEST).attr(1, name).attr(79, EAP));
    assert_eq!(eap(b"@example.org"), Identity::Anonymised);
    assert_eq!(eap(b"anonymous@example.org"), Identity::Anonymised);
    assert_eq!(eap(b"nemo@example.org"), Identity::Unknown);

    let password =
        |name: &[u8]| identity(Wire::new(ACCESS_REQUEST).attr(1, name).attr(2, &[0; 16]));
    assert_eq!(password(b"nemo@example.org"), Identity::NotAnonymised);
    assert_eq!(password(b"anonymous"), Identity::Anonymised);

    // The method may come before the name.
    let order = Wire::new(ACCESS_REQUEST).attr(3, &[0; 17]).attr(1, b"nemo");
    assert_eq!(identity(order), Identity::NotAnonymised);

    assert_eq!(
        identity(Wire::new(ACCESS_REQUEST).attr(79, EAP)),
        Identity::Absent
    );
    assert_eq!(
        identity(Wire::new(ACCESS_ACCEPT).attr(1, b"nemo")),
        Identity::Unknown
    );
}

#[test]
fn one_visible_name_is_enough() {
    let orders: [(&[u8], &[u8]); 2] = [(b"@example.org", b"nemo"), (b"nemo", b"@example.org")];
    for (first, second) in orders {
        let wire = Wire::new(ACCESS_REQUEST)
            .attr(1, first)
            .attr(1, second)
            .attr(79, EAP);
        assert_eq!(identity(wire), Identity::Unknown);
    }
}

#[test]
fn unknown_leads_to_a_finding() {
    let payload = Wire::new(ACCESS_REQUEST)
        .ma()
        .attr(1, b"nemo@example.org")
        .attr(79, EAP)
        .bytes();
    assert_eq!(
        codes(&payload, &udp()),
        ["RADIUS-PLAIN-TRANSPORT", "RADIUS-IDENTITY-VISIBLE"]
    );
    assert!(codes(&payload, &tls()).is_empty());
}

#[test]
fn identifiers_by_kind() {
    let kinds = [
        (31, "readable identifiers of: device"),
        (30, "readable identifiers of: equipment"),
        (32, "readable identifiers of: equipment"),
        (89, "readable identifiers of: user"),
        (8, "readable identifiers of: address"),
        (127, "readable identifiers of: location"),
    ];
    for (kind, expected) in kinds {
        let payload = Wire::new(ACCESS_ACCEPT)
            .ma()
            .attr(kind, &[0; 4])
            .bytes();
        let found = findings(&payload, &udp());
        assert_eq!(found.len(), 2, "{kind}");
        assert_eq!(found[1].to_string(), expected);
        assert!(!has(&payload, &tls(), "RADIUS-IDENTIFIERS"));
    }
}

/// Everything the crate can print about a payload.
fn all_output(payload: &[u8]) -> String {
    let mut text = String::new();
    for finding in findings(payload, &udp()) {
        text.push_str(&format!("{finding} {finding:?} {:?}\n", finding.basis()));
    }
    match Packet::parse(payload) {
        Ok(packet) => {
            let attributes = packet.attributes();
            let listed: Vec<_> = packet.attributes().collect();
            let summary = Summary::of(&packet);
            text.push_str(&format!(
                "{packet:?} {attributes:?} {listed:?} {summary:?}"
            ));
        }
        Err(error) => text.push_str(&format!("{error} {error:?}")),
    }
    text
}

#[test]
fn no_value_in_any_output() {
    // Every value is this word. As text, and as the numbers `Debug` would print.
    let value = b"swordfish-value1";
    let as_numbers = "115, 119, 111, 114, 100";
    let mut wire = Wire::new(ACCESS_REQUEST);
    for kind in [1, 2, 3, 4, 24, 30, 31, 32, 33, 69, 70, 79, 80, 89, 103, 121, 143] {
        wire = wire.attr(kind, value);
    }
    let mut key = vec![16, 18];
    key.extend_from_slice(value);
    let payload = wire.vendor(311, &key).bytes();

    let output = all_output(&payload);
    assert!(output.contains("User-Password is used"));
    assert!(output.contains("Microsoft MPPE key"));
    assert!(!output.contains("swordfish"), "{output}");
    assert!(!output.contains(as_numbers), "{output}");
    // The authenticator of the fixture is 0x11 repeated.
    assert!(!output.contains("17, 17"), "{output}");
}

#[test]
fn a_malformed_packet_shows_offsets_only() {
    let payload = Wire::new(ACCESS_REQUEST)
        .attr(2, b"swordfish-value1")
        .raw(&[1, 200])
        .bytes();
    let output = all_output(&payload);
    assert!(output.contains("attribute at offset 38 reaches beyond the packet"));
    assert!(!output.contains("swordfish"));
    assert!(!output.contains("115, 119"));
}

/// The documented limit: the promise relies on the framing.
///
/// The value `a`, 200, 4, `x`, `y` belongs to a User-Password. With a damaged
/// length of 3, its bytes 200 and 4 are taken for the head of an attribute, and
/// the number 200 is reported as an unknown type.
#[test]
fn a_damaged_length_can_show_one_byte_as_a_type() {
    let mut payload = Wire::new(ACCESS_REQUEST)
        .attr(2, &[b'a', 200, 4, b'x', b'y'])
        .bytes();
    assert!(!has(&payload, &udp(), "RADIUS-ATTRIBUTE-UNKNOWN"));
    payload[21] = 3;
    let output = all_output(&payload);
    assert!(output.contains("1 attributes of unassigned types, first 200"));
}

/// Another documented limit: a sender that uses type 241 without the extended
/// type of RFC 6929 has the first byte of its value shown as one.
#[test]
fn a_private_use_of_an_extended_type_shows_its_first_byte() {
    let payload = Wire::new(ACCESS_ACCEPT).ma().attr(241, b"pass").bytes();
    let output = all_output(&payload);
    // `p` is 112.
    assert!(output.contains("1 attributes of unassigned types, first 241.112"));
}
