//! Direction, ports and packet types.

mod common;

use common::{codes, findings, has, tls, udp, Wire, PROTOCOL_ERROR, STATUS_SERVER};
use embedded_sec_radius_observation::{Code, Context, Direction, Ports};

const WITH_RULES: [u8; 14] = [1, 2, 3, 4, 5, 11, 12, 40, 41, 42, 43, 44, 45, 52];

#[test]
fn direction() {
    for value in WITH_RULES {
        if value == PROTOCOL_ERROR {
            continue;
        }
        let expected = Code::from_u8(value).direction().unwrap();
        let opposite = match expected {
            Direction::ClientToServer => Direction::ServerToClient,
            _ => Direction::ClientToServer,
        };
        let payload = Wire::new(value).bytes();
        let wrong = |direction| {
            let context = tls().with_direction(direction);
            has(&payload, &context, "RADIUS-DIRECTION")
        };
        assert!(wrong(opposite), "{value}");
        assert!(!wrong(expected), "{value}");
        assert!(!wrong(Direction::Unknown), "{value}");
    }
}

#[test]
fn requests_from_the_server_side() {
    // RFC 5176: CoA-Request goes to the NAS, its answer comes back.
    assert_eq!(
        Code::CoaRequest.direction(),
        Some(Direction::ServerToClient)
    );
    assert_eq!(Code::CoaAck.direction(), Some(Direction::ClientToServer));
}

#[test]
fn protocol_error_travels_in_both_directions() {
    // RFC 7930 section 4: also an answer to CoA-Request, which the client sends.
    assert_eq!(Code::ProtocolError.direction(), None);
    let payload = Wire::new(PROTOCOL_ERROR).ma().bytes();
    for direction in [Direction::ClientToServer, Direction::ServerToClient] {
        let context = tls().with_direction(direction);
        assert!(codes(&payload, &context).is_empty());
    }
}

fn unexpected(code: u8, source: u16, destination: u16) -> bool {
    let context = Context::new().with_ports(Ports {
        source,
        destination,
    });
    has(&Wire::new(code).bytes(), &context, "RADIUS-PORT")
}

#[test]
fn ports() {
    // A request is judged by its destination, a response by its source.
    assert!(!unexpected(1, 50_000, 1812));
    assert!(!unexpected(1, 50_000, 1645));
    assert!(unexpected(1, 50_000, 1813));
    assert!(!unexpected(2, 1812, 50_000));
    assert!(unexpected(2, 1813, 50_000));
    assert!(unexpected(4, 50_000, 1812));
    assert!(!unexpected(5, 1646, 50_000));
    assert!(!unexpected(43, 50_000, 3799));
    assert!(unexpected(43, 50_000, 1812));
    assert!(!unexpected(45, 3799, 50_000));
    // Status-Server is used on both ports.
    assert!(!unexpected(12, 50_000, 1812));
    assert!(!unexpected(12, 50_000, 1813));
    assert!(unexpected(12, 50_000, 3799));
    // Other ports say nothing.
    assert!(!unexpected(1, 50_000, 11812));
}

#[test]
fn codes_without_rules_are_reported() {
    for value in 0..=u8::MAX {
        let payload = Wire::new(value).ma().bytes();
        assert_eq!(
            has(&payload, &tls(), "RADIUS-CODE-NOT-ASSESSED"),
            !WITH_RULES.contains(&value),
            "{value}"
        );
    }
    // The attributes of such a packet are looked at all the same.
    let payload = Wire::new(33).attr(2, &[0; 16]).attr(200, b"x").bytes();
    assert_eq!(
        codes(&payload, &Context::new()),
        [
            "RADIUS-CODE-NOT-ASSESSED",
            "RADIUS-PLAIN-TRANSPORT",
            "RADIUS-METHOD-PASSWORD",
            "RADIUS-ATTRIBUTE-UNKNOWN"
        ]
    );
}

/// The packet type with the most findings, with everything wrong at once. The
/// documented limit is 40.
#[test]
fn the_most_findings_of_one_packet() {
    let mut wire = Wire::new(STATUS_SERVER)
        // Repeated, wrong length, therefore missing: 3 findings.
        .attr(80, &[0; 15])
        .attr(80, &[0; 15])
        // Misplaced and repeated: 3 names or passwords, 6 findings. The empty
        // name is also invalid and not anonymised: 2.
        .attr(1, b"")
        .attr(1, b"")
        .attr(2, &[0; 16])
        .attr(2, &[0; 16])
        .attr(3, &[0; 17])
        .attr(3, &[0; 17])
        // Misplaced: 1.
        .attr(79, &[2, 1, 0, 5, 1])
        // With the two passwords, five methods: 5. ARAP, Digest, MS-CHAP.
        .attr(70, &[0; 16])
        .attr(103, &[0; 32])
        .vendor(311, &[25, 3, 0])
        // Four keys, two of them misplaced: 6. Digest-HA1 is 121.
        .attr(69, &[0; 19])
        .vendor(311, &[16, 3, 0])
        .attr(121, &[0; 32])
        .attr(143, &[0; 133])
        // Identifier, unassigned type, other vendor: 3.
        .attr(4, &[0; 4])
        .attr(200, b"x")
        .vendor(9, &[1, 3, 0]);
    // Longer than 4096 bytes: 16 * 255 = 4080, and the attributes above.
    for _ in 0..16 {
        wire = wire.attr(25, &[0; 253]);
    }
    let mut payload = wire.bytes();
    payload.push(0);
    // Trailing byte, length, direction, port, plain transport: 5.
    let context = udp()
        .with_direction(Direction::ServerToClient)
        .with_ports(Ports {
            source: 50_000,
            destination: 3799,
        });
    // 3 + 6 + 2 + 1 + 5 + 6 + 3 + 5
    assert_eq!(findings(&payload, &context).len(), 31);
}
