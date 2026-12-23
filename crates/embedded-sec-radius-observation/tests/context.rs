//! Direction, ports and packet types.

mod common;

use common::{codes, has, tls, Wire};
use embedded_sec_radius_observation::{Code, Context, Direction, Ports};

const WITH_RULES: [u8; 14] = [1, 2, 3, 4, 5, 11, 12, 40, 41, 42, 43, 44, 45, 52];

#[test]
fn direction() {
    for value in WITH_RULES {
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
