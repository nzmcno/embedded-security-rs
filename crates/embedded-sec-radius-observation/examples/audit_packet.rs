//! Prints the findings for a synthetic Access-Accept without
//! Message-Authenticator, as it could be cut from an authorised capture.

use embedded_sec_radius_observation::{
    assess, Context, Direction, Ports, Protection, Transport, DRAFT,
};

fn main() {
    let mut payload = vec![2u8, 1, 0, 0];
    payload.extend_from_slice(&[0x5A; 16]); // Response Authenticator, made up
    payload.extend_from_slice(b"\x01\x06nemo"); // User-Name
    payload.extend_from_slice(&[33, 3, 1]); // Proxy-State
    payload[3] = 29; // 20 + 6 + 3

    let context = Context::new()
        .with_transport(Transport::Udp)
        .with_protection(Protection::None)
        .with_direction(Direction::ServerToClient)
        .with_ports(Ports {
            source: 1812,
            destination: 50_000,
        });

    assess(&payload, &context, |finding| {
        let basis = finding.basis();
        println!("{:?} {}: {finding}", finding.severity(), finding.code());
        if let Some(rfc) = basis.rfc {
            println!("    {rfc}");
        }
        if let Some(section) = basis.draft {
            println!("    {DRAFT} {section}");
        }
        if basis.is_own_judgement() {
            println!("    own judgement of this crate");
        }
    });
}
