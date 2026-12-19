//! Records two synthetic, authorized observations and prints a redacted
//! JSON Lines export. Not executed in the authoring phase.

use std::net::{IpAddr, Ipv4Addr};

use embedded_sec_service_inventory::{
    write_jsonl, AuthorizationRef, Error, ExportOptions, Inventory, Observation, PortState,
    ProtocolLabel, ServiceKey, SourceId, Transport,
};

fn main() -> Result<(), Error> {
    let auth = AuthorizationRef::new("ENG-2026-001")?;
    let host = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

    let mut inv: Inventory<16> = Inventory::with_scope(auth);
    inv.observe(
        &Observation::new(ServiceKey::new(host, Transport::Tcp, 22)?, PortState::Open, auth, 1_000, SourceId(1))
            .with_protocol(ProtocolLabel::new("ssh")?)
            .with_banner(b"SSH-2.0-Synthetic_1.0"),
    )?;
    inv.observe(
        &Observation::new(ServiceKey::new(host, Transport::Udp, 161)?, PortState::Filtered, auth, 1_000, SourceId(1)),
    )?;

    let mut out = String::new();
    // Writing into a String cannot fail.
    if write_jsonl(&mut out, &inv, &ExportOptions::redacted()).is_ok() {
        print!("{out}");
    }
    Ok(())
}
