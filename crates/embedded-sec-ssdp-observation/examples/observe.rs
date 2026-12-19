//! Validates a synthetic SSDP advertisement and records it in an inventory.
//! Authored, not executed. The LOCATION points to a documentation address
//! (RFC 5737) and is therefore reported as non-private; it is never fetched.

use embedded_sec_ssdp_observation::{validate, DeviceInventory, ParseLimits, SsdpMessage, SsdpPolicy};

const DATAGRAM: &[u8] = b"NOTIFY * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
CACHE-CONTROL: max-age=1800\r\n\
LOCATION: http://203.0.113.5/desc.xml\r\n\
NT: upnp:rootdevice\r\n\
NTS: ssdp:alive\r\n\
SERVER: SynthOS/1.0 UPnP/2.0 SynthDevice/0.1\r\n\
USN: uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice\r\n\
\r\n";

fn main() {
    let msg: SsdpMessage<'_, 32> = match SsdpMessage::parse(DATAGRAM, &ParseLimits::new()) {
        Ok(m) => m,
        Err(e) => {
            println!("rejected: {e}");
            return;
        }
    };
    let report = validate(&msg, &SsdpPolicy::new(), |f| {
        println!("finding: {f} severity={:?}", f.severity());
    });
    println!("findings={} highest={:?}", report.findings, report.highest);

    let mut inventory: DeviceInventory<8> = DeviceInventory::new();
    let outcome = inventory.observe(&msg, 0);
    println!("inventory: {outcome:?}, {} entries", inventory.len());
}
