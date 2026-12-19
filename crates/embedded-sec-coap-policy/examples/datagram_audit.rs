//! Audits a few synthetic CoAP datagrams against a policy that requires OSCORE
//! and prints the findings. Host example (uses `std`); not run in the
//! authoring phase.

use embedded_sec_coap_policy::{CoapMonitor, CoapPolicy, Findings, MessageContext};

fn main() {
    // CON GET /temp, message id 0x1234, no token, no OSCORE option.
    let get_temp: &[u8] = &[0x40, 0x01, 0x12, 0x34, 0xB4, b't', b'e', b'm', b'p'];
    // CON GET with Observe = 0 (0x60) and Uri-Path "led" (0x53 = delta 5 => 11),
    // sent to a multicast group (caller metadata).
    let observe_multicast: &[u8] = &[0x41, 0x01, 0x00, 0x02, 0x07, 0x60, 0x53, b'l', b'e', b'd'];
    // RST that wrongly carries 2.05 Content.
    let bad_reset: &[u8] = &[0x70, 0x45, 0x00, 0x03];
    // Payload marker with no payload: message format error.
    let truncated: &[u8] = &[0x50, 0x02, 0x00, 0x04, 0xFF];

    let policy = CoapPolicy::new().with_required_oscore(true);
    let mut monitor = CoapMonitor::new();
    let mut findings: Findings<16> = Findings::new();

    let datagrams = [
        (get_temp, false),
        (observe_multicast, true),
        (bad_reset, false),
        (truncated, false),
    ];
    for (i, (bytes, multicast)) in datagrams.into_iter().enumerate() {
        let ctx = MessageContext::new(multicast);
        match monitor.inspect(bytes, &ctx, &policy, &mut findings) {
            Ok(msg) => println!("datagram {i}: {msg:?}"),
            Err(e) => println!("datagram {i}: format error: {e}"),
        }
    }
    for finding in findings.iter() {
        println!("{:?}: {:?}", finding.severity, finding.kind);
    }
    println!("counters: {:?}", monitor.counters());
}
