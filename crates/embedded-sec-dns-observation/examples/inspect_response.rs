//! Analyzes a synthetic DNS response and prints its findings and answers.
//!
//! Experimental: authored but never compiled or run.

use embedded_sec_dns_observation::{analyze, Entry, Limits, Message, Policy, RcodeStats};

fn main() {
    // Synthetic response for www.example.com A (RFC 2606 name, RFC 5737 address)
    // with a 10-second TTL and two trailing octets.
    let msg: &[u8] = &[
        0xBE, 0xEF, 0x81, 0x80, // id, flags: QR RD RA, NOERROR
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // qd=1 an=1 ns=0 ar=0
        3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        0x00, 0x01, 0x00, 0x01, // A IN
        0xC0, 0x0C, // owner: pointer to offset 12
        0x00, 0x01, 0x00, 0x01, // A IN
        0x00, 0x00, 0x00, 0x0A, // TTL 10
        0x00, 0x04, 192, 0, 2, 1, // 192.0.2.1
        0xAA, 0xBB, // trailing garbage
    ];

    let report = analyze::<16>(msg, &Policy::default());
    println!("well formed: {}", report.is_well_formed());
    for f in report.findings() {
        println!("{:?} {:?} at {:?}/{:?}", f.severity, f.kind, f.section, f.index);
    }

    if let Ok(parsed) = Message::parse(msg, Limits::default()) {
        let mut stats = RcodeStats::new();
        stats.observe(&parsed.header());
        for entry in parsed.entries().flatten() {
            if let Entry::Record { record, .. } = entry {
                println!("{} {:?} ttl={} {:?}", record.name, record.rtype, record.ttl, record.data());
            }
        }
        println!("error responses: {} permille", stats.error_permille());
    }
}
