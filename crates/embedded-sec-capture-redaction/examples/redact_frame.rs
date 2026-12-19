//! Redacts a synthetic Ethernet/IPv4/UDP frame with two policies and prints
//! the result. Host example; the library itself is `no_std`.

use embedded_sec_capture_redaction::{PayloadAction, RedactionPolicy, Redactor};

/// 02:00:00:00:00:02 <- 02:00:00:00:00:01, IPv4 192.0.2.1 -> 198.51.100.7,
/// UDP 5353 -> 53, payload DE AD BE EF. Locally administered MACs and RFC 5737
/// documentation addresses only.
const FRAME: [u8; 46] = [
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, // Ethernet
    0x45, 0x00, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x8E, 0x90, // IPv4 ...
    0xC0, 0x00, 0x02, 0x01, 0xC6, 0x33, 0x64, 0x07, // ... src, dst
    0x14, 0xE9, 0x00, 0x35, 0x00, 0x0C, 0x12, 0x34, // UDP
    0xDE, 0xAD, 0xBE, 0xEF, // payload
];

fn main() {
    let mut frame = FRAME;
    let report = Redactor::new(RedactionPolicy::strict()).ethernet(&mut frame);
    println!("strict: {:02x?}", &frame[..report.new_len]);
    println!("report: {report:?}");

    let mut policy = RedactionPolicy::network_prefixes();
    policy.payload = PayloadAction::Zero;
    let mut frame = FRAME;
    let report = Redactor::new(policy).ethernet(&mut frame);
    println!("prefixes + zeroed payload: {:02x?}", &frame[..report.new_len]);
    if let Some(u) = report.unparsed {
        println!("fallback applied: {u}");
    }
}
