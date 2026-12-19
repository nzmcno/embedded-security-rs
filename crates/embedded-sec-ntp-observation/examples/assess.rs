//! Assesses a synthetic NTPv4 server response against the caller's own
//! request timing. Authored, not executed; performs no network I/O.

use embedded_sec_ntp_observation::{assess, Exchange, NtpMessage, NtpPolicy, Timestamp};

/// LI=0 VN=4 Mode=4, stratum 2, poll 6, precision -20, root delay/dispersion
/// small, refid 192.0.2.1 (RFC 5737), origin T1, receive T1+1 s,
/// transmit T1+1.5 s.
const RESPONSE: [u8; 48] = [
    0x24, 0x02, 0x06, 0xEC, // LI/VN/Mode, stratum, poll, precision
    0x00, 0x00, 0x00, 0x10, // root delay
    0x00, 0x00, 0x00, 0x20, // root dispersion
    0xC0, 0x00, 0x02, 0x01, // reference id
    0xE7, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // reference timestamp
    0xE7, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // origin (T1)
    0xE7, 0xB0, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // receive (T2)
    0xE7, 0xB0, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00, // transmit (T3)
];

fn main() {
    let msg = match NtpMessage::parse(&RESPONSE) {
        Ok(m) => m,
        Err(e) => {
            println!("rejected: {e}");
            return;
        }
    };
    let t1 = Timestamp(0xE7B0_0000_0000_0000);
    let t4 = Timestamp(0xE7B0_0002_0000_0000);
    let report = assess(&msg, Some(&Exchange::new(t1, t4)), &NtpPolicy::new(), |f| {
        println!("finding: {f} ({:?})", f.severity());
    });
    if let Some(m) = report.measurement {
        println!("offset {} ms, delay {} ms", m.offset.to_millis(), m.delay.to_millis());
    }
    // Era handling: interpret T3 relative to a caller-supplied reference.
    if let NtpMessage::Time(t) = msg {
        let unix = t.transmit_ts.to_unix_seconds_near(1_900_000_000);
        println!("server transmit time: unix {unix}");
    }
}
