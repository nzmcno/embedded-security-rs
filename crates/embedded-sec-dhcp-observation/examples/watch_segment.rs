//! Feeds two synthetic DHCPOFFERs (same transaction id, different servers)
//! through `analyze_segment` and prints the findings.
//!
//! Experimental: authored but never compiled or run.

use embedded_sec_dhcp_observation::{analyze_segment, Policy, ServerTable, MAGIC_COOKIE};
use std::net::Ipv4Addr;

/// Builds an OFFER of `yiaddr` from `server` (RFC 5737 addresses,
/// locally administered client MAC 02:00:00:00:00:01).
fn offer(server: [u8; 4], yiaddr: [u8; 4]) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    m[0] = 2; // BOOTREPLY
    m[1] = 1; // Ethernet
    m[2] = 6; // hlen
    m[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes()); // xid
    m[16..20].copy_from_slice(&yiaddr);
    m[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
    m[236..240].copy_from_slice(&MAGIC_COOKIE);
    m.extend_from_slice(&[53, 1, 2]); // DHCPOFFER
    m.extend_from_slice(&[54, 4]);
    m.extend_from_slice(&server); // server identifier
    m.extend_from_slice(&[51, 4, 0, 0, 0x0E, 0x10]); // lease 3600 s
    m.extend_from_slice(&[1, 4, 255, 255, 255, 0]); // /24
    m.push(255); // End
    m
}

fn main() {
    const AUTHORIZED: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 0, 2, 1)];
    let mut policy = Policy::default();
    policy.allowed_servers = &AUTHORIZED;
    let mut table = ServerTable::<8>::new();

    let legit = offer([192, 0, 2, 1], [192, 0, 2, 10]);
    let rogue = offer([198, 51, 100, 66], [198, 51, 100, 10]);

    for (now_ms, msg) in [(1_000u64, &legit), (1_150, &rogue)] {
        let report = analyze_segment::<16, 8>(msg, &policy, &mut table, now_ms);
        println!("t={now_ms} ms: {} finding(s)", report.len());
        for f in report.findings() {
            println!("  {:?} {:?}", f.severity, f.kind);
        }
    }
    for entry in table.entries() {
        println!("server {} offers={} acks={}", entry.server_id, entry.offers, entry.acks);
    }
}
