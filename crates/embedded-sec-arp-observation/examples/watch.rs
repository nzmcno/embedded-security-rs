//! Feeds a few synthetic ARP packets to the monitor and prints findings.
//!
//! Host-only example (uses `std` printing); the library itself is `no_std`.
//! Passive analysis only: nothing is transmitted.

use core::net::Ipv4Addr;

use embedded_sec_arp_observation::{
    parse_arp, ArpMonitor, ArpMonitorConfig, ArpPacket, Findings, MacAddr, Operation,
};

fn main() {
    let gateway_ip = Ipv4Addr::new(192, 0, 2, 1);
    let host_ip = Ipv4Addr::new(192, 0, 2, 20);
    let gateway_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let other_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x66]);

    let mut monitor: ArpMonitor<32, 8> = ArpMonitor::new(ArpMonitorConfig {
        track_requests: true,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut findings: Findings<16> = Findings::new();

    let announce = ArpPacket {
        operation: Operation::Reply,
        sender_mac: gateway_mac,
        sender_ip: gateway_ip,
        target_mac: MacAddr::BROADCAST,
        target_ip: gateway_ip,
    };
    let conflicting = ArpPacket {
        operation: Operation::Reply,
        sender_mac: other_mac,
        sender_ip: gateway_ip,
        target_mac: MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x20]),
        target_ip: host_ip,
    };

    // Round-trip through the wire format to exercise the parser.
    for (t, packet) in [(1_000u64, announce), (5_000, conflicting)] {
        match parse_arp(&packet.to_bytes()) {
            Ok(parsed) => monitor.observe_packet(&parsed, t, &mut findings),
            Err(e) => println!("parse error: {e}"),
        }
    }

    for f in findings.iter() {
        println!("{} at {} ms: {:?}", f.kind(), f.at_ms(), f);
    }
    println!("dropped: {}, stats: {:?}", findings.dropped(), monitor.stats());
}
