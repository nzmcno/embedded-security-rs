//! Feeds two synthetic Router Advertisements (one from an authorized router,
//! one from an unknown router) and a Neighbor Advertisement that rebinds an
//! address, then prints the findings. Synthetic data only (fe80::/10,
//! 2001:db8::/32, locally administered MACs). Not executed in the authoring
//! phase: `cargo run --example watch_segment`.

use core::net::Ipv6Addr;

use embedded_sec_ndp_observation::{
    icmpv6_checksum, AuthorizedRouter, Findings, Ipv6Meta, MacAddr, NdpMonitor, NdpMonitorConfig,
    NdpPolicy,
};

const ROUTER: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 1);
const ROGUE: Ipv6Addr = Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, 0x66);
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xFF02, 0, 0, 0, 0, 0, 0, 1);
const HOST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xDB8, 1, 0, 0, 0, 0, 0x0A);
const ROUTER_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const ROGUE_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x66]);
const HOST_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x0A]);

/// RA: hop limit 64, lifetime 1800 s, SLLA, Prefix Information 2001:db8:1::/64.
fn router_advertisement(mac: MacAddr) -> Vec<u8> {
    let mut v = vec![
        0x86, 0x00, 0x00, 0x00, // type 134, code 0, checksum (filled below)
        0x40, 0x00, 0x07, 0x08, // cur hop limit 64, flags 0, lifetime 1800
        0, 0, 0, 0, 0, 0, 0, 0, // reachable time, retrans timer
        0x01, 0x01, // SLLA, length 1
    ];
    v.extend_from_slice(&mac.octets());
    v.extend_from_slice(&[
        0x03, 0x04, 0x40, 0xC0, // PIO, length 4, /64, L=1 A=1
        0x00, 0x00, 0x0E, 0x10, // valid 3600 s
        0x00, 0x00, 0x07, 0x08, // preferred 1800 s
        0, 0, 0, 0, // reserved
        0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    v
}

/// Unsolicited NA for HOST with the override flag and a TLLA option.
fn neighbor_advertisement(mac: MacAddr) -> Vec<u8> {
    let mut v = vec![0x88, 0x00, 0x00, 0x00, 0x20, 0, 0, 0];
    v.extend_from_slice(&HOST.octets());
    v.extend_from_slice(&[0x02, 0x01]);
    v.extend_from_slice(&mac.octets());
    v
}

fn sealed(mut msg: Vec<u8>, meta: &Ipv6Meta) -> Vec<u8> {
    if let Some(sum) = icmpv6_checksum(meta.source, meta.destination, &msg) {
        msg[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    msg
}

fn main() {
    static ROUTERS: [AuthorizedRouter; 1] = [AuthorizedRouter::with_mac(ROUTER, ROUTER_MAC)];
    let policy = NdpPolicy {
        authorized_routers: Some(&ROUTERS),
        ..NdpPolicy::DEFAULT
    };
    let mut monitor: NdpMonitor<32, 4, 8, 4> = NdpMonitor::new(NdpMonitorConfig::DEFAULT);
    let mut findings: Findings<16> = Findings::new();

    let steps = [
        (Ipv6Meta::new(ROUTER, ALL_NODES, 255).with_link_source(ROUTER_MAC), router_advertisement(ROUTER_MAC)),
        (Ipv6Meta::new(ROGUE, ALL_NODES, 255).with_link_source(ROGUE_MAC), router_advertisement(ROGUE_MAC)),
        (Ipv6Meta::new(HOST, ALL_NODES, 255).with_link_source(HOST_MAC), neighbor_advertisement(HOST_MAC)),
        (Ipv6Meta::new(HOST, ALL_NODES, 255).with_link_source(ROGUE_MAC), neighbor_advertisement(ROGUE_MAC)),
    ];
    for (i, (meta, msg)) in steps.into_iter().enumerate() {
        let now_ms = u64::try_from(i).unwrap_or(u64::MAX) * 1_000;
        let msg = sealed(msg, &meta);
        let outcome = monitor.observe(&policy, &msg, &meta, now_ms, &mut findings);
        println!("t={now_ms} ms {outcome:?}");
        for f in findings.iter() {
            println!("  [{}] {}: {f:?}", f.severity(), f.kind());
        }
        findings.clear();
    }
    let stats = monitor.stats();
    println!("messages={} neighbours={}", stats.messages, monitor.neighbors().count());
}
