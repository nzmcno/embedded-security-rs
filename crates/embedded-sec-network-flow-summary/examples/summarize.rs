//! Summarises a handful of synthetic packets and prints the top flows.
//!
//! Host-only example (uses `std` printing); the library itself is `no_std`.
//! Addresses are RFC 5737 documentation addresses.

use core::net::Ipv4Addr;

use embedded_sec_network_flow_summary::{
    ip_protocol, FlowKey, FlowTable, FlowTableConfig, FullTablePolicy, TcpFlags,
};

fn main() {
    let mut table: FlowTable<16> =
        FlowTable::new(FlowTableConfig::new(30_000, FullTablePolicy::EvictLeastRecentlySeen));

    let client = Ipv4Addr::new(192, 0, 2, 10);
    let web = FlowKey::ipv4(client, Ipv4Addr::new(198, 51, 100, 1), 50_000, 443, ip_protocol::TCP);
    let dns = FlowKey::ipv4(client, Ipv4Addr::new(198, 51, 100, 53), 40_000, 53, ip_protocol::UDP);

    table.record(dns, 74, None, 0);
    table.record(dns.reversed(), 120, None, 3);
    table.record(web, 74, Some(TcpFlags::SYN), 5);
    table.record(web.reversed(), 74, Some(TcpFlags::SYN | TcpFlags::ACK), 6);
    table.record(web, 66, Some(TcpFlags::ACK), 7);
    table.record(web.reversed(), 1_514, Some(TcpFlags::ACK), 9);

    for (rank, flow) in table.top_by_bytes::<4>().iter().enumerate() {
        let key = flow.key();
        println!(
            "#{rank}: {:?} {} -> {} proto {} fwd {}p/{}B rev {}p/{}B syn {} dur {} ms",
            key.ip(),
            key.src_port(),
            key.dst_port(),
            key.protocol(),
            flow.forward().packets,
            flow.forward().bytes,
            flow.reverse().packets,
            flow.reverse().bytes,
            flow.tcp_flags().syn,
            flow.duration_ms(),
        );
    }
    println!("totals: {:?}", table.totals());
    println!("overflow: {:?}", table.overflow());
}
