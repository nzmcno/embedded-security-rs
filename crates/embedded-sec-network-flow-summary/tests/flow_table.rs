//! Integration tests for the public flow-table API.
//!
//! All addresses are documentation ranges (RFC 5737, RFC 3849).

use core::net::{Ipv4Addr, Ipv6Addr};

use embedded_sec_network_flow_summary::{
    ip_protocol, Counter, Direction, FlowKey, FlowRecord, FlowTable, FlowTableConfig,
    FullTablePolicy, RecordOutcome, TcpFlags,
};
use proptest::prelude::*;

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

fn udp(n: u16) -> FlowKey {
    FlowKey::ipv4(CLIENT, SERVER, 40_000 + n, 53, ip_protocol::UDP)
}

fn config(idle_ms: u64, when_full: FullTablePolicy) -> FlowTableConfig {
    FlowTableConfig::new(idle_ms, when_full)
}

#[test]
fn tcp_handshake_and_teardown_counts_flags() {
    let mut table: FlowTable<8> = FlowTable::new(FlowTableConfig::default());
    let c2s = FlowKey::ipv4(CLIENT, SERVER, 50_000, 443, ip_protocol::TCP);
    let s2c = c2s.reversed();

    assert_eq!(table.record(c2s, 74, Some(TcpFlags::SYN), 0), RecordOutcome::Created);
    assert_eq!(
        table.record(s2c, 74, Some(TcpFlags::SYN | TcpFlags::ACK), 1),
        RecordOutcome::Updated(Direction::Reverse)
    );
    assert_eq!(
        table.record(c2s, 66, Some(TcpFlags::ACK), 2),
        RecordOutcome::Updated(Direction::Forward)
    );
    table.record(c2s, 66, Some(TcpFlags::FIN | TcpFlags::ACK), 10);
    table.record(s2c, 66, Some(TcpFlags::FIN | TcpFlags::ACK), 11);
    table.record(s2c, 54, Some(TcpFlags::RST), 12);

    let flow = table.get(&c2s).copied().expect("flow exists");
    assert_eq!(flow.key(), c2s, "orientation of the first packet is kept");
    assert_eq!(flow.forward(), Counter { packets: 3, bytes: 74 + 66 + 66 });
    assert_eq!(flow.reverse(), Counter { packets: 3, bytes: 74 + 66 + 54 });
    assert_eq!(flow.tcp_flags().syn, 2);
    assert_eq!(flow.tcp_flags().fin, 2);
    assert_eq!(flow.tcp_flags().rst, 1);
    assert_eq!(flow.first_seen_ms(), 0);
    assert_eq!(flow.last_seen_ms(), 12);
    assert_eq!(table.protocols().tcp.packets, 6);
    assert_eq!(table.protocols().ipv4.packets, 6);
}

#[test]
fn ipv6_flow_is_tracked_separately() {
    let mut table: FlowTable<4> = FlowTable::new(FlowTableConfig::default());
    let v6 = FlowKey::ipv6(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        0,
        0,
        ip_protocol::ICMPV6,
    );
    table.record(v6, 104, None, 0);
    table.record(udp(1), 80, None, 0);
    assert_eq!(table.len(), 2);
    assert_eq!(table.protocols().ipv6, Counter { packets: 1, bytes: 104 });
    assert_eq!(table.protocols().icmpv6.packets, 1);
    assert_eq!(table.protocols().udp.packets, 1);
}

#[test]
fn fill_to_capacity_exactly() {
    let mut table: FlowTable<3> = FlowTable::new(config(0, FullTablePolicy::AggregateNewFlows));
    for n in 0..3 {
        assert_eq!(table.record(udp(n), 10, None, u64::from(n)), RecordOutcome::Created);
    }
    assert_eq!(table.len(), 3);
    assert_eq!(table.record(udp(3), 10, None, 3), RecordOutcome::Untracked);
    assert_eq!(table.len(), 3);
    assert_eq!(table.overflow().untracked_packets, 1);
    // Existing flows keep updating while full.
    assert_eq!(
        table.record(udp(0), 10, None, 4),
        RecordOutcome::Updated(Direction::Forward)
    );
}

#[test]
fn full_table_reclaims_idle_flow_before_evicting() {
    let mut table: FlowTable<2> =
        FlowTable::new(config(100, FullTablePolicy::EvictLeastRecentlySeen));
    table.record(udp(0), 10, None, 0); // will be idle at t=150
    table.record(udp(1), 20, None, 120); // fresh at t=150
    assert_eq!(table.record(udp(2), 30, None, 150), RecordOutcome::CreatedAfterReclaim);
    assert!(table.get(&udp(0)).is_none());
    assert!(table.get(&udp(1)).is_some());
    assert!(table.get(&udp(2)).is_some());
    let overflow = *table.overflow();
    assert_eq!(overflow.reclaimed_idle_flows, 1);
    assert_eq!(overflow.evicted_flows, 0);
    assert_eq!(overflow.traffic, Counter { packets: 1, bytes: 10 });
}

#[test]
fn full_table_evicts_least_recently_seen() {
    let mut table: FlowTable<2> =
        FlowTable::new(config(0, FullTablePolicy::EvictLeastRecentlySeen));
    table.record(udp(0), 10, None, 5);
    table.record(udp(1), 20, None, 1);
    table.record(udp(0), 10, None, 6);
    assert_eq!(table.record(udp(2), 30, None, 7), RecordOutcome::CreatedAfterEviction);
    assert!(table.get(&udp(1)).is_none(), "udp(1) was least recently seen");
    assert_eq!(table.overflow().evicted_flows, 1);
    assert_eq!(table.overflow().traffic, Counter { packets: 1, bytes: 20 });
    assert_eq!(table.len(), 2);
}

#[test]
fn poll_expired_returns_oldest_idle_first_and_respects_boundary() {
    let mut table: FlowTable<4> = FlowTable::new(config(50, FullTablePolicy::AggregateNewFlows));
    table.record(udp(0), 1, None, 10);
    table.record(udp(1), 1, None, 0);
    table.record(udp(2), 1, None, 40);
    // t = 49: nothing has been silent for 50 ms yet.
    assert!(table.poll_expired(49).is_none());
    // t = 60: udp(1) (last seen 0) and udp(0) (last seen 10) are idle.
    assert_eq!(table.poll_expired(60).map(|r| r.key()), Some(udp(1)));
    assert_eq!(table.poll_expired(60).map(|r| r.key()), Some(udp(0)));
    assert!(table.poll_expired(60).is_none());
    assert_eq!(table.len(), 1);
}

#[test]
fn zero_timeout_never_expires() {
    let mut table: FlowTable<2> = FlowTable::new(config(0, FullTablePolicy::AggregateNewFlows));
    table.record(udp(0), 1, None, 0);
    assert!(table.poll_expired(u64::MAX).is_none());
}

#[test]
fn remove_and_pop_hand_records_out() {
    let mut table: FlowTable<4> = FlowTable::new(FlowTableConfig::default());
    table.record(udp(0), 1, None, 0);
    table.record(udp(1), 1, None, 0);
    assert_eq!(table.remove(&udp(0).reversed()).map(|r| r.key()), Some(udp(0)));
    assert!(table.remove(&udp(0)).is_none());
    assert_eq!(table.pop().map(|r| r.key()), Some(udp(1)));
    assert!(table.pop().is_none());
    assert!(table.is_empty());
}

#[test]
fn top_by_bytes_orders_and_bounds() {
    let mut table: FlowTable<5> = FlowTable::new(FlowTableConfig::default());
    let sizes = [300u32, 100, 500, 200, 400];
    for (n, size) in (0u16..).zip(sizes) {
        table.record(udp(n), size, None, 0);
    }
    let top = table.top_by_bytes::<3>();
    assert_eq!(top.len(), 3);
    let bytes: Vec<u64> = top.iter().map(|r| r.total().bytes).collect();
    assert_eq!(bytes, vec![500, 400, 300]);
    assert!(top.get(3).is_none());

    let none = table.top_by_bytes::<0>();
    assert!(none.is_empty());

    let all = table.top_by_bytes::<8>();
    assert_eq!(all.len(), 5);
    let bytes: Vec<u64> = all.iter().map(|r| r.total().bytes).collect();
    assert_eq!(bytes, vec![500, 400, 300, 200, 100]);
}

#[test]
fn top_by_bytes_ties_keep_slot_order() {
    let mut table: FlowTable<3> = FlowTable::new(FlowTableConfig::default());
    table.record(udp(0), 100, None, 0);
    table.record(udp(1), 100, None, 0);
    table.record(udp(2), 100, None, 0);
    let top = table.top_by_bytes::<2>();
    let keys: Vec<FlowKey> = top.iter().map(FlowRecord::key).collect();
    assert_eq!(keys, vec![udp(0), udp(1)]);
}

#[test]
fn max_length_packets_saturate_not_wrap() {
    let mut table: FlowTable<1> = FlowTable::new(FlowTableConfig::default());
    for t in 0..4 {
        table.record(udp(0), u32::MAX, None, t);
    }
    let flow = table.get(&udp(0)).copied().expect("flow exists");
    assert_eq!(flow.forward().bytes, 4 * u64::from(u32::MAX));
}

fn sum_active<const N: usize>(table: &FlowTable<N>) -> Counter {
    table
        .iter()
        .fold(Counter::ZERO, |acc, r| acc.saturating_sum(r.total()))
}

#[derive(Debug, Clone)]
enum Op {
    Record { flow: u8, reverse: bool, len: u16, dt: u8, flags: Option<u8> },
    PollExpired { dt: u8 },
    Remove { flow: u8 },
    Pop,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u8..12, any::<bool>(), any::<u16>(), any::<u8>(), proptest::option::of(any::<u8>()))
            .prop_map(|(flow, reverse, len, dt, flags)| Op::Record { flow, reverse, len, dt, flags }),
        1 => any::<u8>().prop_map(|dt| Op::PollExpired { dt }),
        1 => (0u8..12).prop_map(|flow| Op::Remove { flow }),
        1 => Just(Op::Pop),
    ]
}

fn proptest_key(flow: u8) -> FlowKey {
    let proto = if flow % 2 == 0 { ip_protocol::TCP } else { ip_protocol::UDP };
    FlowKey::ipv4(CLIENT, SERVER, 1_000 + u16::from(flow), 80, proto)
}

fn run_conservation(ops: &[Op], policy: FullTablePolicy) {
    let mut table: FlowTable<4> = FlowTable::new(config(64, policy));
    let mut handed_out = Counter::ZERO;
    let mut now: u64 = 0;
    for op in ops {
        match *op {
            Op::Record { flow, reverse, len, dt, flags } => {
                now += u64::from(dt);
                let key = if reverse { proptest_key(flow).reversed() } else { proptest_key(flow) };
                table.record(key, u32::from(len), flags.map(TcpFlags::from_bits), now);
            }
            Op::PollExpired { dt } => {
                now += u64::from(dt);
                while let Some(r) = table.poll_expired(now) {
                    assert!(now - r.last_seen_ms() >= 64);
                    handed_out = handed_out.saturating_sum(r.total());
                }
            }
            Op::Remove { flow } => {
                if let Some(r) = table.remove(&proptest_key(flow)) {
                    handed_out = handed_out.saturating_sum(r.total());
                }
            }
            Op::Pop => {
                if let Some(r) = table.pop() {
                    handed_out = handed_out.saturating_sum(r.total());
                }
            }
        }
        assert!(table.len() <= table.capacity());
        assert_eq!(table.iter().count(), table.len());
        let accounted = sum_active(&table)
            .saturating_sum(table.overflow().traffic)
            .saturating_sum(handed_out);
        assert_eq!(accounted, table.totals(), "accounting must be conserved");
        for r in table.iter() {
            assert!(r.first_seen_ms() <= r.last_seen_ms());
        }
    }
}

proptest! {
    #[test]
    fn accounting_is_conserved_with_eviction(ops in proptest::collection::vec(op_strategy(), 0..200)) {
        run_conservation(&ops, FullTablePolicy::EvictLeastRecentlySeen);
    }

    #[test]
    fn accounting_is_conserved_with_aggregation(ops in proptest::collection::vec(op_strategy(), 0..200)) {
        run_conservation(&ops, FullTablePolicy::AggregateNewFlows);
    }

    #[test]
    fn arbitrary_timestamps_never_panic(
        stamps in proptest::collection::vec(any::<u64>(), 0..64),
        lens in proptest::collection::vec(any::<u32>(), 64),
    ) {
        let mut table: FlowTable<3> = FlowTable::new(config(1, FullTablePolicy::EvictLeastRecentlySeen));
        for (i, t) in stamps.iter().enumerate() {
            let len = lens.get(i).copied().unwrap_or(0);
            let flow = u8::try_from(i % 7).unwrap_or(0);
            table.record(proptest_key(flow), len, Some(TcpFlags::from_bits(0xFF)), *t);
            let _ = table.poll_expired(*t);
            let _ = table.top_by_bytes::<2>();
        }
    }
}
