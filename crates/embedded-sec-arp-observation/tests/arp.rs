//! Integration tests: parser fixtures and monitor scenarios.
//!
//! All packets are synthetic. MACs are locally administered
//! (02:00:00:00:00:xx); IPv4 addresses are from 192.0.2.0/24 (RFC 5737).

use core::net::Ipv4Addr;
use core::num::NonZeroU16;

use embedded_sec_arp_observation::{
    parse_arp, parse_ethernet_arp, ArpMonitor, ArpMonitorConfig, ArpPacket, Error, Finding,
    FindingKind, Findings, MacAddr, Operation,
};
use proptest::prelude::*;

const HOST_A: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
const HOST_B: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
const HOST_C: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
const IP_A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const IP_B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// Ethernet II frame: ARP request "who has 192.0.2.2? tell 192.0.2.1",
/// padded to the 60-byte Ethernet minimum (without FCS).
#[rustfmt::skip]
const FRAME_REQUEST: [u8; 60] = [
    // Ethernet destination ff:ff:ff:ff:ff:ff (broadcast)
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    // Ethernet source 02:00:00:00:00:01
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    // EtherType 0x0806 (ARP)
    0x08, 0x06,
    // htype 1 (Ethernet), ptype 0x0800 (IPv4), hlen 6, plen 4, oper 1 (request)
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
    // sha 02:00:00:00:00:01, spa 192.0.2.1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x00, 0x02, 0x01,
    // tha 00:00:00:00:00:00, tpa 192.0.2.2
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x02, 0x02,
    // 18 bytes of padding (14 + 28 + 18 = 60)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Ethernet II frame: ARP reply "192.0.2.2 is at 02:00:00:00:00:02" to 192.0.2.1.
#[rustfmt::skip]
const FRAME_REPLY: [u8; 42] = [
    // Ethernet destination 02:00:00:00:00:01, source 02:00:00:00:00:02
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
    // EtherType 0x0806 (ARP)
    0x08, 0x06,
    // htype 1, ptype 0x0800, hlen 6, plen 4, oper 2 (reply)
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02,
    // sha 02:00:00:00:00:02, spa 192.0.2.2
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0xC0, 0x00, 0x02, 0x02,
    // tha 02:00:00:00:00:01, tpa 192.0.2.1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x00, 0x02, 0x01,
];

/// 802.1Q-tagged ARP request, VLAN 100 (TCI 0x0064, PCP 0, DEI 0).
#[rustfmt::skip]
const FRAME_VLAN_REQUEST: [u8; 46] = [
    // Ethernet destination broadcast, source 02:00:00:00:00:01
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    // TPID 0x8100, TCI 0x0064 (VID 100), inner EtherType 0x0806
    0x81, 0x00, 0x00, 0x64, 0x08, 0x06,
    // htype 1, ptype 0x0800, hlen 6, plen 4, oper 1
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
    // sha 02:00:00:00:00:01, spa 192.0.2.1
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xC0, 0x00, 0x02, 0x01,
    // tha zero, tpa 192.0.2.2
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x02, 0x02,
];

/// ARP probe (RFC 5227 §2.1.1): spa 0.0.0.0, tha zero, tpa 192.0.2.7.
#[rustfmt::skip]
const PROBE: [u8; 28] = [
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, // Ethernet/IPv4, request
    0x02, 0x00, 0x00, 0x00, 0x00, 0x03,             // sha 02:00:00:00:00:03
    0x00, 0x00, 0x00, 0x00,                         // spa 0.0.0.0
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // tha zero
    0xC0, 0x00, 0x02, 0x07,                         // tpa 192.0.2.7
];

/// Gratuitous ARP request / announcement: spa == tpa == 192.0.2.1.
#[rustfmt::skip]
const GRATUITOUS: [u8; 28] = [
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, // Ethernet/IPv4, request
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01,             // sha 02:00:00:00:00:01
    0xC0, 0x00, 0x02, 0x01,                         // spa 192.0.2.1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,             // tha zero
    0xC0, 0x00, 0x02, 0x01,                         // tpa 192.0.2.1
];

fn reply(sender_mac: MacAddr, sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> ArpPacket {
    ArpPacket {
        operation: Operation::Reply,
        sender_mac,
        sender_ip,
        target_mac: HOST_A,
        target_ip,
    }
}

fn monitor(config: ArpMonitorConfig) -> ArpMonitor<8, 4> {
    ArpMonitor::new(config)
}

fn kinds<const M: usize>(out: &Findings<M>) -> Vec<FindingKind> {
    out.iter().map(Finding::kind).collect()
}

// ---------------------------------------------------------------- parser

#[test]
fn parses_padded_request_frame() {
    let f = parse_ethernet_arp(&FRAME_REQUEST).expect("valid frame");
    assert_eq!(f.eth_dst, MacAddr::BROADCAST);
    assert_eq!(f.eth_src, HOST_A);
    assert_eq!(f.vlan_id, None);
    assert_eq!(f.packet.operation, Operation::Request);
    assert_eq!(f.packet.sender_mac, HOST_A);
    assert_eq!(f.packet.sender_ip, IP_A);
    assert_eq!(f.packet.target_mac, MacAddr::ZERO);
    assert_eq!(f.packet.target_ip, IP_B);
}

#[test]
fn parses_reply_frame() {
    let f = parse_ethernet_arp(&FRAME_REPLY).expect("valid frame");
    assert_eq!(f.packet.operation, Operation::Reply);
    assert_eq!(f.packet.sender_mac, HOST_B);
    assert_eq!(f.packet.target_mac, HOST_A);
}

#[test]
fn parses_vlan_tagged_frame() {
    let f = parse_ethernet_arp(&FRAME_VLAN_REQUEST).expect("valid frame");
    assert_eq!(f.vlan_id, Some(100));
    assert_eq!(f.packet.target_ip, IP_B);
}

#[test]
fn non_arp_ethertype_is_rejected_with_value() {
    let mut frame = FRAME_REQUEST;
    frame[12] = 0x08;
    frame[13] = 0x00; // IPv4
    assert_eq!(parse_ethernet_arp(&frame), Err(Error::NotArp(0x0800)));
    let mut vlan = FRAME_VLAN_REQUEST;
    vlan[16] = 0x86;
    vlan[17] = 0xDD; // inner IPv6
    assert_eq!(parse_ethernet_arp(&vlan), Err(Error::NotArp(0x86DD)));
}

#[test]
fn every_truncation_of_a_frame_is_an_error() {
    // Copy the `const` arrays into locals so the borrowed prefixes point at
    // a named value (no reliance on constant promotion of the autoref).
    let frame = FRAME_REQUEST;
    let vlan_frame = FRAME_VLAN_REQUEST;
    // 14-byte header + 28-byte packet = 42 bytes needed.
    for cut in 0..42 {
        let prefix = frame.get(..cut).expect("in bounds");
        assert_eq!(parse_ethernet_arp(prefix), Err(Error::Truncated), "cut {cut}");
    }
    assert!(parse_ethernet_arp(frame.get(..42).expect("in bounds")).is_ok());
    // VLAN frame: 18-byte header + 28 = 46.
    for cut in 0..46 {
        let prefix = vlan_frame.get(..cut).expect("in bounds");
        assert_eq!(parse_ethernet_arp(prefix), Err(Error::Truncated), "vlan cut {cut}");
    }
}

#[test]
fn packet_helpers() {
    let probe = parse_arp(&PROBE).expect("valid");
    assert!(probe.is_probe());
    assert!(!probe.is_gratuitous());
    let grat = parse_arp(&GRATUITOUS).expect("valid");
    assert!(grat.is_gratuitous());
    assert!(!grat.is_probe());
}

// ---------------------------------------------------------------- monitor

#[test]
fn request_reply_exchange_learns_two_bindings_without_findings() {
    let mut m = monitor(ArpMonitorConfig {
        track_requests: true,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    let req = parse_ethernet_arp(&FRAME_REQUEST).expect("valid");
    let rep = parse_ethernet_arp(&FRAME_REPLY).expect("valid");
    m.observe_frame(&req, 1_000, &mut out);
    m.observe_frame(&rep, 1_001, &mut out);
    assert!(out.is_empty(), "unexpected findings: {:?}", kinds(&out));
    assert_eq!(m.binding(IP_A).map(|b| b.mac), Some(HOST_A));
    assert_eq!(m.binding(IP_B).map(|b| b.mac), Some(HOST_B));
    assert_eq!(m.stats().bindings_learned, 2);
}

#[test]
fn mapping_change_reports_old_and_new_mac() {
    let mut m = monitor(ArpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    m.observe_packet(&reply(HOST_B, IP_B, IP_A), 100, &mut out);
    m.observe_packet(&reply(HOST_B, IP_B, IP_A), 200, &mut out);
    assert!(out.is_empty());
    m.observe_packet(&reply(HOST_C, IP_B, IP_A), 300, &mut out);
    assert_eq!(
        out.get(0),
        Some(&Finding::InconsistentMapping {
            ip: IP_B,
            previous_mac: HOST_B,
            observed_mac: HOST_C,
            previous_first_seen_ms: 100,
            previous_last_seen_ms: 200,
            at_ms: 300,
        })
    );
    let b = m.binding(IP_B).copied().expect("binding");
    assert_eq!(b.mac, HOST_C);
    assert_eq!(b.changes, 1);
    assert_eq!(b.first_seen_ms, 300);
}

#[test]
fn stale_binding_is_replaced_silently() {
    let mut m = monitor(ArpMonitorConfig {
        binding_ttl_ms: 1_000,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    m.observe_packet(&reply(HOST_B, IP_B, IP_A), 0, &mut out);
    // 999 ms later: still fresh -> finding.
    m.observe_packet(&reply(HOST_C, IP_B, IP_A), 999, &mut out);
    assert!(out.contains_kind(FindingKind::InconsistentMapping));
    out.clear();
    // HOST_C binding last seen at 999; 1_999 is exactly TTL later -> stale.
    m.observe_packet(&reply(HOST_B, IP_B, IP_A), 1_999, &mut out);
    assert!(out.is_empty());
    assert_eq!(m.stats().stale_replacements, 1);
    assert_eq!(m.binding(IP_B).map(|b| b.mac), Some(HOST_B));
}

#[test]
fn one_mac_claiming_many_ips() {
    let mut m = monitor(ArpMonitorConfig {
        many_ips_threshold: NonZeroU16::new(3),
        ..ArpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    for host in 10..12u8 {
        m.observe_packet(&reply(HOST_C, Ipv4Addr::new(192, 0, 2, host), IP_A), 0, &mut out);
    }
    assert!(out.is_empty(), "2 IPs is below threshold 3");
    m.observe_packet(&reply(HOST_C, Ipv4Addr::new(192, 0, 2, 12), IP_A), 1, &mut out);
    assert_eq!(
        out.get(0),
        Some(&Finding::MacClaimsManyIps {
            mac: HOST_C,
            ip_count: 3,
            threshold: 3,
            latest_ip: Ipv4Addr::new(192, 0, 2, 12),
            at_ms: 1,
        })
    );
    // Re-observing an existing binding does not re-report.
    out.clear();
    m.observe_packet(&reply(HOST_C, Ipv4Addr::new(192, 0, 2, 12), IP_A), 2, &mut out);
    assert!(out.is_empty());
}

#[test]
fn many_ips_check_can_be_disabled() {
    let mut m = monitor(ArpMonitorConfig {
        many_ips_threshold: None,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    for host in 10..18u8 {
        m.observe_packet(&reply(HOST_C, Ipv4Addr::new(192, 0, 2, host), IP_A), 0, &mut out);
    }
    assert!(out.is_empty());
}

#[test]
fn gratuitous_arp_is_reported_and_learned() {
    let mut m = monitor(ArpMonitorConfig {
        track_requests: true,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut out: Findings<8> = Findings::new();
    m.observe_packet(&parse_arp(&GRATUITOUS).expect("valid"), 5, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::GratuitousArp]);
    assert_eq!(m.binding(IP_A).map(|b| b.mac), Some(HOST_A));
}

#[test]
fn probe_is_reported_and_not_learned() {
    let mut m = monitor(ArpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    m.observe_packet(&parse_arp(&PROBE).expect("valid"), 5, &mut out);
    assert_eq!(
        out.get(0),
        Some(&Finding::Probe {
            sender_mac: HOST_C,
            target_ip: Ipv4Addr::new(192, 0, 2, 7),
            at_ms: 5,
        })
    );
    assert_eq!(m.bindings().count(), 0);
}

#[test]
fn unsolicited_reply_only_when_tracking() {
    let mut out: Findings<8> = Findings::new();
    let mut untracked = monitor(ArpMonitorConfig::DEFAULT);
    untracked.observe_packet(&reply(HOST_B, IP_B, IP_A), 0, &mut out);
    assert!(out.is_empty());

    let mut tracked = monitor(ArpMonitorConfig {
        track_requests: true,
        request_window_ms: 500,
        ..ArpMonitorConfig::DEFAULT
    });
    tracked.observe_packet(&reply(HOST_B, IP_B, IP_A), 0, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::UnsolicitedReply]);
    out.clear();

    // Request at 1_000, reply at 1_500 (exactly the window) -> solicited.
    let req = parse_ethernet_arp(&FRAME_REQUEST).expect("valid").packet;
    tracked.observe_packet(&req, 1_000, &mut out);
    tracked.observe_packet(&reply(HOST_B, IP_B, IP_A), 1_500, &mut out);
    assert!(out.is_empty());
    // Reply at 1_501 is outside the window -> unsolicited.
    tracked.observe_packet(&reply(HOST_B, IP_B, IP_A), 1_501, &mut out);
    assert_eq!(kinds(&out), vec![FindingKind::UnsolicitedReply]);
}

#[test]
fn ethernet_source_mismatch_is_reported() {
    let mut frame = FRAME_REPLY;
    // Ethernet source -> 02:00:00:00:00:03, ARP sha stays 02:00:00:00:00:02.
    frame[11] = 0x03;
    let parsed = parse_ethernet_arp(&frame).expect("valid");
    let mut m = monitor(ArpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    m.observe_frame(&parsed, 7, &mut out);
    assert_eq!(
        out.get(0),
        Some(&Finding::EthernetSenderMismatch {
            ethernet_src: HOST_C,
            arp_sender: HOST_B,
            sender_ip: IP_B,
            at_ms: 7,
        })
    );
    // observe_packet has no Ethernet header and cannot report a mismatch.
    out.clear();
    let mut m2 = monitor(ArpMonitorConfig::DEFAULT);
    m2.observe_packet(&parsed.packet, 7, &mut out);
    assert!(out.is_empty());
}

#[test]
fn group_and_zero_sender_macs_are_invalid() {
    let mut m = monitor(ArpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    let multicast = MacAddr([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]);
    for bad in [MacAddr::BROADCAST, multicast, MacAddr::ZERO] {
        m.observe_packet(&reply(bad, IP_B, IP_A), 0, &mut out);
    }
    assert_eq!(
        kinds(&out),
        vec![
            FindingKind::InvalidSenderMac,
            FindingKind::InvalidSenderMac,
            FindingKind::InvalidSenderMac
        ]
    );
    assert_eq!(m.bindings().count(), 0);
}

#[test]
fn unknown_operation_is_reported_and_not_learned() {
    let mut bytes = GRATUITOUS;
    bytes[7] = 0x08; // oper 8 (InARP request, RFC 2390) - not interpreted
    let packet = parse_arp(&bytes).expect("parses with Unknown op");
    let mut m = monitor(ArpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    m.observe_packet(&packet, 0, &mut out);
    assert_eq!(
        out.get(0),
        Some(&Finding::UnknownOperation {
            code: 8,
            sender_mac: HOST_A,
            at_ms: 0
        })
    );
    assert_eq!(m.bindings().count(), 0);
}

#[test]
fn binding_table_exhaustion_evicts_least_recent() {
    let mut m: ArpMonitor<2, 1> = ArpMonitor::new(ArpMonitorConfig::DEFAULT);
    let mut out: Findings<8> = Findings::new();
    m.observe_packet(&reply(HOST_A, IP_A, IP_B), 10, &mut out);
    m.observe_packet(&reply(HOST_B, IP_B, IP_A), 5, &mut out);
    m.observe_packet(&reply(HOST_C, Ipv4Addr::new(192, 0, 2, 3), IP_A), 20, &mut out);
    assert_eq!(m.stats().binding_evictions, 1);
    assert!(m.binding(IP_B).is_none(), "IP_B (last seen 5) was evicted");
    assert!(m.binding(IP_A).is_some());
    assert_eq!(m.bindings().count(), 2);
}

#[test]
fn findings_overflow_is_counted() {
    let mut m = monitor(ArpMonitorConfig {
        track_requests: true,
        ..ArpMonitorConfig::DEFAULT
    });
    let mut out: Findings<1> = Findings::new();
    // Gratuitous reply from a MAC differing from the Ethernet source:
    // mismatch + gratuitous = 2 findings, buffer holds 1.
    let mut frame = FRAME_REPLY;
    frame[11] = 0x03; // Ethernet source 02:00:00:00:00:03
    frame[38] = 0xC0; // tpa := 192.0.2.2 (== spa) -> gratuitous
    frame[39] = 0x00;
    frame[40] = 0x02;
    frame[41] = 0x02;
    let parsed = parse_ethernet_arp(&frame).expect("valid");
    m.observe_frame(&parsed, 0, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out.dropped(), 1);
}

// ---------------------------------------------------------------- properties

proptest! {
    #[test]
    fn parse_arp_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
        let _ = parse_arp(&bytes);
        let _ = parse_ethernet_arp(&bytes);
    }

    #[test]
    fn round_trip_for_valid_fields(
        op in any::<u16>(),
        sha in any::<[u8; 6]>(),
        spa in any::<[u8; 4]>(),
        tha in any::<[u8; 6]>(),
        tpa in any::<[u8; 4]>(),
    ) {
        let p = ArpPacket {
            operation: Operation::from_code(op),
            sender_mac: MacAddr(sha),
            sender_ip: Ipv4Addr::from(spa),
            target_mac: MacAddr(tha),
            target_ip: Ipv4Addr::from(tpa),
        };
        prop_assert_eq!(parse_arp(&p.to_bytes()), Ok(p));
    }

    #[test]
    fn monitor_bounds_hold_for_arbitrary_packets(
        packets in proptest::collection::vec(
            (any::<u16>(), 0u8..4, 0u8..6, 0u8..6, any::<u64>(), any::<bool>()),
            0..100,
        ),
    ) {
        let mut m: ArpMonitor<4, 2> = ArpMonitor::new(ArpMonitorConfig {
            many_ips_threshold: NonZeroU16::new(2),
            binding_ttl_ms: 50,
            track_requests: true,
            request_window_ms: 10,
        });
        let mut out: Findings<4> = Findings::new();
        for (op, mac, sip, tip, t, eth_ok) in packets {
            let sender_mac = MacAddr([0x02, 0, 0, 0, 0, mac]);
            let packet = ArpPacket {
                operation: Operation::from_code(op % 4),
                sender_mac,
                sender_ip: Ipv4Addr::new(192, 0, 2, sip),
                target_mac: MacAddr::ZERO,
                target_ip: Ipv4Addr::new(192, 0, 2, tip),
            };
            if eth_ok {
                m.observe_packet(&packet, t, &mut out);
            } else {
                let mut bytes = [0u8; 42];
                bytes[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x7F]);
                bytes[12] = 0x08;
                bytes[13] = 0x06;
                bytes[14..].copy_from_slice(&packet.to_bytes());
                let frame = parse_ethernet_arp(&bytes).expect("valid synthetic frame");
                m.observe_frame(&frame, t, &mut out);
            }
            prop_assert!(m.bindings().count() <= 4);
            prop_assert!(out.len() <= 4);
            // Every bound IP appears at most once.
            for b in m.bindings() {
                prop_assert_eq!(m.bindings().filter(|x| x.ip == b.ip).count(), 1);
            }
            out.clear();
        }
    }
}
