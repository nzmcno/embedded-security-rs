//! Integration tests for the public baseline API.
//!
//! Synthetic identifiers only: locally administered MACs (02:00:00:00:00:xx),
//! RFC 5737 / RFC 3849 documentation addresses.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use embedded_sec_network_baseline::{
    Baseline, BaselineMonitor, Deviation, DeviationKind, Deviations, Error, ExpectedHost, HostId,
    MacAddr, NewHostRate, Observation, Protocol, Service,
};
use proptest::prelude::*;

const GW_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const SENSOR_MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x02]);
const GW_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
const SENSOR_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

static HOSTS: [ExpectedHost; 2] = [
    ExpectedHost::required(HostId::MacIp(GW_MAC, GW_IP)),
    ExpectedHost::allowed(HostId::MacIp(SENSOR_MAC, SENSOR_IP)),
];
static SERVICES: [Service; 2] = [Service::new(GW_IP, 17, 53), Service::new(SENSOR_IP, 6, 502)];
static PROTOCOLS: [Protocol; 4] = [
    Protocol::EtherType(0x0800),
    Protocol::EtherType(0x0806),
    Protocol::Ip(6),
    Protocol::Ip(17),
];

fn baseline() -> Baseline<'static> {
    Baseline::new(&HOSTS, &SERVICES, &PROTOCOLS)
        .with_suppression_window(1_000)
        .with_host_missing_timeout(5_000)
}

fn monitor(b: Baseline<'static>) -> BaselineMonitor<'static, 4, 16> {
    BaselineMonitor::new(b, 0).expect("valid baseline")
}

fn unknown_mac(n: u8) -> HostId {
    HostId::Mac(MacAddr([0x02, 0, 0, 0, 0x10, n]))
}

#[test]
fn known_observations_produce_nothing() {
    let mut m = monitor(baseline());
    let mut out: Deviations<8> = Deviations::new();
    m.observe(Observation::Host(HostId::MacIp(GW_MAC, GW_IP)), 1, &mut out);
    m.observe(Observation::Host(HostId::Ip(SENSOR_IP)), 2, &mut out);
    m.observe(Observation::Service(Service::new(SENSOR_IP, 6, 502)), 3, &mut out);
    m.observe(Observation::Protocol(Protocol::EtherType(0x0806)), 4, &mut out);
    assert!(out.is_empty());
    assert_eq!(m.stats().observations, 4);
    assert_eq!(m.last_seen_ms(0), Some(1));
    assert_eq!(m.last_seen_ms(1), Some(2));
    assert_eq!(m.last_seen_ms(2), None);
}

#[test]
fn each_unknown_kind_is_typed() {
    let mut m = monitor(baseline());
    let mut out: Deviations<8> = Deviations::new();
    m.observe(Observation::Host(unknown_mac(1)), 10, &mut out);
    m.observe(Observation::Service(Service::new(SENSOR_IP, 6, 23)), 11, &mut out);
    m.observe(Observation::Protocol(Protocol::EtherType(0x86DD)), 12, &mut out);
    let kinds: Vec<DeviationKind> = out.iter().map(Deviation::kind).collect();
    assert_eq!(
        kinds,
        vec![
            DeviationKind::UnknownHost,
            DeviationKind::UnknownService,
            DeviationKind::UnexpectedProtocol
        ]
    );
    assert_eq!(
        out.get(1),
        Some(&Deviation::UnknownService {
            service: Service::new(SENSOR_IP, 6, 23),
            at_ms: 11
        })
    );
}

#[test]
fn known_mac_with_unexpected_ip_is_unknown_host() {
    let mut m = monitor(baseline());
    let mut out: Deviations<4> = Deviations::new();
    let odd = HostId::MacIp(SENSOR_MAC, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)));
    m.observe(Observation::Host(odd), 0, &mut out);
    assert_eq!(out.get(0), Some(&Deviation::UnknownHost { host: odd, at_ms: 0 }));
}

#[test]
fn suppression_window_boundaries() {
    let mut m = monitor(baseline()); // window 1_000 ms
    let mut out: Deviations<8> = Deviations::new();
    let obs = Observation::Protocol(Protocol::Ip(50));
    m.observe(obs, 100, &mut out); // reported
    m.observe(obs, 1_099, &mut out); // 999 ms later: suppressed
    assert_eq!(out.len(), 1);
    m.observe(obs, 1_100, &mut out); // exactly 1_000 ms: reported again
    assert_eq!(out.len(), 2);
    assert_eq!(m.stats().suppressed, 1);
    assert_eq!(m.stats().reported, 2);
}

#[test]
fn zero_suppression_window_reports_every_time() {
    let mut m = monitor(baseline().with_suppression_window(0));
    let mut out: Deviations<8> = Deviations::new();
    let obs = Observation::Protocol(Protocol::Ip(50));
    for t in 0..3 {
        m.observe(obs, t, &mut out);
    }
    assert_eq!(out.len(), 3);
}

#[test]
fn host_missing_reported_once_per_window_and_cleared_by_sighting() {
    let mut m = monitor(baseline()); // timeout 5_000, window 1_000
    let mut out: Deviations<8> = Deviations::new();
    m.check_missing(4_999, &mut out);
    assert!(out.is_empty(), "not yet missing");
    m.check_missing(5_000, &mut out);
    assert_eq!(
        out.get(0),
        Some(&Deviation::HostMissing {
            baseline_index: 0,
            host: HostId::MacIp(GW_MAC, GW_IP),
            last_seen_ms: None,
            at_ms: 5_000
        })
    );
    // Optional host (index 1) is never reported.
    assert_eq!(out.len(), 1);
    m.check_missing(5_500, &mut out);
    assert_eq!(out.len(), 1, "suppressed within window");

    m.observe(Observation::Host(HostId::Mac(GW_MAC)), 6_000, &mut out);
    m.check_missing(10_999, &mut out);
    assert_eq!(out.len(), 1, "seen at 6_000, not missing before 11_000");
    m.check_missing(11_000, &mut out);
    assert_eq!(out.len(), 2);
    assert!(matches!(
        out.get(1),
        Some(Deviation::HostMissing { last_seen_ms: Some(6_000), .. })
    ));
}

#[test]
fn missing_check_disabled_with_zero_timeout() {
    let mut m = monitor(baseline().with_host_missing_timeout(0));
    let mut out: Deviations<4> = Deviations::new();
    m.check_missing(u64::MAX, &mut out);
    assert!(out.is_empty());
}

#[test]
fn new_host_rate_exceeded() {
    let b = baseline().with_new_host_rate(NewHostRate {
        max_new_hosts: 2,
        window_ms: 10_000,
    });
    let mut m = monitor(b);
    let mut out: Deviations<16> = Deviations::new();
    for n in 0..3u8 {
        m.observe(Observation::Host(unknown_mac(n)), u64::from(n), &mut out);
    }
    // 3 UnknownHost + 1 RateExceeded (third new host exceeds limit 2).
    assert_eq!(out.len(), 4);
    assert_eq!(
        out.get(3),
        Some(&Deviation::RateExceeded {
            new_hosts: 3,
            limit: 2,
            window_start_ms: 0,
            at_ms: 2
        })
    );
    // A repeated sighting of a known-unknown host does not count as new.
    m.observe(Observation::Host(unknown_mac(0)), 3, &mut out);
    assert_eq!(out.len(), 4);
    // New window: counting restarts.
    m.observe(Observation::Host(unknown_mac(9)), 10_000, &mut out);
    assert_eq!(out.len(), 5);
    assert_eq!(out.get(4).map(Deviation::kind), Some(DeviationKind::UnknownHost));
}

#[test]
fn output_buffer_full_counts_drops() {
    let mut m = monitor(baseline());
    let mut out: Deviations<1> = Deviations::new();
    m.observe(Observation::Protocol(Protocol::Ip(41)), 0, &mut out);
    m.observe(Observation::Protocol(Protocol::Ip(47)), 0, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(out.dropped(), 1);
    assert_eq!(m.stats().reported, 2);
}

#[test]
fn too_many_hosts_rejected() {
    let r: Result<BaselineMonitor<'static, 1, 4>, Error> = BaselineMonitor::new(baseline(), 0);
    assert_eq!(
        r.err(),
        Some(Error::TooManyBaselineHosts {
            capacity: 1,
            configured: 2
        })
    );
    // Exactly at capacity is accepted.
    assert!(BaselineMonitor::<'static, 2, 4>::new(baseline(), 0).is_ok());
}

#[test]
fn zero_rate_window_rejected() {
    let b = baseline().with_new_host_rate(NewHostRate {
        max_new_hosts: 1,
        window_ms: 0,
    });
    let r: Result<BaselineMonitor<'static, 4, 4>, Error> = BaselineMonitor::new(b, 0);
    assert_eq!(r.err(), Some(Error::InvalidRateWindow));
}

#[test]
fn ipv6_hosts_are_supported() {
    static V6_HOSTS: [ExpectedHost; 1] = [ExpectedHost::allowed(HostId::Ip(IpAddr::V6(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    )))];
    let b = Baseline::new(&V6_HOSTS, &[], &[]);
    let mut m: BaselineMonitor<'static, 1, 4> = BaselineMonitor::new(b, 0).expect("valid");
    let mut out: Deviations<2> = Deviations::new();
    m.observe(
        Observation::Host(HostId::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))),
        0,
        &mut out,
    );
    assert!(out.is_empty());
}

fn observation_strategy() -> impl Strategy<Value = Observation> {
    let mac = any::<[u8; 6]>().prop_map(MacAddr);
    let ip = any::<[u8; 4]>().prop_map(|o| IpAddr::V4(Ipv4Addr::from(o)));
    prop_oneof![
        mac.clone().prop_map(|m| Observation::Host(HostId::Mac(m))),
        ip.clone().prop_map(|i| Observation::Host(HostId::Ip(i))),
        (mac, ip.clone()).prop_map(|(m, i)| Observation::Host(HostId::MacIp(m, i))),
        (ip, any::<u8>(), any::<u16>())
            .prop_map(|(i, p, port)| Observation::Service(Service::new(i, p, port))),
        any::<u16>().prop_map(|t| Observation::Protocol(Protocol::EtherType(t))),
        any::<u8>().prop_map(|p| Observation::Protocol(Protocol::Ip(p))),
    ]
}

proptest! {
    #[test]
    fn arbitrary_observations_never_panic_and_respect_bounds(
        steps in proptest::collection::vec((observation_strategy(), any::<u64>(), any::<bool>()), 0..128),
        window in any::<u64>(),
        timeout in any::<u64>(),
    ) {
        let b = baseline()
            .with_suppression_window(window)
            .with_host_missing_timeout(timeout)
            .with_new_host_rate(NewHostRate { max_new_hosts: 3, window_ms: 1 + window % 1_000 });
        let mut m: BaselineMonitor<'static, 2, 4> = BaselineMonitor::new(b, 0).expect("valid");
        let mut out: Deviations<4> = Deviations::new();
        for (obs, t, check) in steps {
            m.observe(obs, t, &mut out);
            if check {
                m.check_missing(t, &mut out);
            }
            prop_assert!(out.len() <= 4);
            prop_assert_eq!(
                u64::try_from(out.len()).unwrap_or(u64::MAX) + u64::from(out.dropped()),
                m.stats().reported
            );
        }
    }
}
