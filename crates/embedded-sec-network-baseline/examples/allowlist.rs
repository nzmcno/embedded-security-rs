//! Compares a few synthetic observations with a small allowlist baseline.
//!
//! Host-only example (uses `std` printing); the library itself is `no_std`.

use core::net::{IpAddr, Ipv4Addr};

use embedded_sec_network_baseline::{
    Baseline, BaselineMonitor, Deviations, Error, ExpectedHost, HostId, MacAddr, NewHostRate,
    Observation, Protocol, Service,
};

const PLC_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const PLC_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]);

static HOSTS: [ExpectedHost; 1] = [ExpectedHost::required(HostId::MacIp(PLC_MAC, PLC_IP))];
static SERVICES: [Service; 1] = [Service::new(PLC_IP, 6, 502)];
static PROTOCOLS: [Protocol; 3] = [
    Protocol::EtherType(0x0800),
    Protocol::EtherType(0x0806),
    Protocol::Ip(6),
];

fn main() -> Result<(), Error> {
    let baseline = Baseline::new(&HOSTS, &SERVICES, &PROTOCOLS)
        .with_host_missing_timeout(30_000)
        .with_suppression_window(60_000)
        .with_new_host_rate(NewHostRate {
            max_new_hosts: 2,
            window_ms: 60_000,
        });
    let mut monitor: BaselineMonitor<'_, 4, 32> = BaselineMonitor::new(baseline, 0)?;
    let mut out: Deviations<16> = Deviations::new();

    monitor.observe(Observation::Host(HostId::MacIp(PLC_MAC, PLC_IP)), 1_000, &mut out);
    monitor.observe(Observation::Service(Service::new(PLC_IP, 6, 23)), 2_000, &mut out);
    monitor.observe(Observation::Protocol(Protocol::EtherType(0x86DD)), 3_000, &mut out);
    for n in 0..3u8 {
        let stranger = HostId::Mac(MacAddr([0x02, 0x00, 0x00, 0x00, 0x01, n]));
        monitor.observe(Observation::Host(stranger), 4_000 + u64::from(n), &mut out);
    }
    monitor.check_missing(40_000, &mut out);

    for deviation in out.iter() {
        println!("{} at {} ms: {:?}", deviation.kind(), deviation.at_ms(), deviation);
    }
    println!("dropped: {}, stats: {:?}", out.dropped(), monitor.stats());
    out.clear();
    Ok(())
}
