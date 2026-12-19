//! `embedded-sec-network-baseline`: compare observed network metadata with an
//! explicit, caller-configured allowlist baseline and report typed,
//! deduplicated deviations.
//!
//! The caller describes the expected network as borrowed (typically
//! `'static`) slices in a [`Baseline`]: expected hosts by MAC and/or IP,
//! expected services as `(ip, protocol, port)`, expected protocols, an
//! optional new-host rate limit and a missing-host timeout. Observations are
//! fed into a [`BaselineMonitor<H, D>`] with caller timestamps; deviations
//! ([`Deviation::UnknownHost`], [`Deviation::UnknownService`],
//! [`Deviation::UnexpectedProtocol`], [`Deviation::HostMissing`],
//! [`Deviation::RateExceeded`]) are appended to a bounded
//! [`Deviations<M>`] buffer. Each deviation key is reported at most once per
//! suppression window.
//!
//! The crate is passive: it never probes hosts.
//!
//! ```rust,ignore
//! use core::net::{IpAddr, Ipv4Addr};
//! use embedded_sec_network_baseline::*;
//!
//! const GW: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
//! static HOSTS: [ExpectedHost; 1] =
//!     [ExpectedHost::required(HostId::MacIp(MacAddr([0x02, 0, 0, 0, 0, 1]), GW))];
//! static SERVICES: [Service; 1] = [Service::new(GW, 17, 53)];
//! static PROTOCOLS: [Protocol; 2] = [Protocol::EtherType(0x0800), Protocol::EtherType(0x0806)];
//!
//! let baseline = Baseline::new(&HOSTS, &SERVICES, &PROTOCOLS).with_host_missing_timeout(60_000);
//! let mut monitor: BaselineMonitor<'_, 8, 32> = BaselineMonitor::new(baseline, 0)?;
//! let mut out: Deviations<8> = Deviations::new();
//! monitor.observe(Observation::Protocol(Protocol::EtherType(0x86DD)), 10, &mut out);
//! monitor.check_missing(120_000, &mut out);
//! for d in out.iter() { /* d.kind(), d.at_ms(), ... */ }
//! out.clear();
//! ```
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod baseline;
mod deviation;
mod error;
mod monitor;
mod types;

pub use baseline::{Baseline, ExpectedHost, NewHostRate};
pub use deviation::{Deviation, DeviationKind, Deviations};
pub use error::Error;
pub use monitor::{BaselineMonitor, MonitorStats};
pub use types::{HostId, MacAddr, Observation, Protocol, Service};
