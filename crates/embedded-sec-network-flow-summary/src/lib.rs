//! `embedded-sec-network-flow-summary`: bounded, allocation-free bidirectional
//! flow accounting for supplied packet metadata.
//!
//! Feed each observed packet's [`FlowKey`], length, optional TCP flags and a
//! caller timestamp into a [`FlowTable<N>`]. The table keeps up to `N` flows
//! with per-direction packet/byte counters, first/last-seen timestamps and
//! SYN/FIN/RST counters, expires idle flows, evicts into an aggregate
//! [`OverflowBucket`] when full (accounting is never silently dropped),
//! maintains per-protocol counters and selects the top-K flows by bytes
//! without allocation.
//!
//! With the optional `etherparse` feature, `extract_from_ethernet` and
//! `extract_from_ip` derive the [`FlowKey`] from raw bytes using
//! [etherparse](https://docs.rs/etherparse) 0.21.
//!
//! The crate only analyses data handed to it; it never captures or sends
//! traffic.
//!
//! ```rust,ignore
//! use core::net::Ipv4Addr;
//! use embedded_sec_network_flow_summary::{ip_protocol, FlowKey, FlowTable, FlowTableConfig, TcpFlags};
//!
//! let mut table: FlowTable<32> = FlowTable::new(FlowTableConfig::default());
//! let key = FlowKey::ipv4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2), 50_000, 80, ip_protocol::TCP);
//! table.record(key, 60, Some(TcpFlags::SYN), 1_000);
//! table.record(key.reversed(), 60, Some(TcpFlags::SYN | TcpFlags::ACK), 1_002);
//! for flow in table.top_by_bytes::<4>().iter() {
//!     let _ = (flow.forward(), flow.reverse(), flow.tcp_flags().syn);
//! }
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

#[cfg(feature = "etherparse")]
mod bridge;
mod error;
mod key;
mod record;
mod table;
mod top;

#[cfg(feature = "etherparse")]
pub use bridge::{extract_from_ethernet, extract_from_ip, ExtractedPacket};
pub use error::Error;
pub use key::{ip_protocol, Direction, FlowKey, IpPair, TcpFlags};
pub use record::{Counter, FlowRecord, ProtocolCounters, TcpFlagCounters};
pub use table::{FlowTable, FlowTableConfig, FullTablePolicy, OverflowBucket, RecordOutcome};
pub use top::TopFlows;
