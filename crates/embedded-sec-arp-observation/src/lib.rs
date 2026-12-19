//! `embedded-sec-arp-observation`: passive, bounded analysis of supplied ARP
//! packets.
//!
//! * [`parse_arp`] / [`parse_ethernet_arp`]: dependency-free, panic-free
//!   parsing of Ethernet/IPv4 ARP (RFC 826), validating hardware type 1,
//!   protocol type 0x0800, hlen 6 and plen 4; other operation codes map to
//!   [`Operation::Unknown`].
//! * [`ArpMonitor<N, R>`]: a fixed-capacity IPv4-to-MAC binding table that
//!   reports typed [`Finding`]s with evidence: inconsistent mappings
//!   (old/new MAC and timestamps), one MAC claiming many IPs, gratuitous
//!   ARP, RFC 5227 probes, replies without a prior request (optional),
//!   Ethernet-source / ARP-sender mismatches and invalid sender MACs.
//!
//! The crate only analyses data handed to it. It never generates, answers or
//! modifies ARP traffic. Findings are indicators ("inconsistent mapping
//! observed"), not attributions.
//!
//! ```rust,ignore
//! use embedded_sec_arp_observation::{parse_ethernet_arp, ArpMonitor, ArpMonitorConfig, Findings};
//!
//! let mut monitor: ArpMonitor<64, 16> = ArpMonitor::new(ArpMonitorConfig::DEFAULT);
//! let mut findings: Findings<8> = Findings::new();
//! if let Ok(frame) = parse_ethernet_arp(received_frame) {
//!     monitor.observe_frame(&frame, now_ms, &mut findings);
//! }
//! for f in findings.iter() { /* f.kind(), f.at_ms(), evidence fields */ }
//! findings.clear();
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

mod error;
mod finding;
mod mac;
mod monitor;
mod packet;

pub use error::Error;
pub use finding::{Finding, FindingKind, Findings};
pub use mac::MacAddr;
pub use monitor::{ArpMonitor, ArpMonitorConfig, ArpStats, Binding};
pub use packet::{
    parse_arp, parse_ethernet_arp, ArpPacket, EthernetArp, Operation, ARP_PACKET_LEN,
    ETHERNET_HEADER_LEN, ETHERTYPE_ARP, ETHERTYPE_VLAN, HTYPE_ETHERNET, PTYPE_IPV4,
};
