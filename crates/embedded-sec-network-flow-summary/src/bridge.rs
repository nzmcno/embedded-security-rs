//! Optional bridge from raw packet bytes to [`FlowKey`] using
//! [`etherparse`](https://docs.rs/etherparse/0.21.1/etherparse/) 0.21
//! (enabled by the `etherparse` feature).
//!
//! etherparse is used with `default-features = false` (its crate root is
//! `#![no_std]`; `std`/`alloc` are opt-in). The API used here was checked
//! against the docs.rs pages of etherparse 0.21.1 on 2026-12-19:
//! `SlicedPacket::{from_ethernet, from_ip}`, the public `net` / `transport`
//! fields, `NetSlice::{Ipv4, Ipv6}`, `Ipv4Slice::{header, payload}`,
//! `Ipv6Slice::{header, payload}`, `Ipv4HeaderSlice::{source, destination}`,
//! `Ipv6HeaderSlice::{source, destination}`, `IpPayloadSlice::ip_number`,
//! `IpNumber(pub u8)`, `TransportSlice::{Tcp, Udp}`, and
//! `TcpSlice`/`UdpSlice` port and flag accessors.

use core::net::{Ipv4Addr, Ipv6Addr};

use etherparse::{NetSlice, SlicedPacket, TcpSlice, TransportSlice};

use crate::error::Error;
use crate::key::{FlowKey, IpPair, TcpFlags};

/// Flow metadata extracted from one raw packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtractedPacket {
    /// Five-tuple in the packet's own orientation. Ports are `0` for
    /// protocols without ports and for non-first IP fragments.
    pub key: FlowKey,
    /// Length of the supplied byte slice (saturated to `u32::MAX`).
    pub wire_length: u32,
    /// Raw TCP flags for TCP packets whose header was present.
    pub tcp_flags: Option<TcpFlags>,
}

/// Extracts flow metadata from an Ethernet II frame (VLAN tags handled by
/// etherparse).
///
/// # Errors
///
/// [`Error::Malformed`] if etherparse rejects the headers,
/// [`Error::NotIp`] if the frame carries no IPv4/IPv6 layer (e.g. ARP).
pub fn extract_from_ethernet(frame: &[u8]) -> Result<ExtractedPacket, Error> {
    let sliced = SlicedPacket::from_ethernet(frame).map_err(|_| Error::Malformed)?;
    from_sliced(&sliced, frame.len())
}

/// Extracts flow metadata from a raw IPv4 or IPv6 packet (no link header).
///
/// # Errors
///
/// [`Error::Malformed`] if etherparse rejects the headers,
/// [`Error::NotIp`] if no IP layer is present.
pub fn extract_from_ip(packet: &[u8]) -> Result<ExtractedPacket, Error> {
    let sliced = SlicedPacket::from_ip(packet).map_err(|_| Error::Malformed)?;
    from_sliced(&sliced, packet.len())
}

fn from_sliced(sliced: &SlicedPacket<'_>, wire_len: usize) -> Result<ExtractedPacket, Error> {
    let Some(net) = sliced.net.as_ref() else {
        return Err(Error::NotIp);
    };
    let (ip, protocol) = match net {
        NetSlice::Ipv4(v4) => {
            let header = v4.header();
            let pair = IpPair::V4 {
                src: Ipv4Addr::from(header.source()),
                dst: Ipv4Addr::from(header.destination()),
            };
            (pair, v4.payload().ip_number.0)
        }
        NetSlice::Ipv6(v6) => {
            let header = v6.header();
            let pair = IpPair::V6 {
                src: Ipv6Addr::from(header.source()),
                dst: Ipv6Addr::from(header.destination()),
            };
            (pair, v6.payload().ip_number.0)
        }
        // ARP and any future non-IP network layer.
        _ => return Err(Error::NotIp),
    };

    let (src_port, dst_port, tcp_flags) = match sliced.transport.as_ref() {
        Some(TransportSlice::Tcp(tcp)) => (
            tcp.source_port(),
            tcp.destination_port(),
            Some(tcp_flags_of(tcp)),
        ),
        Some(TransportSlice::Udp(udp)) => (udp.source_port(), udp.destination_port(), None),
        _ => (0, 0, None),
    };

    Ok(ExtractedPacket {
        key: FlowKey::new(ip, src_port, dst_port, protocol),
        wire_length: u32::try_from(wire_len).unwrap_or(u32::MAX),
        tcp_flags,
    })
}

fn tcp_flags_of(tcp: &TcpSlice<'_>) -> TcpFlags {
    let mut bits = 0u8;
    if tcp.fin() {
        bits |= TcpFlags::FIN.bits();
    }
    if tcp.syn() {
        bits |= TcpFlags::SYN.bits();
    }
    if tcp.rst() {
        bits |= TcpFlags::RST.bits();
    }
    if tcp.psh() {
        bits |= TcpFlags::PSH.bits();
    }
    if tcp.ack() {
        bits |= TcpFlags::ACK.bits();
    }
    if tcp.urg() {
        bits |= TcpFlags::URG.bits();
    }
    if tcp.ece() {
        bits |= TcpFlags::ECE.bits();
    }
    if tcp.cwr() {
        bits |= TcpFlags::CWR.bits();
    }
    TcpFlags::from_bits(bits)
}
