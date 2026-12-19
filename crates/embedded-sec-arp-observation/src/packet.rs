//! Dependency-free, bounded parsing of Ethernet/IPv4 ARP packets (RFC 826).
//!
//! Wire layout for hardware type 1 (Ethernet) and protocol type 0x0800 (IPv4):
//!
//! ```text
//! offset  size  field
//!  0      2     htype  hardware type (1 = Ethernet)
//!  2      2     ptype  protocol type (0x0800 = IPv4)
//!  4      1     hlen   hardware address length (6)
//!  5      1     plen   protocol address length (4)
//!  6      2     oper   operation (1 = request, 2 = reply)
//!  8      6     sha    sender hardware address
//! 14      4     spa    sender protocol address
//! 18      6     tha    target hardware address
//! 24      4     tpa    target protocol address
//! 28            (end; Ethernet minimum-frame padding may follow and is ignored)
//! ```

use core::net::Ipv4Addr;

use crate::error::Error;
use crate::mac::MacAddr;

/// Length of an Ethernet/IPv4 ARP packet in bytes.
pub const ARP_PACKET_LEN: usize = 28;
/// Length of an Ethernet II header (without 802.1Q tag) in bytes.
pub const ETHERNET_HEADER_LEN: usize = 14;
/// EtherType of ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType (TPID) of an IEEE 802.1Q VLAN tag.
pub const ETHERTYPE_VLAN: u16 = 0x8100;
/// ARP hardware type for Ethernet (IANA "Hardware Types").
pub const HTYPE_ETHERNET: u16 = 1;
/// ARP protocol type for IPv4 (an EtherType value).
pub const PTYPE_IPV4: u16 = 0x0800;

/// ARP operation code (IANA "Operation Codes": 1 request, 2 reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// Operation 1.
    Request,
    /// Operation 2.
    Reply,
    /// Any other operation code (RARP, InARP, ... are not interpreted).
    Unknown(u16),
}

impl Operation {
    /// Maps a wire operation code.
    #[must_use]
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Request,
            2 => Self::Reply,
            other => Self::Unknown(other),
        }
    }

    /// Wire operation code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Request => 1,
            Self::Reply => 2,
            Self::Unknown(code) => code,
        }
    }
}

/// A validated Ethernet/IPv4 ARP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArpPacket {
    /// Operation.
    pub operation: Operation,
    /// Sender hardware address (sha).
    pub sender_mac: MacAddr,
    /// Sender protocol address (spa).
    pub sender_ip: Ipv4Addr,
    /// Target hardware address (tha).
    pub target_mac: MacAddr,
    /// Target protocol address (tpa).
    pub target_ip: Ipv4Addr,
}

impl ArpPacket {
    /// Sender IP is `0.0.0.0`: an ARP Probe (RFC 5227 §2.1.1).
    #[must_use]
    pub fn is_probe(&self) -> bool {
        self.sender_ip.is_unspecified()
    }

    /// Sender IP equals target IP (and is not `0.0.0.0`): a gratuitous ARP /
    /// ARP Announcement (RFC 5944 §4.6, RFC 5227 §2.3).
    #[must_use]
    pub fn is_gratuitous(&self) -> bool {
        self.sender_ip == self.target_ip && !self.sender_ip.is_unspecified()
    }

    /// Serialises the packet into the 28-byte wire format (useful for
    /// building synthetic fixtures and round-trip tests). The crate never
    /// transmits anything.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ARP_PACKET_LEN] {
        let [h0, h1] = HTYPE_ETHERNET.to_be_bytes();
        let [p0, p1] = PTYPE_IPV4.to_be_bytes();
        let [o0, o1] = self.operation.code().to_be_bytes();
        let [s0, s1, s2, s3, s4, s5] = self.sender_mac.0;
        let [si0, si1, si2, si3] = self.sender_ip.octets();
        let [t0, t1, t2, t3, t4, t5] = self.target_mac.0;
        let [ti0, ti1, ti2, ti3] = self.target_ip.octets();
        [
            h0, h1, p0, p1, 6, 4, o0, o1, s0, s1, s2, s3, s4, s5, si0, si1, si2, si3, t0, t1, t2,
            t3, t4, t5, ti0, ti1, ti2, ti3,
        ]
    }
}

/// An ARP packet together with its Ethernet II header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EthernetArp {
    /// Ethernet destination address.
    pub eth_dst: MacAddr,
    /// Ethernet source address.
    pub eth_src: MacAddr,
    /// VLAN identifier from a single 802.1Q tag, if present.
    pub vlan_id: Option<u16>,
    /// The ARP packet.
    pub packet: ArpPacket,
}

/// Parses an Ethernet/IPv4 ARP packet (starting at the ARP header).
///
/// Bytes after the 28-byte packet are ignored.
///
/// # Errors
///
/// * [`Error::Truncated`] if fewer than 8 (fixed header) or 28 bytes are present.
/// * [`Error::UnsupportedHardwareType`], [`Error::UnsupportedProtocolType`],
///   [`Error::InvalidHardwareLength`], [`Error::InvalidProtocolLength`] for
///   header fields other than Ethernet / IPv4 / 6 / 4.
///
/// Unknown operation codes are not an error: they parse as
/// [`Operation::Unknown`].
pub fn parse_arp(bytes: &[u8]) -> Result<ArpPacket, Error> {
    let Some(fixed) = bytes.first_chunk::<8>() else {
        return Err(Error::Truncated);
    };
    let htype = u16::from_be_bytes([fixed[0], fixed[1]]);
    let ptype = u16::from_be_bytes([fixed[2], fixed[3]]);
    let hlen = fixed[4];
    let plen = fixed[5];
    let oper = u16::from_be_bytes([fixed[6], fixed[7]]);
    if htype != HTYPE_ETHERNET {
        return Err(Error::UnsupportedHardwareType(htype));
    }
    if ptype != PTYPE_IPV4 {
        return Err(Error::UnsupportedProtocolType(ptype));
    }
    if hlen != 6 {
        return Err(Error::InvalidHardwareLength(hlen));
    }
    if plen != 4 {
        return Err(Error::InvalidProtocolLength(plen));
    }
    let Some(p) = bytes.first_chunk::<ARP_PACKET_LEN>() else {
        return Err(Error::Truncated);
    };
    Ok(ArpPacket {
        operation: Operation::from_code(oper),
        sender_mac: MacAddr([p[8], p[9], p[10], p[11], p[12], p[13]]),
        sender_ip: Ipv4Addr::new(p[14], p[15], p[16], p[17]),
        target_mac: MacAddr([p[18], p[19], p[20], p[21], p[22], p[23]]),
        target_ip: Ipv4Addr::new(p[24], p[25], p[26], p[27]),
    })
}

/// Parses an Ethernet II frame carrying ARP, with at most one 802.1Q tag.
///
/// # Errors
///
/// * [`Error::Truncated`] if the Ethernet header, VLAN tag or ARP packet is incomplete.
/// * [`Error::NotArp`] if the (inner) EtherType is not 0x0806.
/// * Any error of [`parse_arp`].
pub fn parse_ethernet_arp(frame: &[u8]) -> Result<EthernetArp, Error> {
    let Some((eth, mut rest)) = frame.split_first_chunk::<ETHERNET_HEADER_LEN>() else {
        return Err(Error::Truncated);
    };
    let eth_dst = MacAddr([eth[0], eth[1], eth[2], eth[3], eth[4], eth[5]]);
    let eth_src = MacAddr([eth[6], eth[7], eth[8], eth[9], eth[10], eth[11]]);
    let mut ethertype = u16::from_be_bytes([eth[12], eth[13]]);
    let mut vlan_id = None;
    if ethertype == ETHERTYPE_VLAN {
        let Some((tag, after_tag)) = rest.split_first_chunk::<4>() else {
            return Err(Error::Truncated);
        };
        // TCI: PCP(3) DEI(1) VID(12); then the inner EtherType.
        vlan_id = Some(u16::from_be_bytes([tag[0], tag[1]]) & 0x0FFF);
        ethertype = u16::from_be_bytes([tag[2], tag[3]]);
        rest = after_tag;
    }
    if ethertype != ETHERTYPE_ARP {
        return Err(Error::NotArp(ethertype));
    }
    let packet = parse_arp(rest)?;
    Ok(EthernetArp {
        eth_dst,
        eth_src,
        vlan_id,
        packet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ARP request "who has 192.0.2.2? tell 192.0.2.1" from 02:00:00:00:00:01.
    #[rustfmt::skip]
    const REQUEST: [u8; 28] = [
        0x00, 0x01,             // htype 1 (Ethernet)
        0x08, 0x00,             // ptype 0x0800 (IPv4)
        0x06,                   // hlen 6
        0x04,                   // plen 4
        0x00, 0x01,             // oper 1 (request)
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // sha 02:00:00:00:00:01
        0xC0, 0x00, 0x02, 0x01, // spa 192.0.2.1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // tha unknown (zero)
        0xC0, 0x00, 0x02, 0x02, // tpa 192.0.2.2
    ];

    #[test]
    fn parses_request() {
        let p = parse_arp(&REQUEST).unwrap();
        assert_eq!(p.operation, Operation::Request);
        assert_eq!(p.sender_mac, MacAddr([0x02, 0, 0, 0, 0, 0x01]));
        assert_eq!(p.sender_ip, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(p.target_mac, MacAddr::ZERO);
        assert_eq!(p.target_ip, Ipv4Addr::new(192, 0, 2, 2));
        assert!(!p.is_probe());
        assert!(!p.is_gratuitous());
    }

    #[test]
    fn round_trip() {
        let p = parse_arp(&REQUEST).unwrap();
        assert_eq!(p.to_bytes(), REQUEST);
        assert_eq!(parse_arp(&p.to_bytes()), Ok(p));
    }

    #[test]
    fn length_boundaries() {
        assert_eq!(parse_arp(&[]), Err(Error::Truncated));
        assert_eq!(parse_arp(&REQUEST[..7]), Err(Error::Truncated));
        assert_eq!(parse_arp(&REQUEST[..27]), Err(Error::Truncated));
        assert!(parse_arp(&REQUEST[..28]).is_ok());
        let mut padded = [0u8; 46]; // Ethernet minimum payload with padding
        padded[..28].copy_from_slice(&REQUEST);
        assert_eq!(parse_arp(&padded), parse_arp(&REQUEST));
    }

    #[test]
    fn header_fields_are_validated_in_order() {
        let mut b = REQUEST;
        b[1] = 6; // htype 6 (IEEE 802)
        assert_eq!(parse_arp(&b), Err(Error::UnsupportedHardwareType(6)));
        let mut b = REQUEST;
        b[2] = 0x86;
        b[3] = 0xDD;
        assert_eq!(parse_arp(&b), Err(Error::UnsupportedProtocolType(0x86DD)));
        let mut b = REQUEST;
        b[4] = 8;
        assert_eq!(parse_arp(&b), Err(Error::InvalidHardwareLength(8)));
        let mut b = REQUEST;
        b[5] = 16;
        assert_eq!(parse_arp(&b), Err(Error::InvalidProtocolLength(16)));
        // Header error is reported even if the rest is missing.
        assert_eq!(parse_arp(&b[..8]), Err(Error::InvalidProtocolLength(16)));
    }

    #[test]
    fn unknown_operation_is_preserved() {
        let mut b = REQUEST;
        b[7] = 3; // RARP request (RFC 903), not interpreted here
        let p = parse_arp(&b).unwrap();
        assert_eq!(p.operation, Operation::Unknown(3));
        assert_eq!(p.operation.code(), 3);
        b[6] = 0xFF;
        b[7] = 0xFF;
        assert_eq!(parse_arp(&b).unwrap().operation, Operation::Unknown(0xFFFF));
        assert_eq!(Operation::from_code(0), Operation::Unknown(0));
    }
}
