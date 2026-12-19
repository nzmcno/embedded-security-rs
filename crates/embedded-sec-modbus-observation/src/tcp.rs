//! Modbus TCP ADU (MBAP header + PDU).
//!
//! MBAP layout (Modbus Messaging on TCP/IP Implementation Guide V1.0b §3.1.3; Application
//! Protocol V1.1b3 §4.1), all multi-byte fields big-endian:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 2 | transaction identifier |
//! | 2 | 2 | protocol identifier (0 = Modbus) |
//! | 4 | 2 | length: number of following bytes (unit id + PDU) |
//! | 6 | 1 | unit identifier |
//! | 7 | n | PDU (1..=253 bytes) |

use crate::error::Error;
use crate::pdu::{Pdu, MAX_PDU_LEN};

/// MBAP header size including the unit identifier.
pub const MBAP_LEN: usize = 7;

/// Maximum Modbus TCP ADU size: 7-byte MBAP + 253-byte PDU.
pub const MAX_TCP_ADU_LEN: usize = MBAP_LEN + MAX_PDU_LEN;

/// Decoded MBAP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MbapHeader {
    /// Transaction identifier used to pair requests and responses.
    pub transaction_id: u16,
    /// Protocol identifier (always 0 after successful parsing).
    pub protocol_id: u16,
    /// Length field (unit identifier + PDU bytes).
    pub length: u16,
    /// Unit identifier (gateway target; 0xFF or 0 commonly address the TCP server itself).
    pub unit_id: u8,
}

/// Borrowed view of one Modbus TCP ADU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAdu<'a> {
    header: MbapHeader,
    pdu: Pdu<'a>,
}

impl<'a> TcpAdu<'a> {
    /// The MBAP header.
    #[must_use]
    pub const fn header(&self) -> &MbapHeader {
        &self.header
    }

    /// The PDU.
    #[must_use]
    pub const fn pdu(&self) -> &Pdu<'a> {
        &self.pdu
    }
}

/// Parse the first Modbus TCP ADU in `bytes` and return it with the remaining bytes.
///
/// A TCP segment can carry several ADUs, so the caller can loop on the returned rest
/// (each iteration consumes at least 8 bytes, so such a loop is bounded by the input length).
///
/// # Errors
/// - [`Error::Truncated`] if the header or the PDU declared by the length field is incomplete.
/// - [`Error::ProtocolId`] if the protocol identifier is not 0.
/// - [`Error::LengthOutOfRange`] if the length field is outside `2..=254`.
pub fn parse_tcp_adu(bytes: &[u8]) -> Result<(TcpAdu<'_>, &[u8]), Error> {
    let Some((head, after)) = bytes.split_first_chunk::<MBAP_LEN>() else {
        return Err(Error::Truncated);
    };
    let header = MbapHeader {
        transaction_id: u16::from_be_bytes([head[0], head[1]]),
        protocol_id: u16::from_be_bytes([head[2], head[3]]),
        length: u16::from_be_bytes([head[4], head[5]]),
        unit_id: head[6],
    };
    if header.protocol_id != 0 {
        return Err(Error::ProtocolId(header.protocol_id));
    }
    let length = usize::from(header.length);
    if !(2..=1 + MAX_PDU_LEN).contains(&length) {
        return Err(Error::LengthOutOfRange(header.length));
    }
    // `length` counts the unit identifier, which is already part of `head`.
    let pdu_len = length - 1;
    let Some((pdu_bytes, rest)) = after.split_at_checked(pdu_len) else {
        return Err(Error::Truncated);
    };
    let pdu = Pdu::parse(pdu_bytes)?;
    Ok((TcpAdu { header, pdu }, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function::FunctionCode;

    // Read Holding Registers request:
    // 00 01 | 00 00 | 00 06 | 11 | 03 00 6B 00 03
    // txn=1, proto=0, len=6 (unit + 5-byte PDU), unit=0x11, FC3 start=0x006B qty=3
    const READ_REQ: [u8; 12] = [
        0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x11, 0x03, 0x00, 0x6B, 0x00, 0x03,
    ];

    #[test]
    fn parses_read_request() {
        let (adu, rest) = parse_tcp_adu(&READ_REQ).unwrap();
        assert!(rest.is_empty());
        assert_eq!(adu.header().transaction_id, 1);
        assert_eq!(adu.header().length, 6);
        assert_eq!(adu.header().unit_id, 0x11);
        assert_eq!(adu.pdu().function(), FunctionCode::ReadHoldingRegisters);
        assert_eq!(adu.pdu().data(), &[0x00, 0x6B, 0x00, 0x03]);
    }

    #[test]
    fn truncated_header() {
        for n in 0..MBAP_LEN {
            assert_eq!(parse_tcp_adu(&READ_REQ[..n]), Err(Error::Truncated));
        }
    }

    #[test]
    fn truncated_pdu() {
        assert_eq!(parse_tcp_adu(&READ_REQ[..11]), Err(Error::Truncated));
    }

    #[test]
    fn nonzero_protocol_id() {
        let mut f = READ_REQ;
        f[3] = 0x01;
        assert_eq!(parse_tcp_adu(&f), Err(Error::ProtocolId(1)));
    }

    #[test]
    fn length_boundaries() {
        // length 0 and 1 leave no room for a function code.
        for len in [0u8, 1] {
            let f = [0, 1, 0, 0, 0, len, 0x11, 0x03];
            assert_eq!(parse_tcp_adu(&f), Err(Error::LengthOutOfRange(u16::from(len))));
        }
        // length 2: unit + 1-byte PDU (FC 7, no data) is the minimum valid ADU.
        let f = [0, 1, 0, 0, 0, 2, 0x11, 0x07];
        let (adu, _) = parse_tcp_adu(&f).unwrap();
        assert_eq!(adu.pdu().function(), FunctionCode::ReadExceptionStatus);
        // length 254: unit + 253-byte PDU is the maximum.
        let mut big = [0u8; MAX_TCP_ADU_LEN];
        big[5] = 254;
        big[7] = 0x41; // user-defined FC 65
        assert!(parse_tcp_adu(&big).is_ok());
        // length 255 is rejected before reading the PDU.
        big[5] = 255;
        assert_eq!(parse_tcp_adu(&big), Err(Error::LengthOutOfRange(255)));
    }

    #[test]
    fn returns_trailing_bytes() {
        let mut two = [0u8; 24];
        two[..12].copy_from_slice(&READ_REQ);
        two[12..].copy_from_slice(&READ_REQ);
        two[13] = 0x02; // second transaction id = 2
        let (first, rest) = parse_tcp_adu(&two).unwrap();
        assert_eq!(first.header().transaction_id, 1);
        let (second, rest) = parse_tcp_adu(rest).unwrap();
        assert_eq!(second.header().transaction_id, 2);
        assert!(rest.is_empty());
    }
}
