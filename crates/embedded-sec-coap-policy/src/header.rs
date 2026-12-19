//! Fixed 4-byte header: version, type, token length, code, message ID
//! (RFC 7252 §3).

use core::fmt;

/// Message type (RFC 7252 §3, §4). The two-bit field covers all four values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// 0: Confirmable (CON).
    Confirmable,
    /// 1: Non-confirmable (NON).
    NonConfirmable,
    /// 2: Acknowledgement (ACK).
    Acknowledgement,
    /// 3: Reset (RST).
    Reset,
}

impl MessageType {
    /// Maps the low two bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Confirmable,
            1 => Self::NonConfirmable,
            2 => Self::Acknowledgement,
            _ => Self::Reset,
        }
    }

    /// Two-bit wire value.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Confirmable => 0,
            Self::NonConfirmable => 1,
            Self::Acknowledgement => 2,
            Self::Reset => 3,
        }
    }
}

/// Request method (RFC 7252 §12.1.1; FETCH, PATCH, iPATCH from RFC 8132).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// 0.01
    Get,
    /// 0.02
    Post,
    /// 0.03
    Put,
    /// 0.04
    Delete,
    /// 0.05 (RFC 8132)
    Fetch,
    /// 0.06 (RFC 8132)
    Patch,
    /// 0.07 (RFC 8132)
    IPatch,
    /// Any other 0.xx detail (unassigned).
    Unknown(u8),
}

impl Method {
    /// Maps a class-0 detail value (1..=31).
    #[must_use]
    pub const fn from_detail(detail: u8) -> Self {
        match detail {
            1 => Self::Get,
            2 => Self::Post,
            3 => Self::Put,
            4 => Self::Delete,
            5 => Self::Fetch,
            6 => Self::Patch,
            7 => Self::IPatch,
            other => Self::Unknown(other),
        }
    }
}

/// What a code denotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodeKind {
    /// 0.00: Empty message (§4.1).
    Empty,
    /// 0.01..0.31: request.
    Request(Method),
    /// Classes 2, 4, 5: response.
    Response,
    /// Classes 1, 3, 6, 7: reserved for the UDP message format (§12.1;
    /// class 7 signalling belongs to RFC 8323, out of scope).
    Reserved,
}

/// Code field: 3-bit class and 5-bit detail, written `c.dd` (§3, §12.1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Code(u8);

impl Code {
    /// 0.00 Empty.
    pub const EMPTY: Self = Self(0);

    /// Wraps a raw code byte.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    /// Builds a code from class (0..=7) and detail (0..=31); extra bits are masked.
    #[must_use]
    pub const fn new(class: u8, detail: u8) -> Self {
        Self(((class & 0x07) << 5) | (detail & 0x1F))
    }

    /// Raw byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Class (0..=7).
    #[must_use]
    pub const fn class(self) -> u8 {
        self.0 >> 5
    }

    /// Detail (0..=31).
    #[must_use]
    pub const fn detail(self) -> u8 {
        self.0 & 0x1F
    }

    /// Interpretation of the code.
    #[must_use]
    pub const fn kind(self) -> CodeKind {
        match self.class() {
            0 if self.detail() == 0 => CodeKind::Empty,
            0 => CodeKind::Request(Method::from_detail(self.detail())),
            2 | 4 | 5 => CodeKind::Response,
            _ => CodeKind::Reserved,
        }
    }

    /// `true` for 0.00.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// `true` for a request code.
    #[must_use]
    pub const fn is_request(self) -> bool {
        matches!(self.kind(), CodeKind::Request(_))
    }

    /// `true` for a response code.
    #[must_use]
    pub const fn is_response(self) -> bool {
        matches!(self.kind(), CodeKind::Response)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}", self.class(), self.detail())
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Code({self})")
    }
}

/// Decoded fixed header. The version is always 1 after a successful parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Header {
    /// Message type.
    pub message_type: MessageType,
    /// Token length (0..=8).
    pub token_length: u8,
    /// Code.
    pub code: Code,
    /// Message ID (big-endian on the wire).
    pub message_id: u16,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn code_parts_and_display() {
        // 0x45 = 0b010_00101 = 2.05 Content.
        let c = Code::from_raw(0x45);
        assert_eq!((c.class(), c.detail()), (2, 5));
        assert_eq!(format!("{c}"), "2.05");
        assert_eq!(format!("{c:?}"), "Code(2.05)");
        assert_eq!(Code::new(2, 5), c);
        assert_eq!(c.kind(), CodeKind::Response);
        // 0x84 = 0b100_00100 = 4.04 Not Found.
        assert_eq!(format!("{}", Code::from_raw(0x84)), "4.04");
    }

    #[test]
    fn code_kinds() {
        assert_eq!(Code::EMPTY.kind(), CodeKind::Empty);
        assert_eq!(Code::from_raw(0x01).kind(), CodeKind::Request(Method::Get));
        assert_eq!(Code::from_raw(0x07).kind(), CodeKind::Request(Method::IPatch));
        assert_eq!(Code::from_raw(0x1F).kind(), CodeKind::Request(Method::Unknown(31)));
        assert_eq!(Code::new(1, 0).kind(), CodeKind::Reserved);
        assert_eq!(Code::new(3, 0).kind(), CodeKind::Reserved);
        assert_eq!(Code::new(5, 3).kind(), CodeKind::Response);
        assert_eq!(Code::new(7, 1).kind(), CodeKind::Reserved);
        assert!(Code::from_raw(0x02).is_request());
        assert!(Code::from_raw(0xA0).is_response()); // 5.00
        assert!(Code::EMPTY.is_empty());
    }

    #[test]
    fn message_types() {
        for bits in 0u8..4 {
            assert_eq!(MessageType::from_bits(bits).bits(), bits);
        }
    }
}
