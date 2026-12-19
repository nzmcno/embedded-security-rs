//! The fixed 12-octet DNS header (RFC 1035 §4.1.1, AD/CD bits from RFC 4035 §3.2).

use core::fmt;

use crate::wire::u16_at;
use crate::Error;

/// Length of the fixed header in octets.
pub const HEADER_LEN: usize = 12;

/// DNS operation code (4 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Opcode {
    /// 0: standard query (RFC 1035).
    Query,
    /// 1: inverse query, obsoleted by RFC 3425.
    IQuery,
    /// 2: server status request (RFC 1035).
    Status,
    /// 4: NOTIFY (RFC 1996).
    Notify,
    /// 5: UPDATE (RFC 2136).
    Update,
    /// 6: DNS Stateful Operations (RFC 8490).
    Dso,
    /// Any other (unassigned) value.
    Unknown(u8),
}

impl Opcode {
    /// Maps a 4-bit opcode value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Query,
            1 => Self::IQuery,
            2 => Self::Status,
            4 => Self::Notify,
            5 => Self::Update,
            6 => Self::Dso,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric code point.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Query => 0,
            Self::IQuery => 1,
            Self::Status => 2,
            Self::Notify => 4,
            Self::Update => 5,
            Self::Dso => 6,
            Self::Unknown(v) => v,
        }
    }
}

/// Response code carried in the low 4 bits of the header flags.
///
/// Values above 15 only exist through the EDNS(0) extended RCODE
/// (RFC 6891 §6.1.3); [`Rcode::from_u8`] still accepts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Rcode {
    /// 0: no error.
    NoError,
    /// 1: format error.
    FormErr,
    /// 2: server failure.
    ServFail,
    /// 3: non-existent domain.
    NxDomain,
    /// 4: not implemented.
    NotImp,
    /// 5: refused.
    Refused,
    /// 6: name exists when it should not (RFC 2136).
    YxDomain,
    /// 7: RR set exists when it should not (RFC 2136).
    YxRrSet,
    /// 8: RR set that should exist does not (RFC 2136).
    NxRrSet,
    /// 9: not authoritative / not authorized (RFC 2136, RFC 8945).
    NotAuth,
    /// 10: name not contained in zone (RFC 2136).
    NotZone,
    /// Any other value.
    Unknown(u8),
}

impl Rcode {
    /// Maps a numeric RCODE.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            6 => Self::YxDomain,
            7 => Self::YxRrSet,
            8 => Self::NxRrSet,
            9 => Self::NotAuth,
            10 => Self::NotZone,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric code point.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::YxDomain => 6,
            Self::YxRrSet => 7,
            Self::NxRrSet => 8,
            Self::NotAuth => 9,
            Self::NotZone => 10,
            Self::Unknown(v) => v,
        }
    }
}

/// The 16-bit flags word of the header.
///
/// Bit layout (most significant first): `QR | Opcode(4) | AA | TC | RD | RA |
/// Z | AD | CD | RCODE(4)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flags(pub u16);

impl Flags {
    /// QR: `true` for a response, `false` for a query.
    #[must_use]
    pub const fn qr(self) -> bool {
        self.0 & 0x8000 != 0
    }

    /// Operation code.
    #[must_use]
    pub const fn opcode(self) -> Opcode {
        // Masked to 4 bits, so the cast cannot truncate meaningful data.
        Opcode::from_u8(((self.0 >> 11) & 0x0F) as u8)
    }

    /// AA: authoritative answer.
    #[must_use]
    pub const fn aa(self) -> bool {
        self.0 & 0x0400 != 0
    }

    /// TC: message was truncated by the sender.
    #[must_use]
    pub const fn tc(self) -> bool {
        self.0 & 0x0200 != 0
    }

    /// RD: recursion desired.
    #[must_use]
    pub const fn rd(self) -> bool {
        self.0 & 0x0100 != 0
    }

    /// RA: recursion available.
    #[must_use]
    pub const fn ra(self) -> bool {
        self.0 & 0x0080 != 0
    }

    /// Z: reserved bit, must be zero (RFC 1035 §4.1.1).
    #[must_use]
    pub const fn z(self) -> bool {
        self.0 & 0x0040 != 0
    }

    /// AD: authentic data (RFC 4035 §3.2.3).
    #[must_use]
    pub const fn ad(self) -> bool {
        self.0 & 0x0020 != 0
    }

    /// CD: checking disabled (RFC 4035 §3.2.2).
    #[must_use]
    pub const fn cd(self) -> bool {
        self.0 & 0x0010 != 0
    }

    /// Raw 4-bit RCODE.
    #[must_use]
    pub const fn rcode_raw(self) -> u8 {
        (self.0 & 0x000F) as u8
    }

    /// Typed 4-bit RCODE.
    #[must_use]
    pub const fn rcode(self) -> Rcode {
        Rcode::from_u8(self.rcode_raw())
    }
}

impl fmt::Debug for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flags")
            .field("qr", &self.qr())
            .field("opcode", &self.opcode())
            .field("aa", &self.aa())
            .field("tc", &self.tc())
            .field("rd", &self.rd())
            .field("ra", &self.ra())
            .field("z", &self.z())
            .field("ad", &self.ad())
            .field("cd", &self.cd())
            .field("rcode", &self.rcode())
            .finish()
    }
}

/// Decoded DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// Transaction identifier.
    pub id: u16,
    /// Flags word.
    pub flags: Flags,
    /// Number of entries in the question section.
    pub qdcount: u16,
    /// Number of resource records in the answer section.
    pub ancount: u16,
    /// Number of resource records in the authority section.
    pub nscount: u16,
    /// Number of resource records in the additional section.
    pub arcount: u16,
}

impl Header {
    /// Parses the first 12 octets of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if fewer than 12 octets are present.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let field = |off: usize| u16_at(bytes, off).ok_or(Error::Truncated);
        Ok(Self {
            id: field(0)?,
            flags: Flags(field(2)?),
            qdcount: field(4)?,
            ancount: field(6)?,
            nscount: field(8)?,
            arcount: field(10)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_fields_big_endian() {
        // id=0xABCD, flags=0x8180 (QR, RD, RA), qd=1, an=2, ns=0, ar=1
        let b = [
            0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01,
        ];
        let h = Header::parse(&b).unwrap();
        assert_eq!(h.id, 0xABCD);
        assert!(h.flags.qr());
        assert!(h.flags.rd());
        assert!(h.flags.ra());
        assert!(!h.flags.aa());
        assert!(!h.flags.tc());
        assert!(!h.flags.z());
        assert_eq!(h.flags.opcode(), Opcode::Query);
        assert_eq!(h.flags.rcode(), Rcode::NoError);
        assert_eq!((h.qdcount, h.ancount, h.nscount, h.arcount), (1, 2, 0, 1));
    }

    #[test]
    fn header_truncation_boundaries() {
        let b = [0u8; 12];
        assert!(Header::parse(&b).is_ok());
        assert_eq!(Header::parse(&b[..11]), Err(Error::Truncated));
        assert_eq!(Header::parse(&[]), Err(Error::Truncated));
    }

    #[test]
    fn every_flag_bit_is_decoded() {
        assert!(Flags(0x8000).qr());
        assert_eq!(Flags(0x2800).opcode(), Opcode::Update); // 5 << 11 = 0x2800
        assert_eq!(Flags(0x7800).opcode(), Opcode::Unknown(15));
        assert!(Flags(0x0400).aa());
        assert!(Flags(0x0200).tc());
        assert!(Flags(0x0100).rd());
        assert!(Flags(0x0080).ra());
        assert!(Flags(0x0040).z());
        assert!(Flags(0x0020).ad());
        assert!(Flags(0x0010).cd());
        assert_eq!(Flags(0x0003).rcode(), Rcode::NxDomain);
        assert_eq!(Flags(0x000F).rcode(), Rcode::Unknown(15));
    }

    #[test]
    fn code_points_round_trip() {
        for v in 0u8..=15 {
            assert_eq!(Opcode::from_u8(v).to_u8(), v);
        }
        for v in 0u8..=255 {
            assert_eq!(Rcode::from_u8(v).to_u8(), v);
        }
    }
}
