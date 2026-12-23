//! Header and attribute framing (RFC 2865 sections 3 and 5).

use core::fmt;

use crate::context::{Direction, Service};
use crate::Error;

/// Length of the header.
pub const HEADER_LEN: usize = 20;

/// Largest packet of RFC 2865 section 3. RFC 7930 allows more over TCP and TLS.
pub const MAX_STANDARD_LEN: usize = 4096;

/// Packet type, the first byte of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Code {
    /// 1 (RFC 2865).
    AccessRequest,
    /// 2 (RFC 2865).
    AccessAccept,
    /// 3 (RFC 2865).
    AccessReject,
    /// 4 (RFC 2866).
    AccountingRequest,
    /// 5 (RFC 2866).
    AccountingResponse,
    /// 11 (RFC 2865).
    AccessChallenge,
    /// 12 (RFC 5997).
    StatusServer,
    /// 40 (RFC 5176).
    DisconnectRequest,
    /// 41 (RFC 5176).
    DisconnectAck,
    /// 42 (RFC 5176).
    DisconnectNak,
    /// 43 (RFC 5176).
    CoaRequest,
    /// 44 (RFC 5176).
    CoaAck,
    /// 45 (RFC 5176).
    CoaNak,
    /// 52 (RFC 7930).
    ProtocolError,
    /// Any other value. The crate has no rules for it.
    Other(u8),
}

impl Code {
    /// Code for a header byte.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::AccessRequest,
            2 => Self::AccessAccept,
            3 => Self::AccessReject,
            4 => Self::AccountingRequest,
            5 => Self::AccountingResponse,
            11 => Self::AccessChallenge,
            12 => Self::StatusServer,
            40 => Self::DisconnectRequest,
            41 => Self::DisconnectAck,
            42 => Self::DisconnectNak,
            43 => Self::CoaRequest,
            44 => Self::CoaAck,
            45 => Self::CoaNak,
            52 => Self::ProtocolError,
            other => Self::Other(other),
        }
    }

    /// The header byte.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::AccessRequest => 1,
            Self::AccessAccept => 2,
            Self::AccessReject => 3,
            Self::AccountingRequest => 4,
            Self::AccountingResponse => 5,
            Self::AccessChallenge => 11,
            Self::StatusServer => 12,
            Self::DisconnectRequest => 40,
            Self::DisconnectAck => 41,
            Self::DisconnectNak => 42,
            Self::CoaRequest => 43,
            Self::CoaAck => 44,
            Self::CoaNak => 45,
            Self::ProtocolError => 52,
            Self::Other(value) => value,
        }
    }

    /// Direction this packet type travels in. `None` for codes without rules and
    /// for Protocol-Error, which travels in both.
    ///
    /// The client is the side that sends Access-Request. CoA-Request and
    /// Disconnect-Request go the other way, from the server to the client.
    /// Protocol-Error answers any request (RFC 7930 section 4), so the client
    /// sends it too, as an answer to those two.
    #[must_use]
    pub const fn direction(self) -> Option<Direction> {
        match self {
            Self::AccessRequest
            | Self::AccountingRequest
            | Self::StatusServer
            | Self::DisconnectAck
            | Self::DisconnectNak
            | Self::CoaAck
            | Self::CoaNak => Some(Direction::ClientToServer),
            Self::AccessAccept
            | Self::AccessReject
            | Self::AccessChallenge
            | Self::AccountingResponse
            | Self::DisconnectRequest
            | Self::CoaRequest => Some(Direction::ServerToClient),
            Self::ProtocolError | Self::Other(_) => None,
        }
    }

    /// True for Access-Accept, Access-Reject, Access-Challenge and
    /// Protocol-Error: the responses the draft wants to start with a
    /// Message-Authenticator.
    #[must_use]
    pub const fn is_access_response(self) -> bool {
        matches!(
            self,
            Self::AccessAccept | Self::AccessReject | Self::AccessChallenge | Self::ProtocolError
        )
    }

    /// Whether the packet asks for something, so that its destination port is
    /// the well-known one. `None` for codes without rules.
    pub(crate) const fn is_request(self) -> Option<bool> {
        match self {
            Self::AccessRequest
            | Self::AccountingRequest
            | Self::StatusServer
            | Self::DisconnectRequest
            | Self::CoaRequest => Some(true),
            Self::Other(_) => None,
            _ => Some(false),
        }
    }

    /// Whether the packet type is used on the port of `service`. `None` for
    /// codes without rules.
    pub(crate) const fn belongs_to(self, service: Service) -> Option<bool> {
        Some(match self {
            Self::AccessRequest
            | Self::AccessAccept
            | Self::AccessReject
            | Self::AccessChallenge => matches!(service, Service::Authentication),
            Self::AccountingRequest | Self::AccountingResponse => {
                matches!(service, Service::Accounting)
            }
            // RFC 5997 section 4.2: on both ports.
            Self::StatusServer => {
                matches!(service, Service::Authentication | Service::Accounting)
            }
            Self::DisconnectRequest
            | Self::DisconnectAck
            | Self::DisconnectNak
            | Self::CoaRequest
            | Self::CoaAck
            | Self::CoaNak => matches!(service, Service::DynamicAuthorization),
            // An answer to any request.
            Self::ProtocolError => true,
            Self::Other(_) => return None,
        })
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match *self {
            Self::AccessRequest => "Access-Request",
            Self::AccessAccept => "Access-Accept",
            Self::AccessReject => "Access-Reject",
            Self::AccountingRequest => "Accounting-Request",
            Self::AccountingResponse => "Accounting-Response",
            Self::AccessChallenge => "Access-Challenge",
            Self::StatusServer => "Status-Server",
            Self::DisconnectRequest => "Disconnect-Request",
            Self::DisconnectAck => "Disconnect-ACK",
            Self::DisconnectNak => "Disconnect-NAK",
            Self::CoaRequest => "CoA-Request",
            Self::CoaAck => "CoA-ACK",
            Self::CoaNak => "CoA-NAK",
            Self::ProtocolError => "Protocol-Error",
            Self::Other(value) => return write!(f, "code {value}"),
        };
        f.write_str(name)
    }
}

/// Number of an attribute: the type, and the extended type if it has one
/// (RFC 6929). Displayed as `80` or `241.26`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttributeId {
    kind: u8,
    extended: Option<u8>,
}

impl AttributeId {
    pub(crate) const fn new(kind: u8, extended: Option<u8>) -> Self {
        Self { kind, extended }
    }

    /// The type byte.
    #[must_use]
    pub const fn kind(self) -> u8 {
        self.kind
    }

    /// The extended type, for types 241 to 246 with a non-empty value.
    #[must_use]
    pub const fn extended(self) -> Option<u8> {
        self.extended
    }
}

impl fmt::Display for AttributeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.extended {
            Some(extended) => write!(f, "{}.{extended}", self.kind),
            None => write!(f, "{}", self.kind),
        }
    }
}

/// Number, place and size of an attribute. The value is not available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute {
    id: AttributeId,
    offset: usize,
    value_len: usize,
}

impl Attribute {
    /// Number of the attribute.
    #[must_use]
    pub const fn id(self) -> AttributeId {
        self.id
    }

    /// Offset of the type byte in the packet.
    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Bytes after the type and length bytes, at most 253.
    #[must_use]
    pub const fn value_len(self) -> usize {
        self.value_len
    }
}

/// One attribute with its value. Not public, and without `Debug`, because the
/// value can be a password.
#[derive(Clone, Copy)]
pub(crate) struct Raw<'a> {
    pub(crate) kind: u8,
    pub(crate) value: &'a [u8],
    pub(crate) offset: usize,
}

impl Raw<'_> {
    pub(crate) fn id(&self) -> AttributeId {
        let extended = match self.kind {
            241..=246 => self.value.first().copied(),
            _ => None,
        };
        AttributeId::new(self.kind, extended)
    }
}

/// Splits type, length and value. Ends after the first error.
///
/// Also used for the sub-attributes of Microsoft, which have the same form.
#[derive(Clone)]
pub(crate) struct Frames<'a> {
    rest: &'a [u8],
    offset: usize,
}

impl<'a> Frames<'a> {
    pub(crate) const fn new(bytes: &'a [u8], offset: usize) -> Self {
        Self {
            rest: bytes,
            offset,
        }
    }

    fn split(&self) -> Result<(Raw<'a>, &'a [u8]), Error> {
        let offset = self.offset;
        let &[kind, length, ..] = self.rest else {
            return Err(Error::AttributeTruncated { offset });
        };
        let length = usize::from(length);
        if length < 2 {
            return Err(Error::AttributeLength { offset });
        }
        let Some((attribute, rest)) = self.rest.split_at_checked(length) else {
            return Err(Error::AttributeExceedsPacket { offset });
        };
        let raw = Raw {
            kind,
            value: attribute.get(2..).unwrap_or_default(),
            offset,
        };
        Ok((raw, rest))
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Raw<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match self.split() {
            Ok((raw, rest)) => {
                self.offset += raw.value.len() + 2;
                self.rest = rest;
                Some(Ok(raw))
            }
            Err(error) => {
                self.rest = &[];
                Some(Err(error))
            }
        }
    }
}

/// A packet whose framing was checked completely.
///
/// `Debug` shows the code and lengths only.
#[derive(Clone, Copy)]
pub struct Packet<'a> {
    header: &'a [u8; HEADER_LEN],
    attributes: &'a [u8],
    trailing_len: usize,
}

impl<'a> Packet<'a> {
    /// Reads one packet from a UDP payload, or from one packet cut out of a TCP
    /// or TLS stream.
    ///
    /// Bytes after the packet are ignored, as RFC 2865 section 3 requires. See
    /// [`Packet::trailing_len`].
    ///
    /// # Errors
    ///
    /// Any [`Error`]: the header is incomplete, a length does not fit, or an
    /// attribute is broken.
    pub fn parse(payload: &'a [u8]) -> Result<Self, Error> {
        let available = payload.len();
        let Some((header, _)) = payload.split_first_chunk::<HEADER_LEN>() else {
            return Err(Error::TooShort { available });
        };
        let length = u16::from_be_bytes([header[2], header[3]]);
        if usize::from(length) < HEADER_LEN {
            return Err(Error::LengthTooSmall { length });
        }
        let Some((packet, trailing)) = payload.split_at_checked(usize::from(length)) else {
            return Err(Error::LengthExceedsInput { length, available });
        };
        let attributes = packet.get(HEADER_LEN..).unwrap_or_default();
        for frame in Frames::new(attributes, HEADER_LEN) {
            frame?;
        }
        Ok(Self {
            header,
            attributes,
            trailing_len: trailing.len(),
        })
    }

    /// Packet type.
    #[must_use]
    pub const fn code(&self) -> Code {
        Code::from_u8(self.header[0])
    }

    /// Identifier, which matches a response to its request. Without meaning in
    /// RADIUS/1.1 (RFC 9765 section 4.1).
    #[must_use]
    pub const fn identifier(&self) -> u8 {
        self.header[1]
    }

    /// Length of the packet with its header: the value of the length field.
    #[must_use]
    pub const fn packet_len(&self) -> usize {
        HEADER_LEN + self.attributes.len()
    }

    /// Supplied bytes after the end of the packet.
    #[must_use]
    pub const fn trailing_len(&self) -> usize {
        self.trailing_len
    }

    /// Numbers and sizes of the attributes, in order.
    #[must_use]
    pub fn attributes(&self) -> Attributes<'a> {
        Attributes {
            frames: self.raw_attributes(),
        }
    }

    pub(crate) fn raw_attributes(&self) -> Frames<'a> {
        Frames::new(self.attributes, HEADER_LEN)
    }
}

impl fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("code", &self.code())
            .field("packet_len", &self.packet_len())
            .field("trailing_len", &self.trailing_len)
            .finish_non_exhaustive()
    }
}

/// Iterator of [`Packet::attributes`].
#[derive(Clone)]
pub struct Attributes<'a> {
    frames: Frames<'a>,
}

impl Iterator for Attributes<'_> {
    type Item = Attribute;

    fn next(&mut self) -> Option<Self::Item> {
        // `Packet::parse` has seen every frame, so there is no error here.
        let raw = self.frames.next()?.ok()?;
        Some(Attribute {
            id: raw.id(),
            offset: raw.offset,
            value_len: raw.value.len(),
        })
    }
}

impl fmt::Debug for Attributes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attributes")
            .field("remaining_bytes", &self.frames.rest.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_survive_the_round_trip() {
        for value in 0..=u8::MAX {
            assert_eq!(Code::from_u8(value).to_u8(), value);
        }
    }

    #[test]
    fn rules_exist_for_all_codes_but_other() {
        for value in 0..=u8::MAX {
            let code = Code::from_u8(value);
            let known = !matches!(code, Code::Other(_));
            let one_way = known && code != Code::ProtocolError;
            assert_eq!(code.direction().is_some(), one_way);
            assert_eq!(code.is_request().is_some(), known);
            assert_eq!(code.belongs_to(Service::Accounting).is_some(), known);
        }
    }

    #[test]
    fn frames_stop_after_an_error() {
        // A valid attribute, then one with length 1, then a valid one.
        let bytes = [1, 3, b'x', 2, 1, 24, 3, b'y'];
        let mut frames = Frames::new(&bytes, 20);
        let first = frames.next();
        assert!(matches!(
            first,
            Some(Ok(Raw { kind: 1, value: b"x", offset: 20 }))
        ));
        assert!(matches!(
            frames.next(),
            Some(Err(Error::AttributeLength { offset: 23 }))
        ));
        assert!(frames.next().is_none());
    }

    #[test]
    fn extended_types_are_part_of_the_number() {
        let raw = Raw {
            kind: 241,
            value: &[26, 0],
            offset: 20,
        };
        assert_eq!(raw.id(), AttributeId::new(241, Some(26)));
        let empty = Raw { value: &[], ..raw };
        assert_eq!(empty.id(), AttributeId::new(241, None));
        let standard = Raw { kind: 80, ..raw };
        assert_eq!(standard.id(), AttributeId::new(80, None));
    }
}
