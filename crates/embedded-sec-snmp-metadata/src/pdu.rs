//! SNMP PDUs (RFC 3416 §3 and RFC 1157 §4.1.6, paraphrased).

use crate::ber::{self, tag, Reader, Tlv};
use crate::{Error, Limits, Oid, VarBindList, Version};

/// PDU type from the context-specific constructed tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PduType {
    /// `[0]` GetRequest (0xA0).
    GetRequest,
    /// `[1]` GetNextRequest (0xA1).
    GetNextRequest,
    /// `[2]` Response (0xA2; "GetResponse" in SNMPv1).
    Response,
    /// `[3]` SetRequest (0xA3).
    SetRequest,
    /// `[4]` SNMPv1 Trap (0xA4).
    TrapV1,
    /// `[5]` GetBulkRequest (0xA5).
    GetBulkRequest,
    /// `[6]` InformRequest (0xA6).
    InformRequest,
    /// `[7]` SNMPv2-Trap (0xA7).
    TrapV2,
    /// `[8]` Report (0xA8).
    Report,
    /// Any other context-specific constructed tag (0xA9..=0xBE); body not
    /// interpreted.
    Unknown(u8),
}

impl PduType {
    /// Maps a PDU tag octet.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Self {
        match tag {
            0xA0 => Self::GetRequest,
            0xA1 => Self::GetNextRequest,
            0xA2 => Self::Response,
            0xA3 => Self::SetRequest,
            0xA4 => Self::TrapV1,
            0xA5 => Self::GetBulkRequest,
            0xA6 => Self::InformRequest,
            0xA7 => Self::TrapV2,
            0xA8 => Self::Report,
            other => Self::Unknown(other),
        }
    }

    /// The tag octet.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::GetRequest => 0xA0,
            Self::GetNextRequest => 0xA1,
            Self::Response => 0xA2,
            Self::SetRequest => 0xA3,
            Self::TrapV1 => 0xA4,
            Self::GetBulkRequest => 0xA5,
            Self::InformRequest => 0xA6,
            Self::TrapV2 => 0xA7,
            Self::Report => 0xA8,
            Self::Unknown(other) => other,
        }
    }

    /// Whether this PDU type is defined for `version`.
    ///
    /// SNMPv1 (RFC 1157) defines tags 0xA0..=0xA4. SNMPv2c and SNMPv3 use the
    /// RFC 3416 set, which drops the v1 Trap (0xA4). Unknown versions and
    /// unknown PDU types return `false`.
    #[must_use]
    pub const fn is_defined_for(self, version: Version) -> bool {
        match version {
            Version::V1 => matches!(
                self,
                Self::GetRequest
                    | Self::GetNextRequest
                    | Self::Response
                    | Self::SetRequest
                    | Self::TrapV1
            ),
            Version::V2c | Version::V3 => matches!(
                self,
                Self::GetRequest
                    | Self::GetNextRequest
                    | Self::Response
                    | Self::SetRequest
                    | Self::GetBulkRequest
                    | Self::InformRequest
                    | Self::TrapV2
                    | Self::Report
            ),
            Version::Unknown(_) => false,
        }
    }
}

/// `error-status` values (RFC 3416 §3; values 0..=5 also in RFC 1157).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorStatus {
    /// 0 noError.
    NoError,
    /// 1 tooBig.
    TooBig,
    /// 2 noSuchName.
    NoSuchName,
    /// 3 badValue.
    BadValue,
    /// 4 readOnly.
    ReadOnly,
    /// 5 genErr.
    GenErr,
    /// 6 noAccess.
    NoAccess,
    /// 7 wrongType.
    WrongType,
    /// 8 wrongLength.
    WrongLength,
    /// 9 wrongEncoding.
    WrongEncoding,
    /// 10 wrongValue.
    WrongValue,
    /// 11 noCreation.
    NoCreation,
    /// 12 inconsistentValue.
    InconsistentValue,
    /// 13 resourceUnavailable.
    ResourceUnavailable,
    /// 14 commitFailed.
    CommitFailed,
    /// 15 undoFailed.
    UndoFailed,
    /// 16 authorizationError.
    AuthorizationError,
    /// 17 notWritable.
    NotWritable,
    /// 18 inconsistentName.
    InconsistentName,
    /// Any other value.
    Unknown(i64),
}

impl ErrorStatus {
    /// Number of assigned values (0..=18).
    pub const KNOWN_COUNT: usize = 19;

    /// Maps a decoded INTEGER.
    #[must_use]
    pub const fn from_i64(value: i64) -> Self {
        match value {
            0 => Self::NoError,
            1 => Self::TooBig,
            2 => Self::NoSuchName,
            3 => Self::BadValue,
            4 => Self::ReadOnly,
            5 => Self::GenErr,
            6 => Self::NoAccess,
            7 => Self::WrongType,
            8 => Self::WrongLength,
            9 => Self::WrongEncoding,
            10 => Self::WrongValue,
            11 => Self::NoCreation,
            12 => Self::InconsistentValue,
            13 => Self::ResourceUnavailable,
            14 => Self::CommitFailed,
            15 => Self::UndoFailed,
            16 => Self::AuthorizationError,
            17 => Self::NotWritable,
            18 => Self::InconsistentName,
            other => Self::Unknown(other),
        }
    }

    /// The numeric code.
    #[must_use]
    pub const fn code(self) -> i64 {
        match self.known_index() {
            // Known indices are 0..=18, which always fit i64.
            Some(index) => index as i64,
            None => match self {
                Self::Unknown(other) => other,
                _ => -1,
            },
        }
    }

    /// Index `0..KNOWN_COUNT` for assigned values, `None` for `Unknown`.
    #[must_use]
    pub const fn known_index(self) -> Option<usize> {
        let index = match self {
            Self::NoError => 0,
            Self::TooBig => 1,
            Self::NoSuchName => 2,
            Self::BadValue => 3,
            Self::ReadOnly => 4,
            Self::GenErr => 5,
            Self::NoAccess => 6,
            Self::WrongType => 7,
            Self::WrongLength => 8,
            Self::WrongEncoding => 9,
            Self::WrongValue => 10,
            Self::NoCreation => 11,
            Self::InconsistentValue => 12,
            Self::ResourceUnavailable => 13,
            Self::CommitFailed => 14,
            Self::UndoFailed => 15,
            Self::AuthorizationError => 16,
            Self::NotWritable => 17,
            Self::InconsistentName => 18,
            Self::Unknown(_) => return None,
        };
        Some(index)
    }
}

/// SNMPv1 `generic-trap` values (RFC 1157 §4.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GenericTrap {
    /// 0 coldStart.
    ColdStart,
    /// 1 warmStart.
    WarmStart,
    /// 2 linkDown.
    LinkDown,
    /// 3 linkUp.
    LinkUp,
    /// 4 authenticationFailure.
    AuthenticationFailure,
    /// 5 egpNeighborLoss.
    EgpNeighborLoss,
    /// 6 enterpriseSpecific.
    EnterpriseSpecific,
    /// Any other value.
    Unknown(i64),
}

impl GenericTrap {
    /// Maps a decoded INTEGER.
    #[must_use]
    pub const fn from_i64(value: i64) -> Self {
        match value {
            0 => Self::ColdStart,
            1 => Self::WarmStart,
            2 => Self::LinkDown,
            3 => Self::LinkUp,
            4 => Self::AuthenticationFailure,
            5 => Self::EgpNeighborLoss,
            6 => Self::EnterpriseSpecific,
            other => Self::Unknown(other),
        }
    }
}

/// PDU-type-specific header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PduFields<'a> {
    /// Get/GetNext/Response/Set/Inform/SNMPv2-Trap/Report.
    Standard {
        /// `request-id` (Integer32).
        request_id: i32,
        /// `error-status`.
        error_status: ErrorStatus,
        /// `error-index` (raw INTEGER).
        error_index: i64,
    },
    /// GetBulkRequest (RFC 3416 §4.2.3).
    Bulk {
        /// `request-id` (Integer32).
        request_id: i32,
        /// `non-repeaters` (raw INTEGER; negative is treated as zero by agents).
        non_repeaters: i64,
        /// `max-repetitions` (raw INTEGER; negative is treated as zero by agents).
        max_repetitions: i64,
    },
    /// SNMPv1 Trap-PDU. `agent-addr` is validated (four octets) but not
    /// retained.
    TrapV1 {
        /// `enterprise` OID.
        enterprise: Oid<'a>,
        /// `generic-trap`.
        generic_trap: GenericTrap,
        /// `specific-trap` (raw INTEGER).
        specific_trap: i64,
        /// `time-stamp` TimeTicks.
        time_stamp: u32,
    },
    /// Unknown PDU tag: body not interpreted.
    Unknown {
        /// Body length in octets.
        len: usize,
    },
}

/// A parsed PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pdu<'a> {
    pdu_type: PduType,
    fields: PduFields<'a>,
    varbinds: VarBindList<'a>,
}

impl<'a> Pdu<'a> {
    /// Parses a PDU element read by `parent`.
    pub(crate) fn parse(tlv: Tlv<'a>, parent: &Reader<'a>, limits: &Limits) -> Result<Self, Error> {
        if tlv.tag() & tag::CLASS_CONSTRUCTED_MASK != tag::CONTEXT_CONSTRUCTED {
            return Err(Error::UnexpectedTag {
                expected: tag::CONTEXT_CONSTRUCTED,
                found: tlv.tag(),
            });
        }
        let pdu_type = PduType::from_tag(tlv.tag());
        let mut body = parent.child(tlv.content())?;
        let fields = match pdu_type {
            PduType::GetRequest
            | PduType::GetNextRequest
            | PduType::Response
            | PduType::SetRequest
            | PduType::InformRequest
            | PduType::TrapV2
            | PduType::Report => PduFields::Standard {
                request_id: read_request_id(&mut body)?,
                error_status: ErrorStatus::from_i64(body.read_i64()?),
                error_index: body.read_i64()?,
            },
            PduType::GetBulkRequest => PduFields::Bulk {
                request_id: read_request_id(&mut body)?,
                non_repeaters: body.read_i64()?,
                max_repetitions: body.read_i64()?,
            },
            PduType::TrapV1 => {
                let enterprise = Oid::from_ber_content(
                    body.expect(tag::OBJECT_IDENTIFIER)?,
                    limits.max_oid_arcs,
                )?;
                if body.expect(tag::IP_ADDRESS)?.len() != 4 {
                    return Err(Error::InvalidIpAddress);
                }
                let generic_trap = GenericTrap::from_i64(body.read_i64()?);
                let specific_trap = body.read_i64()?;
                let time_stamp = ber::decode_u32(body.expect(tag::TIME_TICKS)?)?;
                PduFields::TrapV1 {
                    enterprise,
                    generic_trap,
                    specific_trap,
                    time_stamp,
                }
            }
            PduType::Unknown(_) => {
                return Ok(Self {
                    pdu_type,
                    fields: PduFields::Unknown {
                        len: tlv.content().len(),
                    },
                    varbinds: VarBindList::empty(),
                });
            }
        };
        let list = body.enter(tag::SEQUENCE)?;
        let varbinds = VarBindList::parse(list, limits)?;
        body.finish()?;
        Ok(Self {
            pdu_type,
            fields,
            varbinds,
        })
    }

    /// PDU type.
    #[must_use]
    pub const fn pdu_type(&self) -> PduType {
        self.pdu_type
    }

    /// Type-specific header fields.
    #[must_use]
    pub const fn fields(&self) -> PduFields<'a> {
        self.fields
    }

    /// `request-id`, when the PDU type has one (not SNMPv1 Trap / Unknown).
    #[must_use]
    pub const fn request_id(&self) -> Option<i32> {
        match self.fields {
            PduFields::Standard { request_id, .. } | PduFields::Bulk { request_id, .. } => {
                Some(request_id)
            }
            PduFields::TrapV1 { .. } | PduFields::Unknown { .. } => None,
        }
    }

    /// Variable bindings (requested or returned OIDs with value metadata).
    #[must_use]
    pub const fn varbinds(&self) -> &VarBindList<'a> {
        &self.varbinds
    }
}

fn read_request_id(body: &mut Reader<'_>) -> Result<i32, Error> {
    let value = body.read_i64()?;
    i32::try_from(value).map_err(|_| Error::ValueOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdu_type_round_trip() {
        for tag in 0xA0..=0xBEu8 {
            assert_eq!(PduType::from_tag(tag).tag(), tag);
        }
        assert_eq!(PduType::from_tag(0xA9), PduType::Unknown(0xA9));
    }

    #[test]
    fn pdu_type_versions() {
        assert!(PduType::TrapV1.is_defined_for(Version::V1));
        assert!(!PduType::TrapV1.is_defined_for(Version::V2c));
        assert!(!PduType::GetBulkRequest.is_defined_for(Version::V1));
        assert!(PduType::GetBulkRequest.is_defined_for(Version::V3));
        assert!(!PduType::GetRequest.is_defined_for(Version::Unknown(2)));
        assert!(!PduType::Unknown(0xA9).is_defined_for(Version::V2c));
    }

    #[test]
    fn error_status_codes() {
        for code in 0..=18i64 {
            let status = ErrorStatus::from_i64(code);
            assert_eq!(status.code(), code);
            assert_eq!(status.known_index(), usize::try_from(code).ok());
        }
        assert_eq!(ErrorStatus::from_i64(19), ErrorStatus::Unknown(19));
        assert_eq!(ErrorStatus::from_i64(-1).code(), -1);
        assert_eq!(ErrorStatus::Unknown(19).known_index(), None);
    }

    #[test]
    fn generic_trap_values() {
        assert_eq!(GenericTrap::from_i64(0), GenericTrap::ColdStart);
        assert_eq!(GenericTrap::from_i64(6), GenericTrap::EnterpriseSpecific);
        assert_eq!(GenericTrap::from_i64(7), GenericTrap::Unknown(7));
    }

    #[test]
    fn rejects_non_context_tag() {
        let (tlv, _) = ber::read_tlv(&[0x30, 0x00]).unwrap();
        let parent = Reader::new(&[]);
        assert_eq!(
            Pdu::parse(tlv, &parent, &Limits::DEFAULT),
            Err(Error::UnexpectedTag {
                expected: 0xA0,
                found: 0x30
            })
        );
    }

    #[test]
    fn unknown_pdu_body_not_interpreted() {
        let (tlv, _) = ber::read_tlv(&[0xA9, 0x02, 0xDE, 0xAD]).unwrap();
        let parent = Reader::new(&[]);
        let pdu = Pdu::parse(tlv, &parent, &Limits::DEFAULT).unwrap();
        assert_eq!(pdu.pdu_type(), PduType::Unknown(0xA9));
        assert_eq!(pdu.fields(), PduFields::Unknown { len: 2 });
        assert_eq!(pdu.request_id(), None);
        assert!(pdu.varbinds().is_empty());
    }

    #[test]
    fn request_id_out_of_range() {
        // A0 { INTEGER 2^31 (0x00 0x80 0x00 0x00 0x00), ... }
        let bytes = [
            0xA0, 0x0D, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01,
            0x00,
        ];
        let (tlv, _) = ber::read_tlv(&bytes).unwrap();
        let parent = Reader::new(&[]);
        assert_eq!(
            Pdu::parse(tlv, &parent, &Limits::DEFAULT),
            Err(Error::ValueOutOfRange)
        );
    }
}
