//! Provisioning PDUs (Mesh Protocol v1.1 section 5.4.1). The specification
//! leaves the type values to the Assigned Numbers; its sample data (sections
//! 8.7 and 8.13) shows several of them.

use core::fmt;

use crate::session::Role;
use crate::value::{
    Algorithm, Algorithms, AuthMethod, EntropyEstimate, FailureReason, InputAction, InputActions,
    OobTypes, OutputAction, OutputActions, PublicKeyChoice, PublicKeyTypes, RecordId, RecordStatus,
};
use crate::Error;

/// Type of a provisioning PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PduType {
    /// 0x00.
    Invite,
    /// 0x01.
    Capabilities,
    /// 0x02.
    Start,
    /// 0x03.
    PublicKey,
    /// 0x04.
    InputComplete,
    /// 0x05.
    Confirmation,
    /// 0x06.
    Random,
    /// 0x07.
    Data,
    /// 0x08.
    Complete,
    /// 0x09.
    Failed,
    /// 0x0A.
    RecordRequest,
    /// 0x0B.
    RecordResponse,
    /// 0x0C.
    RecordsGet,
    /// 0x0D.
    RecordsList,
    /// Any other type (0x0E to 0x3F).
    Unknown(u8),
}

impl PduType {
    /// Decodes the 6-bit type.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::Invite,
            0x01 => Self::Capabilities,
            0x02 => Self::Start,
            0x03 => Self::PublicKey,
            0x04 => Self::InputComplete,
            0x05 => Self::Confirmation,
            0x06 => Self::Random,
            0x07 => Self::Data,
            0x08 => Self::Complete,
            0x09 => Self::Failed,
            0x0A => Self::RecordRequest,
            0x0B => Self::RecordResponse,
            0x0C => Self::RecordsGet,
            0x0D => Self::RecordsList,
            other => Self::Unknown(other),
        }
    }

    /// Type value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Invite => 0x00,
            Self::Capabilities => 0x01,
            Self::Start => 0x02,
            Self::PublicKey => 0x03,
            Self::InputComplete => 0x04,
            Self::Confirmation => 0x05,
            Self::Random => 0x06,
            Self::Data => 0x07,
            Self::Complete => 0x08,
            Self::Failed => 0x09,
            Self::RecordRequest => 0x0A,
            Self::RecordResponse => 0x0B,
            Self::RecordsGet => 0x0C,
            Self::RecordsList => 0x0D,
            Self::Unknown(raw) => raw,
        }
    }

    /// The only side that may send this type, or `None` if both may or the
    /// type is unknown.
    ///
    /// Failed counts as "both": the device sends it on errors, and the text
    /// on the provisioning timer (section 5.4.4) has the provisioner send it
    /// on a timeout.
    #[must_use]
    pub const fn only_sender(self) -> Option<Role> {
        match self {
            Self::Invite
            | Self::Start
            | Self::Data
            | Self::RecordRequest
            | Self::RecordsGet => Some(Role::Provisioner),
            Self::Capabilities
            | Self::InputComplete
            | Self::Complete
            | Self::RecordResponse
            | Self::RecordsList => Some(Role::Device),
            Self::PublicKey
            | Self::Confirmation
            | Self::Random
            | Self::Failed
            | Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for PduType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invite => "Invite",
            Self::Capabilities => "Capabilities",
            Self::Start => "Start",
            Self::PublicKey => "Public Key",
            Self::InputComplete => "Input Complete",
            Self::Confirmation => "Confirmation",
            Self::Random => "Random",
            Self::Data => "Data",
            Self::Complete => "Complete",
            Self::Failed => "Failed",
            Self::RecordRequest => "Record Request",
            Self::RecordResponse => "Record Response",
            Self::RecordsGet => "Records Get",
            Self::RecordsList => "Records List",
            Self::Unknown(raw) => return write!(f, "unknown type 0x{raw:02X}"),
        })
    }
}

/// Parameters of the Capabilities PDU: what the device says it supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Capabilities {
    /// Number of elements; 0 is prohibited.
    pub elements: u8,
    /// Algorithms.
    pub algorithms: Algorithms,
    /// Public key types.
    pub public_key_types: PublicKeyTypes,
    /// Static OOB and the "only OOB authenticated" flag.
    pub oob_types: OobTypes,
    /// Largest output size; 0 means no output OOB, above 8 is reserved.
    pub output_size: u8,
    /// Output actions.
    pub output_actions: OutputActions,
    /// Largest input size; 0 means no input OOB, above 8 is reserved.
    pub input_size: u8,
    /// Input actions.
    pub input_actions: InputActions,
}

impl Capabilities {
    fn decode(parameters: &[u8; 11]) -> Self {
        let [elements, alg_high, alg_low, key, oob, output_size, out_high, out_low, input_size, in_high, in_low] =
            *parameters;
        Self {
            elements,
            algorithms: Algorithms::from_raw(u16::from_be_bytes([alg_high, alg_low])),
            public_key_types: PublicKeyTypes::from_raw(key),
            oob_types: OobTypes::from_raw(oob),
            output_size,
            output_actions: OutputActions::from_raw(u16::from_be_bytes([out_high, out_low])),
            input_size,
            input_actions: InputActions::from_raw(u16::from_be_bytes([in_high, in_low])),
        }
    }

    /// `true` if the device offers static, output or input OOB
    /// authentication.
    #[must_use]
    pub const fn offers_oob_authentication(&self) -> bool {
        self.oob_types.static_available() || self.output_size != 0 || self.input_size != 0
    }

    /// The output or input OOB value with the most bits that the device
    /// offers. `None` if it offers none, or only sizes and actions without an
    /// estimate. Static OOB is not considered, its strength is not visible.
    #[must_use]
    pub fn strongest_user_value(&self) -> Option<EntropyEstimate> {
        let output = OutputAction::DEFINED
            .into_iter()
            .filter(|action| self.output_actions.offers(*action))
            .filter_map(|action| action.estimate(self.output_size));
        let input = InputAction::DEFINED
            .into_iter()
            .filter(|action| self.input_actions.offers(*action))
            .filter_map(|action| action.estimate(self.input_size));
        output.chain(input).max_by_key(|estimate| estimate.values())
    }
}

/// Parameters of the Start PDU: what the provisioner chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Start {
    /// Algorithm.
    pub algorithm: Algorithm,
    /// How the device's public key reaches the provisioner.
    pub public_key: PublicKeyChoice,
    /// Authentication method.
    pub method: AuthMethod,
    /// Authentication Action as received. Its meaning depends on the method.
    pub action: u8,
    /// Authentication Size as received.
    pub size: u8,
}

impl Start {
    fn decode(parameters: &[u8; 5]) -> Self {
        let [algorithm, public_key, method, action, size] = *parameters;
        Self {
            algorithm: Algorithm::from_raw(algorithm),
            public_key: PublicKeyChoice::from_raw(public_key),
            method: AuthMethod::from_raw(method),
            action,
            size,
        }
    }

    /// Upper bound for the entropy of the output or input OOB value. `None`
    /// for other methods, reserved actions, and sizes outside 1 to 8.
    #[must_use]
    pub const fn estimate(&self) -> Option<EntropyEstimate> {
        match self.method {
            AuthMethod::OutputOob => OutputAction::from_raw(self.action).estimate(self.size),
            AuthMethod::InputOob => InputAction::from_raw(self.action).estimate(self.size),
            AuthMethod::NoOob | AuthMethod::StaticOob | AuthMethod::Prohibited(_) => None,
        }
    }
}

/// Decoded provisioning PDU.
///
/// Public Key, Confirmation, Random and Data become [`Pdu::Withheld`]: type
/// and length, no contents. Record contents are left out as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pdu {
    /// Invite.
    Invite {
        /// Seconds the device should attract attention; 0 is off.
        attention_seconds: u8,
    },
    /// Capabilities.
    Capabilities(Capabilities),
    /// Start.
    Start(Start),
    /// Input Complete.
    InputComplete,
    /// Complete.
    Complete,
    /// Failed.
    Failed {
        /// Error code.
        reason: FailureReason,
    },
    /// Public Key, Confirmation, Random or Data. The contents are not
    /// available.
    Withheld {
        /// PDU type.
        pdu_type: PduType,
        /// Length of the whole PDU in octets, with the type octet.
        len: usize,
    },
    /// Record Request.
    RecordRequest {
        /// Requested record.
        record: RecordId,
        /// Offset of the fragment.
        offset: u16,
        /// Largest fragment the provisioner accepts; 0 is prohibited.
        max_size: u16,
    },
    /// Record Response.
    RecordResponse {
        /// Status.
        status: RecordStatus,
        /// Record.
        record: RecordId,
        /// Offset of the fragment.
        offset: u16,
        /// Length of the whole record.
        total_len: u16,
        /// Length of the fragment in this PDU. The contents are not
        /// available.
        data_len: usize,
    },
    /// Records Get.
    RecordsGet,
    /// Records List.
    RecordsList {
        /// Extensions field; all bits are reserved.
        extensions: u16,
        /// Number of record IDs.
        count: usize,
        /// The list names a Device Certificate or a certificate base URI.
        names_certificate: bool,
    },
    /// Type not defined in v1.1.
    Unknown {
        /// PDU type.
        pdu_type: u8,
        /// Length of the whole PDU in octets.
        len: usize,
    },
}

impl Pdu {
    /// Type of this PDU.
    #[must_use]
    pub const fn pdu_type(&self) -> PduType {
        match self {
            Self::Invite { .. } => PduType::Invite,
            Self::Capabilities(_) => PduType::Capabilities,
            Self::Start(_) => PduType::Start,
            Self::InputComplete => PduType::InputComplete,
            Self::Complete => PduType::Complete,
            Self::Failed { .. } => PduType::Failed,
            Self::Withheld { pdu_type, .. } => *pdu_type,
            Self::RecordRequest { .. } => PduType::RecordRequest,
            Self::RecordResponse { .. } => PduType::RecordResponse,
            Self::RecordsGet => PduType::RecordsGet,
            Self::RecordsList { .. } => PduType::RecordsList,
            Self::Unknown { pdu_type, .. } => PduType::Unknown(*pdu_type),
        }
    }
}

/// Parses one reassembled provisioning PDU, starting at the type octet.
///
/// Lengths are exact. Whether a Confirmation or Random has the right one of
/// its two lengths depends on the Start PDU;
/// [`ProvisioningSession`](crate::ProvisioningSession) checks that.
/// Reserved and prohibited field values are decoded, not rejected.
///
/// # Errors
///
/// See [`Error`]. An unknown type is not an error but [`Pdu::Unknown`].
pub fn parse_pdu(bytes: &[u8]) -> Result<Pdu, Error> {
    let (&first_octet, parameters) = bytes.split_first().ok_or(Error::Empty)?;
    if first_octet & 0xC0 != 0 {
        return Err(Error::PaddingBits { first_octet });
    }
    let pdu_type = PduType::from_raw(first_octet);
    let withheld = Pdu::Withheld {
        pdu_type,
        len: bytes.len(),
    };
    match pdu_type {
        PduType::Invite => {
            let [attention_seconds] = *exact::<1>(first_octet, parameters)?;
            Ok(Pdu::Invite { attention_seconds })
        }
        PduType::Capabilities => {
            exact::<11>(first_octet, parameters).map(|p| Pdu::Capabilities(Capabilities::decode(p)))
        }
        PduType::Start => {
            exact::<5>(first_octet, parameters).map(|p| Pdu::Start(Start::decode(p)))
        }
        PduType::PublicKey => exact::<64>(first_octet, parameters).map(|_| withheld),
        PduType::InputComplete => {
            exact::<0>(first_octet, parameters).map(|_| Pdu::InputComplete)
        }
        PduType::Confirmation | PduType::Random => match parameters.len() {
            16 | 32 => Ok(withheld),
            17..=31 => Err(Error::InvalidLength {
                pdu_type: first_octet,
                actual: bytes.len(),
            }),
            0..=15 => Err(Error::Truncated {
                pdu_type: first_octet,
                minimum: 17,
                actual: bytes.len(),
            }),
            _ => Err(Error::TrailingData {
                pdu_type: first_octet,
                maximum: 33,
                actual: bytes.len(),
            }),
        },
        PduType::Data => exact::<33>(first_octet, parameters).map(|_| withheld),
        PduType::Complete => exact::<0>(first_octet, parameters).map(|_| Pdu::Complete),
        PduType::Failed => {
            let [code] = *exact::<1>(first_octet, parameters)?;
            Ok(Pdu::Failed {
                reason: FailureReason::from_raw(code),
            })
        }
        PduType::RecordRequest => {
            let [id_high, id_low, offset_high, offset_low, size_high, size_low] =
                *exact::<6>(first_octet, parameters)?;
            Ok(Pdu::RecordRequest {
                record: RecordId::from_raw(u16::from_be_bytes([id_high, id_low])),
                offset: u16::from_be_bytes([offset_high, offset_low]),
                max_size: u16::from_be_bytes([size_high, size_low]),
            })
        }
        PduType::RecordResponse => {
            let (header, data) = at_least::<7>(first_octet, parameters)?;
            let [status, id_high, id_low, offset_high, offset_low, total_high, total_low] = *header;
            Ok(Pdu::RecordResponse {
                status: RecordStatus::from_raw(status),
                record: RecordId::from_raw(u16::from_be_bytes([id_high, id_low])),
                offset: u16::from_be_bytes([offset_high, offset_low]),
                total_len: u16::from_be_bytes([total_high, total_low]),
                data_len: data.len(),
            })
        }
        PduType::RecordsGet => exact::<0>(first_octet, parameters).map(|_| Pdu::RecordsGet),
        PduType::RecordsList => {
            let (extensions, ids) = at_least::<2>(first_octet, parameters)?;
            let ids = ids.chunks_exact(2);
            if !ids.remainder().is_empty() {
                return Err(Error::InvalidLength {
                    pdu_type: first_octet,
                    actual: bytes.len(),
                });
            }
            Ok(Pdu::RecordsList {
                extensions: u16::from_be_bytes(*extensions),
                count: ids.len(),
                // 0x0000 is the certificate base URI, 0x0001 the Device
                // Certificate.
                names_certificate: ids.clone().any(|id| matches!(id, [0, 0 | 1])),
            })
        }
        PduType::Unknown(pdu_type) => Ok(Pdu::Unknown {
            pdu_type,
            len: bytes.len(),
        }),
    }
}

/// Exactly `N` parameter octets. Lengths in errors include the type octet.
fn exact<const N: usize>(pdu_type: u8, parameters: &[u8]) -> Result<&[u8; N], Error> {
    let (head, rest) = at_least::<N>(pdu_type, parameters)?;
    if rest.is_empty() {
        Ok(head)
    } else {
        Err(Error::TrailingData {
            pdu_type,
            maximum: N + 1,
            actual: parameters.len().saturating_add(1),
        })
    }
}

/// `N` parameter octets and what follows them.
fn at_least<const N: usize>(pdu_type: u8, parameters: &[u8]) -> Result<(&[u8; N], &[u8]), Error> {
    parameters
        .split_first_chunk::<N>()
        .ok_or(Error::Truncated {
            pdu_type,
            minimum: N + 1,
            actual: parameters.len().saturating_add(1),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_round_trip() {
        for raw in 0..=0x3F {
            assert_eq!(PduType::from_raw(raw).raw(), raw);
        }
        assert_eq!(PduType::from_raw(0x0E), PduType::Unknown(0x0E));
    }

    #[test]
    fn capabilities_fields_are_big_endian_and_in_order() {
        let pdu = parse_pdu(&[1, 2, 0x01, 0x03, 0x01, 0x02, 4, 0x02, 0x18, 6, 0x04, 0x0C]);
        let Ok(Pdu::Capabilities(caps)) = pdu else {
            panic!("expected Capabilities, got {pdu:?}");
        };
        assert_eq!(caps.elements, 2);
        assert_eq!(caps.algorithms.raw(), 0x0103);
        assert_eq!(caps.public_key_types.raw(), 0x01);
        assert_eq!(caps.oob_types.raw(), 0x02);
        assert_eq!(caps.output_size, 4);
        assert_eq!(caps.output_actions.raw(), 0x0218);
        assert_eq!(caps.input_size, 6);
        assert_eq!(caps.input_actions.raw(), 0x040C);
        assert!(caps.offers_oob_authentication());
    }

    #[test]
    fn strongest_user_value() {
        // Output: 4 alphanumeric, 36^4 = 1_679_616 values.
        // Input: 6 digits, 10^6 = 1_000_000 values.
        let caps = Capabilities::decode(&[1, 0, 2, 0, 0, 4, 0, 0x18, 6, 0, 0x04]);
        assert_eq!(
            caps.strongest_user_value().map(EntropyEstimate::values),
            Some(1_679_616)
        );
        // Input: 7 digits, 10^7 values, now the larger one.
        let caps = Capabilities::decode(&[1, 0, 2, 0, 0, 4, 0, 0x18, 7, 0, 0x04]);
        assert_eq!(
            caps.strongest_user_value().map(EntropyEstimate::values),
            Some(10_000_000)
        );
        // Static only, and a reserved size only.
        let caps = Capabilities::decode(&[1, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(caps.offers_oob_authentication());
        assert_eq!(caps.strongest_user_value(), None);
        let caps = Capabilities::decode(&[1, 0, 2, 0, 0, 9, 0, 0x10, 0, 0, 0]);
        assert_eq!(caps.strongest_user_value(), None);
    }

    #[test]
    fn start_estimate_follows_the_method() {
        // Action 3 means "numeric" for output and "alphanumeric" for input.
        let output = Start::decode(&[1, 0, 2, 3, 4]);
        let input = Start::decode(&[1, 0, 3, 3, 4]);
        assert_eq!(output.estimate().map(EntropyEstimate::values), Some(10_000));
        assert_eq!(
            input.estimate().map(EntropyEstimate::values),
            Some(1_679_616)
        );
        assert_eq!(Start::decode(&[1, 0, 1, 0, 0]).estimate(), None);
        assert_eq!(Start::decode(&[1, 0, 0, 0, 0]).estimate(), None);
        assert_eq!(Start::decode(&[1, 0, 4, 3, 4]).estimate(), None);
    }

    #[test]
    fn records_list() {
        assert_eq!(
            parse_pdu(&[0x0D, 0, 0, 0, 0x11, 0, 1]),
            Ok(Pdu::RecordsList {
                extensions: 0,
                count: 2,
                names_certificate: true
            })
        );
        assert_eq!(
            parse_pdu(&[0x0D, 0x80, 0, 0, 0x11, 1, 0]),
            Ok(Pdu::RecordsList {
                extensions: 0x8000,
                count: 2,
                names_certificate: false
            })
        );
        assert_eq!(
            parse_pdu(&[0x0D, 0, 0, 0]),
            Err(Error::InvalidLength {
                pdu_type: 0x0D,
                actual: 4
            })
        );
    }
}
