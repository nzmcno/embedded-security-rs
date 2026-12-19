//! Request and response field validation (Application Protocol V1.1b3 §6, paraphrased).
//!
//! Ranges enforced for requests:
//!
//! | FC | Field | Range |
//! |---|---|---|
//! | 1, 2 | quantity of coils / inputs | 1..=2000 (0x07D0) |
//! | 3, 4 | quantity of registers | 1..=125 (0x007D) |
//! | 5 | output value | 0x0000 or 0xFF00 |
//! | 15 | quantity of outputs | 1..=1968 (0x07B0), byte count = ceil(qty / 8) |
//! | 16 | quantity of registers | 1..=123 (0x007B), byte count = 2 × qty |
//! | 23 | read quantity / write quantity | 1..=125 / 1..=121 (0x0079), byte count = 2 × write qty |
//! | 43 / MEI 14 | read device id code | 1..=4 |
//!
//! For every addressed range, `start + quantity` must not exceed 0x10000.

use core::fmt;

use crate::function::{FunctionCode, MEI_READ_DEVICE_ID};
use crate::pdu::Pdu;

/// Maximum quantity for FC 1 and 2.
pub const MAX_READ_BITS: u16 = 2000;
/// Maximum quantity for FC 3, 4 and the read part of FC 23.
pub const MAX_READ_REGISTERS: u16 = 125;
/// Maximum quantity for FC 15.
pub const MAX_WRITE_COILS: u16 = 1968;
/// Maximum quantity for FC 16.
pub const MAX_WRITE_REGISTERS: u16 = 123;
/// Maximum write quantity for FC 23.
pub const MAX_RW_WRITE_REGISTERS: u16 = 121;

/// Diagnostics (FC 8) sub-functions that change device state or configuration, in ascending
/// order.
///
/// The classification follows the sub-function table in Application Protocol V1.1b3 §6.8.1
/// (paraphrased):
///
/// | Sub-function | Name | Effect | In this list |
/// |---|---|---|---|
/// | 0x0000 | Return Query Data | loopback only | no |
/// | 0x0001 | Restart Communications Option | restarts the serial port, clears event counters (and optionally the event log), leaves Listen Only Mode | **yes** |
/// | 0x0002 | Return Diagnostic Register | read | no |
/// | 0x0003 | Change ASCII Input Delimiter | replaces the end-of-message delimiter for future messages (configuration change) | **yes** |
/// | 0x0004 | Force Listen Only Mode | server stops responding until restarted | **yes** |
/// | 0x0005..=0x0009 | reserved | — | no |
/// | 0x000A | Clear Counters and Diagnostic Register | clears all counters and the diagnostic register | **yes** |
/// | 0x000B..=0x0012 | Return … Count (bus message, bus communication error, bus exception error, server message, server no response, server NAK, server busy, bus character overrun) | read | no |
/// | 0x0013 | reserved | — | no |
/// | 0x0014 | Clear Overrun Counter and Flag | clears the overrun counter and error flag | **yes** |
/// | 0x0015..=0xFFFF | reserved | — | no |
///
/// Reserved sub-functions are not flagged here: they have no defined effect. FC 8 as a whole is
/// still reported by the function policy (category `Diagnostic`) unless the caller permits it.
pub const STATE_CHANGING_DIAGNOSTICS: [u16; 5] = [0x0001, 0x0003, 0x0004, 0x000A, 0x0014];

/// A field-level problem inside a well-framed PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FieldIssue {
    /// PDU data length does not fit the function's layout.
    UnexpectedLength {
        /// Observed data length after the function code (saturating).
        actual: u16,
    },
    /// Quantity outside the allowed range `1..=max`.
    QuantityOutOfRange {
        /// Observed quantity.
        quantity: u16,
        /// Maximum allowed for this function.
        max: u16,
    },
    /// `start + quantity` exceeds the 16-bit address space.
    AddressOverflow {
        /// Starting address.
        start: u16,
        /// Quantity.
        quantity: u16,
    },
    /// Byte count field disagrees with the quantity or the remaining length.
    ByteCountMismatch {
        /// Byte count carried in the frame.
        declared: u16,
        /// Byte count implied by quantity or frame length.
        expected: u16,
    },
    /// Register response with an odd byte count.
    OddRegisterByteCount {
        /// Byte count carried in the frame.
        declared: u8,
    },
    /// Write Single Coil value other than 0x0000 / 0xFF00.
    InvalidCoilValue {
        /// Observed value.
        value: u16,
    },
    /// Read Device Identification code outside 1..=4.
    InvalidReadDeviceIdCode {
        /// Observed code.
        code: u8,
    },
    /// Echo response differs from the request it answers.
    EchoMismatch,
}

impl fmt::Display for FieldIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedLength { actual } => write!(f, "unexpected data length {actual}"),
            Self::QuantityOutOfRange { quantity, max } => {
                write!(f, "quantity {quantity} outside 1..={max}")
            }
            Self::AddressOverflow { start, quantity } => {
                write!(f, "start {start} + quantity {quantity} exceeds address space")
            }
            Self::ByteCountMismatch { declared, expected } => {
                write!(f, "byte count {declared}, expected {expected}")
            }
            Self::OddRegisterByteCount { declared } => {
                write!(f, "odd register byte count {declared}")
            }
            Self::InvalidCoilValue { value } => write!(f, "invalid coil value {value:#06x}"),
            Self::InvalidReadDeviceIdCode { code } => {
                write!(f, "invalid read device id code {code}")
            }
            Self::EchoMismatch => f.write_str("response echo differs from request"),
        }
    }
}

// `FieldIssue` is the error type of `validate_request` / `validate_response`.
impl core::error::Error for FieldIssue {}

/// What a response to a validated request must look like (kept by the pairing table).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedResponse {
    /// First data byte is a byte count equal to this value.
    ByteCount(u8),
    /// First four data bytes echo the request's first four data bytes.
    Echo([u8; 4]),
    /// No request-dependent check.
    Unchecked,
}

// Manual Debug: the echo may hold a register value written by the request.
impl fmt::Debug for ExpectedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ByteCount(n) => f.debug_tuple("ByteCount").field(n).finish(),
            Self::Echo(_) => f.write_str("Echo(..)"),
            Self::Unchecked => f.write_str("Unchecked"),
        }
    }
}

fn len_issue(data: &[u8]) -> FieldIssue {
    FieldIssue::UnexpectedLength {
        actual: crate::error::saturate_len(data.len()),
    }
}

/// Read a big-endian u16 at a fixed offset of a slice that has already been length-checked.
/// Returns 0 if the slice is too short (never reached after the checks below).
fn be16(data: &[u8], at: usize) -> u16 {
    match (data.get(at), data.get(at + 1)) {
        (Some(&hi), Some(&lo)) => u16::from_be_bytes([hi, lo]),
        _ => 0,
    }
}

fn check_quantity(quantity: u16, max: u16) -> Result<(), FieldIssue> {
    if quantity == 0 || quantity > max {
        Err(FieldIssue::QuantityOutOfRange { quantity, max })
    } else {
        Ok(())
    }
}

fn check_span(start: u16, quantity: u16) -> Result<(), FieldIssue> {
    if u32::from(start) + u32::from(quantity) > 0x1_0000 {
        Err(FieldIssue::AddressOverflow { start, quantity })
    } else {
        Ok(())
    }
}

fn exact_len(data: &[u8], n: usize) -> Result<(), FieldIssue> {
    if data.len() == n {
        Ok(())
    } else {
        Err(len_issue(data))
    }
}

/// Echo of the first four data bytes (caller has checked `data.len() >= 4`).
fn echo4(data: &[u8]) -> ExpectedResponse {
    match data.first_chunk::<4>() {
        Some(head) => ExpectedResponse::Echo(*head),
        None => ExpectedResponse::Unchecked,
    }
}

/// Validate "start, quantity" read requests (FC 1-4) and return the expected byte count.
fn read_request(data: &[u8], max: u16, registers: bool) -> Result<ExpectedResponse, FieldIssue> {
    exact_len(data, 4)?;
    let start = be16(data, 0);
    let quantity = be16(data, 2);
    check_quantity(quantity, max)?;
    check_span(start, quantity)?;
    let bytes = if registers {
        quantity * 2 // <= 250
    } else {
        quantity.div_ceil(8) // <= 250
    };
    Ok(ExpectedResponse::ByteCount(u8::try_from(bytes).unwrap_or(u8::MAX)))
}

/// Validate a write-multiple request (FC 15 / 16) with layout start, qty, byte count, values.
fn write_multiple_request(
    data: &[u8],
    max: u16,
    registers: bool,
) -> Result<ExpectedResponse, FieldIssue> {
    let Some((&[s0, s1, q0, q1, byte_count], values)) = data.split_first_chunk::<5>() else {
        return Err(len_issue(data));
    };
    let start = u16::from_be_bytes([s0, s1]);
    let quantity = u16::from_be_bytes([q0, q1]);
    check_quantity(quantity, max)?;
    check_span(start, quantity)?;
    let expected = if registers {
        quantity * 2
    } else {
        quantity.div_ceil(8)
    };
    if u16::from(byte_count) != expected {
        return Err(FieldIssue::ByteCountMismatch {
            declared: u16::from(byte_count),
            expected,
        });
    }
    if values.len() != usize::from(byte_count) {
        return Err(len_issue(data));
    }
    Ok(echo4(data))
}

fn read_write_multiple_request(data: &[u8]) -> Result<ExpectedResponse, FieldIssue> {
    let Some((head, values)) = data.split_first_chunk::<9>() else {
        return Err(len_issue(data));
    };
    let read_start = u16::from_be_bytes([head[0], head[1]]);
    let read_qty = u16::from_be_bytes([head[2], head[3]]);
    let write_start = u16::from_be_bytes([head[4], head[5]]);
    let write_qty = u16::from_be_bytes([head[6], head[7]]);
    let byte_count = head[8];
    check_quantity(read_qty, MAX_READ_REGISTERS)?;
    check_span(read_start, read_qty)?;
    check_quantity(write_qty, MAX_RW_WRITE_REGISTERS)?;
    check_span(write_start, write_qty)?;
    let expected = write_qty * 2; // <= 242
    if u16::from(byte_count) != expected {
        return Err(FieldIssue::ByteCountMismatch {
            declared: u16::from(byte_count),
            expected,
        });
    }
    if values.len() != usize::from(byte_count) {
        return Err(len_issue(data));
    }
    let read_bytes = read_qty * 2; // <= 250
    Ok(ExpectedResponse::ByteCount(
        u8::try_from(read_bytes).unwrap_or(u8::MAX),
    ))
}

/// Byte-count-prefixed layout: first byte counts the remaining bytes.
fn byte_count_prefixed(data: &[u8]) -> Result<(), FieldIssue> {
    let Some((&byte_count, rest)) = data.split_first() else {
        return Err(len_issue(data));
    };
    if usize::from(byte_count) != rest.len() {
        return Err(FieldIssue::ByteCountMismatch {
            declared: u16::from(byte_count),
            expected: crate::error::saturate_len(rest.len()),
        });
    }
    Ok(())
}

/// Validate a request PDU and derive the shape of its response.
pub(crate) fn check_request(pdu: &Pdu<'_>) -> Result<ExpectedResponse, FieldIssue> {
    let data = pdu.data();
    match pdu.function() {
        FunctionCode::ReadCoils | FunctionCode::ReadDiscreteInputs => {
            read_request(data, MAX_READ_BITS, false)
        }
        FunctionCode::ReadHoldingRegisters | FunctionCode::ReadInputRegisters => {
            read_request(data, MAX_READ_REGISTERS, true)
        }
        FunctionCode::WriteSingleCoil => {
            exact_len(data, 4)?;
            let value = be16(data, 2);
            if value != 0x0000 && value != 0xFF00 {
                return Err(FieldIssue::InvalidCoilValue { value });
            }
            Ok(echo4(data))
        }
        FunctionCode::WriteSingleRegister => {
            exact_len(data, 4)?;
            Ok(echo4(data))
        }
        FunctionCode::ReadExceptionStatus
        | FunctionCode::GetCommEventCounter
        | FunctionCode::GetCommEventLog
        | FunctionCode::ReportServerId => {
            exact_len(data, 0)?;
            Ok(ExpectedResponse::Unchecked)
        }
        FunctionCode::Diagnostics => {
            if data.len() < 2 {
                return Err(len_issue(data));
            }
            Ok(ExpectedResponse::Unchecked)
        }
        FunctionCode::WriteMultipleCoils => write_multiple_request(data, MAX_WRITE_COILS, false),
        FunctionCode::WriteMultipleRegisters => {
            write_multiple_request(data, MAX_WRITE_REGISTERS, true)
        }
        FunctionCode::ReadFileRecord | FunctionCode::WriteFileRecord => {
            byte_count_prefixed(data)?;
            Ok(ExpectedResponse::Unchecked)
        }
        FunctionCode::MaskWriteRegister => {
            exact_len(data, 6)?;
            Ok(echo4(data))
        }
        FunctionCode::ReadWriteMultipleRegisters => read_write_multiple_request(data),
        FunctionCode::ReadFifoQueue => {
            exact_len(data, 2)?;
            Ok(ExpectedResponse::Unchecked)
        }
        FunctionCode::EncapsulatedInterface => {
            let Some((&mei, rest)) = data.split_first() else {
                return Err(len_issue(data));
            };
            if mei == MEI_READ_DEVICE_ID {
                let [code, _object_id] = rest else {
                    return Err(len_issue(data));
                };
                if !(1..=4).contains(code) {
                    return Err(FieldIssue::InvalidReadDeviceIdCode { code: *code });
                }
            }
            Ok(ExpectedResponse::Unchecked)
        }
        FunctionCode::UserDefined(_) | FunctionCode::Unknown(_) => Ok(ExpectedResponse::Unchecked),
    }
}

/// Validate a response PDU structurally and, when known, against the expected shape.
pub(crate) fn check_response(
    pdu: &Pdu<'_>,
    expected: ExpectedResponse,
) -> Result<(), FieldIssue> {
    let data = pdu.data();
    if pdu.is_exception() {
        return exact_len(data, 1);
    }
    match pdu.function() {
        FunctionCode::ReadCoils
        | FunctionCode::ReadDiscreteInputs
        | FunctionCode::ReadHoldingRegisters
        | FunctionCode::ReadInputRegisters
        | FunctionCode::ReadWriteMultipleRegisters => {
            byte_count_prefixed(data)?;
            let declared = data.first().copied().unwrap_or(0);
            let registers = !matches!(
                pdu.function(),
                FunctionCode::ReadCoils | FunctionCode::ReadDiscreteInputs
            );
            if registers && declared % 2 != 0 {
                return Err(FieldIssue::OddRegisterByteCount { declared });
            }
            if let ExpectedResponse::ByteCount(want) = expected {
                if declared != want {
                    return Err(FieldIssue::ByteCountMismatch {
                        declared: u16::from(declared),
                        expected: u16::from(want),
                    });
                }
            }
            Ok(())
        }
        FunctionCode::WriteSingleCoil
        | FunctionCode::WriteSingleRegister
        | FunctionCode::WriteMultipleCoils
        | FunctionCode::WriteMultipleRegisters => {
            exact_len(data, 4)?;
            check_echo(data, expected)
        }
        FunctionCode::MaskWriteRegister => {
            exact_len(data, 6)?;
            check_echo(data, expected)
        }
        FunctionCode::ReadExceptionStatus => exact_len(data, 1),
        FunctionCode::GetCommEventCounter => exact_len(data, 4),
        FunctionCode::Diagnostics => {
            if data.len() < 2 {
                Err(len_issue(data))
            } else {
                Ok(())
            }
        }
        FunctionCode::GetCommEventLog
        | FunctionCode::ReportServerId
        | FunctionCode::ReadFileRecord
        | FunctionCode::WriteFileRecord => byte_count_prefixed(data),
        FunctionCode::ReadFifoQueue => {
            // Byte count is a 16-bit field counting the bytes that follow it.
            let Some((&[hi, lo], rest)) = data.split_first_chunk::<2>() else {
                return Err(len_issue(data));
            };
            let declared = u16::from_be_bytes([hi, lo]);
            if usize::from(declared) != rest.len() {
                return Err(FieldIssue::ByteCountMismatch {
                    declared,
                    expected: crate::error::saturate_len(rest.len()),
                });
            }
            Ok(())
        }
        FunctionCode::EncapsulatedInterface => {
            if data.is_empty() {
                Err(len_issue(data))
            } else {
                Ok(())
            }
        }
        FunctionCode::UserDefined(_) | FunctionCode::Unknown(_) => Ok(()),
    }
}

fn check_echo(data: &[u8], expected: ExpectedResponse) -> Result<(), FieldIssue> {
    match (expected, data.first_chunk::<4>()) {
        (ExpectedResponse::Echo(want), Some(got)) if want != *got => Err(FieldIssue::EchoMismatch),
        _ => Ok(()),
    }
}

/// Validate the fields of a request PDU (without any pairing context).
///
/// # Errors
/// Returns the first [`FieldIssue`] found. Unknown and user-defined functions are accepted.
pub fn validate_request(pdu: &Pdu<'_>) -> Result<(), FieldIssue> {
    check_request(pdu).map(|_| ())
}

/// Validate the structure of a response PDU (without any pairing context). Exception
/// responses must carry exactly one exception code byte.
///
/// # Errors
/// Returns the first [`FieldIssue`] found. Unknown and user-defined functions are accepted.
pub fn validate_response(pdu: &Pdu<'_>) -> Result<(), FieldIssue> {
    check_response(pdu, ExpectedResponse::Unchecked)
}

/// Diagnostics sub-function of a FC 8 request, if present.
#[must_use]
pub fn diagnostics_sub_function(pdu: &Pdu<'_>) -> Option<u16> {
    if pdu.function() != FunctionCode::Diagnostics {
        return None;
    }
    let (&[hi, lo], _) = pdu.data().split_first_chunk::<2>()?;
    Some(u16::from_be_bytes([hi, lo]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(bytes: &[u8]) -> Result<(), FieldIssue> {
        validate_request(&Pdu::parse(bytes).unwrap())
    }

    fn resp(bytes: &[u8]) -> Result<(), FieldIssue> {
        validate_response(&Pdu::parse(bytes).unwrap())
    }

    #[test]
    fn read_coils_quantity_boundaries() {
        // FC1, start 0, qty 0 / 1 / 2000 / 2001 (0x07D0 = 2000, 0x07D1 = 2001)
        assert_eq!(
            req(&[0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(FieldIssue::QuantityOutOfRange { quantity: 0, max: 2000 })
        );
        assert_eq!(req(&[0x01, 0x00, 0x00, 0x00, 0x01]), Ok(()));
        assert_eq!(req(&[0x01, 0x00, 0x00, 0x07, 0xD0]), Ok(()));
        assert_eq!(
            req(&[0x01, 0x00, 0x00, 0x07, 0xD1]),
            Err(FieldIssue::QuantityOutOfRange { quantity: 2001, max: 2000 })
        );
    }

    #[test]
    fn read_registers_quantity_boundaries() {
        // FC3 qty 125 (0x7D) ok, 126 (0x7E) rejected.
        assert_eq!(req(&[0x03, 0x00, 0x00, 0x00, 0x7D]), Ok(()));
        assert_eq!(
            req(&[0x04, 0x00, 0x00, 0x00, 0x7E]),
            Err(FieldIssue::QuantityOutOfRange { quantity: 126, max: 125 })
        );
    }

    #[test]
    fn address_overflow() {
        // start 0xFFFF + qty 1 = 0x10000: allowed (last address).
        assert_eq!(req(&[0x03, 0xFF, 0xFF, 0x00, 0x01]), Ok(()));
        // start 0xFFFF + qty 2 = 0x10001: overflow.
        assert_eq!(
            req(&[0x03, 0xFF, 0xFF, 0x00, 0x02]),
            Err(FieldIssue::AddressOverflow { start: 0xFFFF, quantity: 2 })
        );
    }

    #[test]
    fn read_request_wrong_length() {
        assert_eq!(
            req(&[0x03, 0x00, 0x00, 0x00]),
            Err(FieldIssue::UnexpectedLength { actual: 3 })
        );
        assert_eq!(
            req(&[0x03, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Err(FieldIssue::UnexpectedLength { actual: 5 })
        );
    }

    #[test]
    fn write_single_coil_values() {
        assert_eq!(req(&[0x05, 0x00, 0xAC, 0xFF, 0x00]), Ok(()));
        assert_eq!(req(&[0x05, 0x00, 0xAC, 0x00, 0x00]), Ok(()));
        assert_eq!(
            req(&[0x05, 0x00, 0xAC, 0x00, 0x01]),
            Err(FieldIssue::InvalidCoilValue { value: 0x0001 })
        );
    }

    #[test]
    fn write_multiple_coils_byte_count() {
        // FC15 start 0x0013 qty 10 (0x000A): ceil(10/8) = 2 bytes, values CD 01.
        assert_eq!(
            req(&[0x0F, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD, 0x01]),
            Ok(())
        );
        // Declared byte count 1 instead of 2.
        assert_eq!(
            req(&[0x0F, 0x00, 0x13, 0x00, 0x0A, 0x01, 0xCD]),
            Err(FieldIssue::ByteCountMismatch { declared: 1, expected: 2 })
        );
        // Byte count right but one value byte missing.
        assert_eq!(
            req(&[0x0F, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD]),
            Err(FieldIssue::UnexpectedLength { actual: 6 })
        );
        // qty 1969 (0x07B1) above the 1968 limit.
        assert_eq!(
            req(&[0x0F, 0x00, 0x00, 0x07, 0xB1, 0xF7]),
            Err(FieldIssue::QuantityOutOfRange { quantity: 1969, max: 1968 })
        );
    }

    #[test]
    fn write_multiple_registers_boundaries() {
        // FC16 start 1 qty 2, byte count 4, values 00 0A 01 02.
        assert_eq!(
            req(&[0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02]),
            Ok(())
        );
        // qty 124 (0x7C) > 123 is rejected before the byte count is looked at.
        assert_eq!(
            req(&[0x10, 0x00, 0x00, 0x00, 0x7C, 0xF8]),
            Err(FieldIssue::QuantityOutOfRange { quantity: 124, max: 123 })
        );
        // qty 2 with byte count 3.
        assert_eq!(
            req(&[0x10, 0x00, 0x01, 0x00, 0x02, 0x03, 0x00, 0x0A, 0x01]),
            Err(FieldIssue::ByteCountMismatch { declared: 3, expected: 4 })
        );
        // Too short for the fixed header.
        assert_eq!(
            req(&[0x10, 0x00, 0x01, 0x00, 0x02]),
            Err(FieldIssue::UnexpectedLength { actual: 4 })
        );
    }

    #[test]
    fn read_write_multiple() {
        // FC23 read start 3 qty 6, write start 0x0E qty 3, byte count 6, values.
        let ok = [
            0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00, 0x03, 0x06, 0x00, 0xFF, 0x00,
            0xFF, 0x00, 0xFF,
        ];
        assert_eq!(req(&ok), Ok(()));
        // write qty 122 (0x7A) > 121.
        let bad = [
            0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00, 0x7A, 0xF4,
        ];
        assert_eq!(
            req(&bad),
            Err(FieldIssue::QuantityOutOfRange { quantity: 122, max: 121 })
        );
    }

    #[test]
    fn device_identification() {
        assert_eq!(req(&[0x2B, 0x0E, 0x01, 0x00]), Ok(()));
        assert_eq!(req(&[0x2B, 0x0E, 0x04, 0x00]), Ok(()));
        assert_eq!(
            req(&[0x2B, 0x0E, 0x05, 0x00]),
            Err(FieldIssue::InvalidReadDeviceIdCode { code: 5 })
        );
        assert_eq!(
            req(&[0x2B, 0x0E, 0x01]),
            Err(FieldIssue::UnexpectedLength { actual: 2 })
        );
        assert_eq!(req(&[0x2B]), Err(FieldIssue::UnexpectedLength { actual: 0 }));
        // MEI 13 (CANopen general reference) is not inspected further.
        assert_eq!(req(&[0x2B, 0x0D, 0x00]), Ok(()));
    }

    #[test]
    fn unknown_and_user_defined_accepted() {
        assert_eq!(req(&[0x41, 0x01, 0x02]), Ok(()));
        assert_eq!(req(&[0x09]), Ok(()));
    }

    #[test]
    fn fixed_empty_requests() {
        assert_eq!(req(&[0x07]), Ok(()));
        assert_eq!(req(&[0x11]), Ok(()));
        assert_eq!(req(&[0x11, 0x00]), Err(FieldIssue::UnexpectedLength { actual: 1 }));
    }

    #[test]
    fn read_response_byte_count() {
        // FC3 response, byte count 6, three registers.
        assert_eq!(resp(&[0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64]), Ok(()));
        // Declared 6, only 5 data bytes follow.
        assert_eq!(
            resp(&[0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00]),
            Err(FieldIssue::ByteCountMismatch { declared: 6, expected: 5 })
        );
        // Odd register byte count (consistent with length, but odd).
        assert_eq!(
            resp(&[0x03, 0x01, 0x02]),
            Err(FieldIssue::OddRegisterByteCount { declared: 1 })
        );
        // Coils may have any byte count.
        assert_eq!(resp(&[0x01, 0x01, 0x05]), Ok(()));
        assert_eq!(resp(&[0x01]), Err(FieldIssue::UnexpectedLength { actual: 0 }));
    }

    #[test]
    fn exception_response_length() {
        assert_eq!(resp(&[0x83, 0x02]), Ok(()));
        assert_eq!(resp(&[0x83]), Err(FieldIssue::UnexpectedLength { actual: 0 }));
        assert_eq!(resp(&[0x83, 0x02, 0x00]), Err(FieldIssue::UnexpectedLength { actual: 2 }));
    }

    #[test]
    fn expected_byte_count_checked() {
        // Request FC3 qty 3 expects 6 bytes; response carries 4.
        let request = Pdu::parse(&[0x03, 0x00, 0x6B, 0x00, 0x03]).unwrap();
        let expected = check_request(&request).unwrap();
        assert_eq!(expected, ExpectedResponse::ByteCount(6));
        let response = Pdu::parse(&[0x03, 0x04, 0x00, 0x01, 0x00, 0x02]).unwrap();
        assert_eq!(
            check_response(&response, expected),
            Err(FieldIssue::ByteCountMismatch { declared: 4, expected: 6 })
        );
    }

    #[test]
    fn coil_byte_count_rounds_up() {
        // 2000 coils -> 250 bytes; 9 coils -> 2 bytes.
        let r = Pdu::parse(&[0x01, 0x00, 0x00, 0x07, 0xD0]).unwrap();
        assert_eq!(check_request(&r), Ok(ExpectedResponse::ByteCount(250)));
        let r = Pdu::parse(&[0x02, 0x00, 0x00, 0x00, 0x09]).unwrap();
        assert_eq!(check_request(&r), Ok(ExpectedResponse::ByteCount(2)));
    }

    #[test]
    fn echo_checked() {
        let request = Pdu::parse(&[0x06, 0x00, 0x01, 0x00, 0x03]).unwrap();
        let expected = check_request(&request).unwrap();
        let same = Pdu::parse(&[0x06, 0x00, 0x01, 0x00, 0x03]).unwrap();
        assert_eq!(check_response(&same, expected), Ok(()));
        let other = Pdu::parse(&[0x06, 0x00, 0x01, 0x00, 0x04]).unwrap();
        assert_eq!(check_response(&other, expected), Err(FieldIssue::EchoMismatch));
    }

    #[test]
    fn fifo_response_byte_count() {
        // Byte count 6 (0x0006) followed by FIFO count 2 and two registers.
        assert_eq!(
            resp(&[0x18, 0x00, 0x06, 0x00, 0x02, 0x01, 0xB8, 0x12, 0x84]),
            Ok(())
        );
        assert_eq!(
            resp(&[0x18, 0x00, 0x07, 0x00, 0x02, 0x01, 0xB8, 0x12, 0x84]),
            Err(FieldIssue::ByteCountMismatch { declared: 7, expected: 6 })
        );
    }

    #[test]
    fn diagnostics_sub_function_extraction() {
        let p = Pdu::parse(&[0x08, 0x00, 0x04, 0x00, 0x00]).unwrap();
        assert_eq!(diagnostics_sub_function(&p), Some(0x0004));
        let p = Pdu::parse(&[0x08, 0x00]).unwrap();
        assert_eq!(diagnostics_sub_function(&p), None);
        let p = Pdu::parse(&[0x03, 0x00, 0x04]).unwrap();
        assert_eq!(diagnostics_sub_function(&p), None);
    }

    #[test]
    fn state_changing_diagnostics_match_spec_table() {
        // Application Protocol V1.1b3 §6.8.1: restart (0x01), change ASCII delimiter (0x03),
        // force listen only (0x04), clear counters (0x0A), clear overrun (0x14).
        assert_eq!(STATE_CHANGING_DIAGNOSTICS, [0x0001, 0x0003, 0x0004, 0x000A, 0x0014]);
        // Ascending and free of duplicates.
        assert!(STATE_CHANGING_DIAGNOSTICS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn read_only_and_reserved_diagnostics_not_listed() {
        // Return Query Data, Return Diagnostic Register, every "Return ... Count" (0x0B..=0x12).
        let read_only = [0x0000u16, 0x0002];
        for sub in read_only.iter().copied().chain(0x000Bu16..=0x0012) {
            assert!(!STATE_CHANGING_DIAGNOSTICS.contains(&sub), "{sub:#06x}");
        }
        // Reserved: 0x05..=0x09, 0x13, 0x15..=0xFFFF (sampled at the boundaries).
        for sub in (0x0005u16..=0x0009).chain([0x0013, 0x0015, 0xFFFF]) {
            assert!(!STATE_CHANGING_DIAGNOSTICS.contains(&sub), "{sub:#06x}");
        }
    }

    #[test]
    fn change_ascii_delimiter_sub_function_extracted() {
        // FC8, sub-function 00 03, data CHAR 00 with CHAR = ':' (0x3A).
        let p = Pdu::parse(&[0x08, 0x00, 0x03, 0x3A, 0x00]).unwrap();
        let sub = diagnostics_sub_function(&p);
        assert_eq!(sub, Some(0x0003));
        assert!(sub.is_some_and(|s| STATE_CHANGING_DIAGNOSTICS.contains(&s)));
    }
}
