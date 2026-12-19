//! Function codes, categories and exception codes.
//!
//! Code points follow the Modbus Application Protocol Specification V1.1b3 §5.1 (public function
//! codes, user-defined ranges 65..=72 and 100..=110) and §7 (exception codes). Text is
//! paraphrased.

use core::fmt;

/// Bit set in the function code of an exception response.
pub const EXCEPTION_BIT: u8 = 0x80;

/// MEI type for "Read Device Identification" inside function code 43.
pub const MEI_READ_DEVICE_ID: u8 = 0x0E;

/// A Modbus function code (exception bit cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FunctionCode {
    /// 0x01 Read Coils.
    ReadCoils,
    /// 0x02 Read Discrete Inputs.
    ReadDiscreteInputs,
    /// 0x03 Read Holding Registers.
    ReadHoldingRegisters,
    /// 0x04 Read Input Registers.
    ReadInputRegisters,
    /// 0x05 Write Single Coil.
    WriteSingleCoil,
    /// 0x06 Write Single Register.
    WriteSingleRegister,
    /// 0x07 Read Exception Status (serial line only).
    ReadExceptionStatus,
    /// 0x08 Diagnostics (serial line only).
    Diagnostics,
    /// 0x0B Get Comm Event Counter (serial line only).
    GetCommEventCounter,
    /// 0x0C Get Comm Event Log (serial line only).
    GetCommEventLog,
    /// 0x0F Write Multiple Coils.
    WriteMultipleCoils,
    /// 0x10 Write Multiple Registers.
    WriteMultipleRegisters,
    /// 0x11 Report Server ID (serial line only).
    ReportServerId,
    /// 0x14 Read File Record.
    ReadFileRecord,
    /// 0x15 Write File Record.
    WriteFileRecord,
    /// 0x16 Mask Write Register.
    MaskWriteRegister,
    /// 0x17 Read/Write Multiple Registers.
    ReadWriteMultipleRegisters,
    /// 0x18 Read FIFO Queue.
    ReadFifoQueue,
    /// 0x2B Encapsulated Interface Transport (MEI 13 CANopen reference, MEI 14 device id).
    EncapsulatedInterface,
    /// User-defined function code (65..=72 or 100..=110).
    UserDefined(u8),
    /// Any other code (including 0, reserved codes and values >= 0x80).
    Unknown(u8),
}

impl FunctionCode {
    /// Map a raw function code (exception bit already cleared) to a [`FunctionCode`].
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0x01 => Self::ReadCoils,
            0x02 => Self::ReadDiscreteInputs,
            0x03 => Self::ReadHoldingRegisters,
            0x04 => Self::ReadInputRegisters,
            0x05 => Self::WriteSingleCoil,
            0x06 => Self::WriteSingleRegister,
            0x07 => Self::ReadExceptionStatus,
            0x08 => Self::Diagnostics,
            0x0B => Self::GetCommEventCounter,
            0x0C => Self::GetCommEventLog,
            0x0F => Self::WriteMultipleCoils,
            0x10 => Self::WriteMultipleRegisters,
            0x11 => Self::ReportServerId,
            0x14 => Self::ReadFileRecord,
            0x15 => Self::WriteFileRecord,
            0x16 => Self::MaskWriteRegister,
            0x17 => Self::ReadWriteMultipleRegisters,
            0x18 => Self::ReadFifoQueue,
            0x2B => Self::EncapsulatedInterface,
            65..=72 | 100..=110 => Self::UserDefined(code),
            other => Self::Unknown(other),
        }
    }

    /// The raw code point.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::ReadCoils => 0x01,
            Self::ReadDiscreteInputs => 0x02,
            Self::ReadHoldingRegisters => 0x03,
            Self::ReadInputRegisters => 0x04,
            Self::WriteSingleCoil => 0x05,
            Self::WriteSingleRegister => 0x06,
            Self::ReadExceptionStatus => 0x07,
            Self::Diagnostics => 0x08,
            Self::GetCommEventCounter => 0x0B,
            Self::GetCommEventLog => 0x0C,
            Self::WriteMultipleCoils => 0x0F,
            Self::WriteMultipleRegisters => 0x10,
            Self::ReportServerId => 0x11,
            Self::ReadFileRecord => 0x14,
            Self::WriteFileRecord => 0x15,
            Self::MaskWriteRegister => 0x16,
            Self::ReadWriteMultipleRegisters => 0x17,
            Self::ReadFifoQueue => 0x18,
            Self::EncapsulatedInterface => 0x2B,
            Self::UserDefined(c) | Self::Unknown(c) => c,
        }
    }

    /// Category of this code. For function code 43 the MEI type decides between
    /// [`FunctionCategory::Identification`] (MEI 14) and [`FunctionCategory::Encapsulated`].
    #[must_use]
    pub const fn category(self, mei_type: Option<u8>) -> FunctionCategory {
        match self {
            Self::ReadCoils
            | Self::ReadDiscreteInputs
            | Self::ReadHoldingRegisters
            | Self::ReadInputRegisters
            | Self::ReadFileRecord
            | Self::ReadFifoQueue => FunctionCategory::Read,
            Self::WriteSingleCoil
            | Self::WriteSingleRegister
            | Self::WriteMultipleCoils
            | Self::WriteMultipleRegisters
            | Self::WriteFileRecord
            | Self::MaskWriteRegister
            | Self::ReadWriteMultipleRegisters => FunctionCategory::Write,
            Self::ReadExceptionStatus
            | Self::Diagnostics
            | Self::GetCommEventCounter
            | Self::GetCommEventLog => FunctionCategory::Diagnostic,
            Self::ReportServerId => FunctionCategory::Identification,
            Self::EncapsulatedInterface => match mei_type {
                Some(MEI_READ_DEVICE_ID) => FunctionCategory::Identification,
                _ => FunctionCategory::Encapsulated,
            },
            Self::UserDefined(_) => FunctionCategory::UserDefined,
            Self::Unknown(_) => FunctionCategory::Unknown,
        }
    }
}

impl fmt::Display for FunctionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::ReadCoils => "read coils",
            Self::ReadDiscreteInputs => "read discrete inputs",
            Self::ReadHoldingRegisters => "read holding registers",
            Self::ReadInputRegisters => "read input registers",
            Self::WriteSingleCoil => "write single coil",
            Self::WriteSingleRegister => "write single register",
            Self::ReadExceptionStatus => "read exception status",
            Self::Diagnostics => "diagnostics",
            Self::GetCommEventCounter => "get comm event counter",
            Self::GetCommEventLog => "get comm event log",
            Self::WriteMultipleCoils => "write multiple coils",
            Self::WriteMultipleRegisters => "write multiple registers",
            Self::ReportServerId => "report server id",
            Self::ReadFileRecord => "read file record",
            Self::WriteFileRecord => "write file record",
            Self::MaskWriteRegister => "mask write register",
            Self::ReadWriteMultipleRegisters => "read/write multiple registers",
            Self::ReadFifoQueue => "read fifo queue",
            Self::EncapsulatedInterface => "encapsulated interface transport",
            Self::UserDefined(c) => return write!(f, "user-defined function {c}"),
            Self::Unknown(c) => return write!(f, "unknown function {c}"),
        };
        f.write_str(name)
    }
}

/// Coarse classification used by the read-only policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FunctionCategory {
    /// Reads process data only.
    Read,
    /// Changes outputs, registers or files (includes read/write multiple and mask write).
    Write,
    /// Serial-line diagnostics and event counters (some sub-functions change device state).
    Diagnostic,
    /// Device identification (FC 17, FC 43 / MEI 14).
    Identification,
    /// FC 43 with an MEI type other than 14 (for example CANopen general reference).
    Encapsulated,
    /// User-defined function code range.
    UserDefined,
    /// Not a public or user-defined code in V1.1b3.
    Unknown,
}

/// Exception code carried in an exception response (§7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExceptionCode {
    /// 0x01 Illegal Function.
    IllegalFunction,
    /// 0x02 Illegal Data Address.
    IllegalDataAddress,
    /// 0x03 Illegal Data Value.
    IllegalDataValue,
    /// 0x04 Server Device Failure.
    ServerDeviceFailure,
    /// 0x05 Acknowledge (long-running request accepted).
    Acknowledge,
    /// 0x06 Server Device Busy.
    ServerDeviceBusy,
    /// 0x08 Memory Parity Error.
    MemoryParityError,
    /// 0x0A Gateway Path Unavailable.
    GatewayPathUnavailable,
    /// 0x0B Gateway Target Device Failed To Respond.
    GatewayTargetFailedToRespond,
    /// Any other exception code.
    Unknown(u8),
}

impl ExceptionCode {
    /// Map a raw exception code.
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0x01 => Self::IllegalFunction,
            0x02 => Self::IllegalDataAddress,
            0x03 => Self::IllegalDataValue,
            0x04 => Self::ServerDeviceFailure,
            0x05 => Self::Acknowledge,
            0x06 => Self::ServerDeviceBusy,
            0x08 => Self::MemoryParityError,
            0x0A => Self::GatewayPathUnavailable,
            0x0B => Self::GatewayTargetFailedToRespond,
            other => Self::Unknown(other),
        }
    }

    /// The raw code point.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::IllegalFunction => 0x01,
            Self::IllegalDataAddress => 0x02,
            Self::IllegalDataValue => 0x03,
            Self::ServerDeviceFailure => 0x04,
            Self::Acknowledge => 0x05,
            Self::ServerDeviceBusy => 0x06,
            Self::MemoryParityError => 0x08,
            Self::GatewayPathUnavailable => 0x0A,
            Self::GatewayTargetFailedToRespond => 0x0B,
            Self::Unknown(c) => c,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_code_round_trips_for_all_values() {
        for raw in 0u8..=255 {
            assert_eq!(FunctionCode::from_u8(raw).code(), raw);
        }
    }

    #[test]
    fn user_defined_ranges_are_exact() {
        assert_eq!(FunctionCode::from_u8(64), FunctionCode::Unknown(64));
        assert_eq!(FunctionCode::from_u8(65), FunctionCode::UserDefined(65));
        assert_eq!(FunctionCode::from_u8(72), FunctionCode::UserDefined(72));
        assert_eq!(FunctionCode::from_u8(73), FunctionCode::Unknown(73));
        assert_eq!(FunctionCode::from_u8(99), FunctionCode::Unknown(99));
        assert_eq!(FunctionCode::from_u8(100), FunctionCode::UserDefined(100));
        assert_eq!(FunctionCode::from_u8(110), FunctionCode::UserDefined(110));
        assert_eq!(FunctionCode::from_u8(111), FunctionCode::Unknown(111));
    }

    #[test]
    fn zero_is_unknown() {
        assert_eq!(FunctionCode::from_u8(0), FunctionCode::Unknown(0));
    }

    #[test]
    fn categories() {
        assert_eq!(FunctionCode::ReadCoils.category(None), FunctionCategory::Read);
        assert_eq!(FunctionCode::WriteSingleCoil.category(None), FunctionCategory::Write);
        assert_eq!(
            FunctionCode::ReadWriteMultipleRegisters.category(None),
            FunctionCategory::Write
        );
        assert_eq!(FunctionCode::Diagnostics.category(None), FunctionCategory::Diagnostic);
        assert_eq!(
            FunctionCode::EncapsulatedInterface.category(Some(0x0E)),
            FunctionCategory::Identification
        );
        assert_eq!(
            FunctionCode::EncapsulatedInterface.category(Some(0x0D)),
            FunctionCategory::Encapsulated
        );
        assert_eq!(
            FunctionCode::EncapsulatedInterface.category(None),
            FunctionCategory::Encapsulated
        );
        assert_eq!(FunctionCode::UserDefined(65).category(None), FunctionCategory::UserDefined);
        assert_eq!(FunctionCode::Unknown(9).category(None), FunctionCategory::Unknown);
    }

    #[test]
    fn exception_code_round_trips_for_all_values() {
        for raw in 0u8..=255 {
            assert_eq!(ExceptionCode::from_u8(raw).code(), raw);
        }
        assert_eq!(ExceptionCode::from_u8(0x07), ExceptionCode::Unknown(0x07));
        assert_eq!(ExceptionCode::from_u8(0x0B), ExceptionCode::GatewayTargetFailedToRespond);
    }
}
