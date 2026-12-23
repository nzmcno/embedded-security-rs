//! Link layer header.

use crate::address::MeterAddress;
use crate::framing::Cursor;
use crate::Error;

/// Who sent a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Direction {
    /// A meter or its adapter.
    FromMeter,
    /// A gateway or a service device.
    ToMeter,
    /// Cannot be told from the frame, or the frame contradicts itself.
    Unknown,
}

/// Message type from the C field (OMS Vol. 2 issue 5.0.1 §5.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MessageType {
    /// SND-NR: the meter sends data by itself.
    SendNoReply,
    /// SND-IR: the meter asks to be installed.
    InstallationRequest,
    /// ACC-NR: the meter offers access, without data.
    AccessNoReply,
    /// ACC-DMD: the meter demands access.
    AccessDemand,
    /// RSP-UD: the meter answers with data.
    Response,
    /// ACK, from either side.
    Acknowledge,
    /// NACK.
    NegativeAcknowledge,
    /// SND-NKE: link reset.
    LinkReset,
    /// SND-UD or SND-UD2: a command to the meter.
    Command,
    /// REQ-UD1: request for alarms.
    AlarmRequest,
    /// REQ-UD2: request for data.
    DataRequest,
    /// CNF-IR: installation confirmed.
    InstallationConfirm,
    /// Any other value.
    Unknown,
}

/// The C field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControlField(u8);

impl ControlField {
    /// Wraps the raw byte.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// The raw byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Message type.
    #[must_use]
    pub const fn message_type(self) -> MessageType {
        match self.0 {
            0x44 => MessageType::SendNoReply,
            0x46 => MessageType::InstallationRequest,
            0x47 => MessageType::AccessNoReply,
            0x48 => MessageType::AccessDemand,
            0x08 | 0x18 | 0x28 | 0x38 => MessageType::Response,
            0x00 | 0x10 | 0x20 | 0x30 => MessageType::Acknowledge,
            0x01 | 0x11 | 0x21 | 0x31 => MessageType::NegativeAcknowledge,
            0x40 => MessageType::LinkReset,
            0x43 | 0x53 | 0x73 => MessageType::Command,
            0x5A | 0x7A => MessageType::AlarmRequest,
            0x5B | 0x7B => MessageType::DataRequest,
            0x06 => MessageType::InstallationConfirm,
            _ => MessageType::Unknown,
        }
    }

    /// Direction. The plain acknowledgement `00` exists in both directions.
    #[must_use]
    pub const fn direction(self) -> Direction {
        match self.message_type() {
            MessageType::SendNoReply
            | MessageType::InstallationRequest
            | MessageType::AccessNoReply
            | MessageType::AccessDemand
            | MessageType::Response
            | MessageType::NegativeAcknowledge => Direction::FromMeter,
            MessageType::Acknowledge if self.0 != 0 => Direction::FromMeter,
            MessageType::Acknowledge | MessageType::Unknown => Direction::Unknown,
            MessageType::LinkReset
            | MessageType::Command
            | MessageType::AlarmRequest
            | MessageType::DataRequest
            | MessageType::InstallationConfirm => Direction::ToMeter,
        }
    }
}

/// The first ten bytes of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkHeader {
    /// Length byte as received.
    pub length: u8,
    /// C field.
    pub control: ControlField,
    /// Address of the sender. With an adapter this is the adapter.
    pub sender: MeterAddress,
}

impl LinkHeader {
    pub(crate) fn read(cursor: &mut Cursor<'_>) -> Result<Self, Error> {
        Ok(Self {
            length: cursor.u8()?,
            control: ControlField(cursor.u8()?),
            sender: MeterAddress::read_link_order(cursor)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directions() {
        for raw in [0x44, 0x46, 0x47, 0x48, 0x08, 0x38, 0x10, 0x01] {
            assert_eq!(ControlField::new(raw).direction(), Direction::FromMeter, "{raw:02X}");
        }
        for raw in [0x40, 0x43, 0x53, 0x73, 0x5A, 0x7B, 0x06] {
            assert_eq!(ControlField::new(raw).direction(), Direction::ToMeter, "{raw:02X}");
        }
        for raw in [0x00, 0x45, 0xFF] {
            assert_eq!(ControlField::new(raw).direction(), Direction::Unknown, "{raw:02X}");
        }
    }
}
