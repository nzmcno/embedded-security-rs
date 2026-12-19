//! Zigbee APS header metadata.
//!
//! Source (Zigbee specification 05-3474, revision 21, §2.2.5.1; paraphrased):
//! APS frame control (1 octet): bits 0..=1 frame type (0 data, 1 command,
//! 2 acknowledgement, 3 inter-PAN), 2..=3 delivery mode (0 normal unicast,
//! 1 reserved, 2 broadcast, 3 group addressing), 4 ack format, 5 security,
//! 6 ack request, 7 extended header present.
//!
//! Header order: frame control (1) | destination endpoint (0/1) | group address
//! (0/2) | cluster ID (0/2) | profile ID (0/2) | source endpoint (0/1) | APS
//! counter (1) | extended header (0/1..3).
//!
//! Addressing fields (endpoint or group address, cluster, profile, source
//! endpoint) are present in data frames and in acknowledgement frames whose ack
//! format bit is 0; command frames carry none. The group address replaces the
//! destination endpoint when the delivery mode is group addressing.
//!
//! Extended header: extended frame control (bits 0..=1 fragmentation) | block
//! number (if fragmented) | ack bitfield (acknowledgement frames, if fragmented).
//!
//! When the security bit is set, the bytes after the header start with the
//! APS auxiliary header followed by ciphertext and MIC; they are not decoded.

use crate::reader::Reader;
use crate::Error;

/// APS frame type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApsFrameType {
    /// `0b00` data.
    Data,
    /// `0b01` APS command.
    Command,
    /// `0b10` acknowledgement.
    Ack,
    /// `0b11` inter-PAN (not decoded).
    InterPan,
}

/// APS delivery mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliveryMode {
    /// `0b00` normal unicast.
    Unicast,
    /// `0b01` reserved.
    Reserved,
    /// `0b10` broadcast.
    Broadcast,
    /// `0b11` group addressing.
    Group,
}

/// The APS frame control octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApsFrameControl(u8);

impl ApsFrameControl {
    /// Wrap a raw value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    /// Raw value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Frame type (bits 0..=1).
    #[must_use]
    pub const fn frame_type(self) -> ApsFrameType {
        match self.0 & 0b11 {
            0 => ApsFrameType::Data,
            1 => ApsFrameType::Command,
            2 => ApsFrameType::Ack,
            _ => ApsFrameType::InterPan,
        }
    }

    /// Delivery mode (bits 2..=3).
    #[must_use]
    pub const fn delivery_mode(self) -> DeliveryMode {
        match (self.0 >> 2) & 0b11 {
            0 => DeliveryMode::Unicast,
            1 => DeliveryMode::Reserved,
            2 => DeliveryMode::Broadcast,
            _ => DeliveryMode::Group,
        }
    }

    /// Ack format (bit 4): set for acknowledgements of APS commands.
    #[must_use]
    pub const fn ack_format(self) -> bool {
        (self.0 >> 4) & 1 == 1
    }

    /// Security (bit 5): APS security applied.
    #[must_use]
    pub const fn security(self) -> bool {
        (self.0 >> 5) & 1 == 1
    }

    /// Ack request (bit 6).
    #[must_use]
    pub const fn ack_request(self) -> bool {
        (self.0 >> 6) & 1 == 1
    }

    /// Extended header present (bit 7).
    #[must_use]
    pub const fn extended_header(self) -> bool {
        (self.0 >> 7) & 1 == 1
    }
}

/// APS fragmentation sub-field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fragmentation {
    /// `0b00` not fragmented.
    None,
    /// `0b01` first fragment.
    First,
    /// `0b10` subsequent fragment.
    Subsequent,
    /// `0b11` reserved.
    Reserved,
}

/// APS extended header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApsExtendedHeader {
    /// Raw extended frame control octet.
    pub extended_frame_control: u8,
    /// Fragmentation sub-field.
    pub fragmentation: Fragmentation,
    /// Block number (present when fragmented).
    pub block_number: Option<u8>,
    /// Ack bitfield (acknowledgement frames, when fragmented).
    pub ack_bitfield: Option<u8>,
}

/// Decoded APS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ApsHeader {
    /// Frame control.
    pub frame_control: ApsFrameControl,
    /// Destination endpoint.
    pub dst_endpoint: Option<u8>,
    /// Group address (group delivery mode).
    pub group_address: Option<u16>,
    /// Cluster identifier.
    pub cluster_id: Option<u16>,
    /// Profile identifier (e.g. 0x0104 Home Automation, 0x0000 ZDP).
    pub profile_id: Option<u16>,
    /// Source endpoint.
    pub src_endpoint: Option<u8>,
    /// APS counter.
    pub counter: u8,
    /// Extended header.
    pub extended: Option<ApsExtendedHeader>,
    /// Octets consumed by the APS header.
    pub header_len: usize,
}

/// A decoded APS frame.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApsFrame<'a> {
    /// Header metadata.
    pub header: ApsHeader,
    /// Bytes after the header. Starts with the APS auxiliary header and is
    /// opaque when `header.frame_control.security()` is set.
    pub payload: &'a [u8],
}

/// Prints the payload length instead of payload bytes.
impl core::fmt::Debug for ApsFrame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApsFrame")
            .field("header", &self.header)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Parse a Zigbee APS frame (the payload of an unsecured NWK data frame).
///
/// # Errors
///
/// [`Error::ApsUnsupportedFrameType`] for inter-PAN frames,
/// [`Error::ApsReservedDeliveryMode`] for delivery mode `0b01`,
/// [`Error::Truncated`] when a field extends past the input.
pub fn parse_aps_frame(bytes: &[u8]) -> Result<ApsFrame<'_>, Error> {
    let mut r = Reader::new(bytes);
    let frame_control = ApsFrameControl::from_raw(r.u8()?);
    let frame_type = frame_control.frame_type();
    let addressing = match frame_type {
        ApsFrameType::InterPan => return Err(Error::ApsUnsupportedFrameType),
        ApsFrameType::Data => true,
        ApsFrameType::Ack => !frame_control.ack_format(),
        ApsFrameType::Command => false,
    };
    let delivery = frame_control.delivery_mode();
    if matches!(delivery, DeliveryMode::Reserved) {
        return Err(Error::ApsReservedDeliveryMode);
    }

    let mut dst_endpoint = None;
    let mut group_address = None;
    let mut cluster_id = None;
    let mut profile_id = None;
    let mut src_endpoint = None;
    if addressing {
        if matches!(delivery, DeliveryMode::Group) {
            group_address = Some(r.u16_le()?);
        } else {
            dst_endpoint = Some(r.u8()?);
        }
        cluster_id = Some(r.u16_le()?);
        profile_id = Some(r.u16_le()?);
        src_endpoint = Some(r.u8()?);
    }
    let counter = r.u8()?;

    let extended = if frame_control.extended_header() {
        let extended_frame_control = r.u8()?;
        let fragmentation = match extended_frame_control & 0b11 {
            0 => Fragmentation::None,
            1 => Fragmentation::First,
            2 => Fragmentation::Subsequent,
            _ => Fragmentation::Reserved,
        };
        let fragmented = !matches!(fragmentation, Fragmentation::None);
        let block_number = if fragmented { Some(r.u8()?) } else { None };
        let ack_bitfield = if fragmented && matches!(frame_type, ApsFrameType::Ack) {
            Some(r.u8()?)
        } else {
            None
        };
        Some(ApsExtendedHeader {
            extended_frame_control,
            fragmentation,
            block_number,
            ack_bitfield,
        })
    } else {
        None
    };

    Ok(ApsFrame {
        header: ApsHeader {
            frame_control,
            dst_endpoint,
            group_address,
            cluster_id,
            profile_id,
            src_endpoint,
            counter,
            extended,
            header_len: r.position(),
        },
        payload: r.remaining(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicast_data_frame() {
        let bytes = [
            0x40, // FC: data, unicast, ack request
            0x01, // dst endpoint
            0x06, 0x00, // cluster 0x0006
            0x04, 0x01, // profile 0x0104
            0x01, // src endpoint
            0x2A, // counter
            0x18, 0x01, // payload
        ];
        let f = parse_aps_frame(&bytes).unwrap();
        let h = f.header;
        assert_eq!(h.frame_control.frame_type(), ApsFrameType::Data);
        assert!(h.frame_control.ack_request());
        assert!(!h.frame_control.security());
        assert_eq!(h.dst_endpoint, Some(1));
        assert_eq!(h.cluster_id, Some(0x0006));
        assert_eq!(h.profile_id, Some(0x0104));
        assert_eq!(h.src_endpoint, Some(1));
        assert_eq!(h.counter, 0x2A);
        assert_eq!(h.header_len, 8);
        assert_eq!(f.payload, &[0x18, 0x01]);
    }

    #[test]
    fn group_data_frame() {
        // FC 0x0C: data, group delivery.
        let bytes = [0x0C, 0x34, 0x12, 0x06, 0x00, 0x04, 0x01, 0x01, 0x05];
        let h = parse_aps_frame(&bytes).unwrap().header;
        assert_eq!(h.group_address, Some(0x1234));
        assert_eq!(h.dst_endpoint, None);
        assert_eq!(h.counter, 5);
    }

    #[test]
    fn command_frame_has_no_addressing() {
        // FC 0x21: command, unicast, security.
        let bytes = [0x21, 0x09, 0xAA];
        let f = parse_aps_frame(&bytes).unwrap();
        assert!(f.header.frame_control.security());
        assert_eq!(f.header.cluster_id, None);
        assert_eq!(f.header.counter, 9);
        assert_eq!(f.payload, &[0xAA]);
    }

    #[test]
    fn command_ack_format() {
        // FC 0x12: ack, ack format set -> only counter.
        let bytes = [0x12, 0x03];
        let h = parse_aps_frame(&bytes).unwrap().header;
        assert_eq!(h.dst_endpoint, None);
        assert_eq!(h.counter, 3);
    }

    #[test]
    fn fragmented_ack_extended_header() {
        // FC 0x82: ack (data format), unicast, extended header.
        let bytes = [0x82, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x07, 0x01, 0x02, 0x03];
        let ext = parse_aps_frame(&bytes).unwrap().header.extended.unwrap();
        assert_eq!(ext.fragmentation, Fragmentation::First);
        assert_eq!(ext.block_number, Some(2));
        assert_eq!(ext.ack_bitfield, Some(3));
    }

    #[test]
    fn reserved_and_inter_pan() {
        assert_eq!(parse_aps_frame(&[0x04]), Err(Error::ApsReservedDeliveryMode));
        assert_eq!(parse_aps_frame(&[0x03]), Err(Error::ApsUnsupportedFrameType));
        assert_eq!(parse_aps_frame(&[]), Err(Error::Truncated));
        assert_eq!(parse_aps_frame(&[0x00, 0x01]), Err(Error::Truncated));
    }
}
