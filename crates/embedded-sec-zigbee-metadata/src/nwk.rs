//! Zigbee NWK header and NWK auxiliary security header metadata.
//!
//! Sources (Zigbee specification 05-3474, revision 21; paraphrased):
//! §3.3.1 general NWK frame format; §3.3.1.1 frame control; §4.5.1 auxiliary
//! frame header format used by NWK security.
//!
//! NWK frame control (16 bits, little-endian): 0..=1 frame type (0 data,
//! 1 NWK command, 2 reserved, 3 inter-PAN), 2..=5 protocol version,
//! 6..=7 discover route, 8 multicast, 9 security, 10 source route,
//! 11 destination IEEE address present, 12 source IEEE address present,
//! 13 end device initiator, 14..=15 reserved.
//!
//! Header order: frame control (2) | destination (2) | source (2) | radius (1)
//! | sequence number (1) | destination IEEE (0/8) | source IEEE (0/8) |
//! multicast control (0/1) | source route subframe (0 / 2 + 2 × relay count).
//! Inter-PAN frames carry only the frame control field (stub NWK header).
//!
//! Auxiliary header (when the security bit is set): security control (1:
//! level bits 0..=2, key identifier bits 3..=4, extended nonce bit 5) | frame
//! counter (4) | source IEEE address (8, if extended nonce) | key sequence
//! number (1, if key identifier = network key). Everything after it is
//! encrypted payload plus MIC and is not interpreted.

use crate::address::ExtendedAddress;
use crate::reader::Reader;
use crate::Error;

/// Zigbee NWK frame type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NwkFrameType {
    /// `0b00` data.
    Data,
    /// `0b01` NWK command.
    Command,
    /// `0b10` reserved.
    Reserved,
    /// `0b11` inter-PAN (stub NWK header).
    InterPan,
}

/// The 16-bit NWK frame control field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NwkFrameControl(u16);

impl NwkFrameControl {
    /// Wrap a raw value (already converted from little-endian).
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Raw value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    const fn bit(self, n: u32) -> bool {
        (self.0 >> n) & 1 == 1
    }

    /// Frame type (bits 0..=1).
    #[must_use]
    pub const fn frame_type(self) -> NwkFrameType {
        match self.0 & 0b11 {
            0 => NwkFrameType::Data,
            1 => NwkFrameType::Command,
            2 => NwkFrameType::Reserved,
            _ => NwkFrameType::InterPan,
        }
    }

    /// Protocol version (bits 2..=5); 2 for Zigbee 2006/2007/PRO.
    #[must_use]
    pub const fn protocol_version(self) -> u8 {
        ((self.0 >> 2) & 0x0F) as u8
    }

    /// Discover route (bits 6..=7).
    #[must_use]
    pub const fn discover_route(self) -> u8 {
        ((self.0 >> 6) & 0b11) as u8
    }

    /// Multicast flag (bit 8).
    #[must_use]
    pub const fn multicast(self) -> bool {
        self.bit(8)
    }

    /// Security (bit 9): NWK security applied.
    #[must_use]
    pub const fn security(self) -> bool {
        self.bit(9)
    }

    /// Source route subframe present (bit 10).
    #[must_use]
    pub const fn source_route(self) -> bool {
        self.bit(10)
    }

    /// Destination IEEE address present (bit 11).
    #[must_use]
    pub const fn dst_ieee_present(self) -> bool {
        self.bit(11)
    }

    /// Source IEEE address present (bit 12).
    #[must_use]
    pub const fn src_ieee_present(self) -> bool {
        self.bit(12)
    }

    /// End device initiator (bit 13).
    #[must_use]
    pub const fn end_device_initiator(self) -> bool {
        self.bit(13)
    }
}

/// Source route subframe metadata (the relay list itself is skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceRoute {
    /// Number of relays in the relay list.
    pub relay_count: u8,
    /// Relay index.
    pub relay_index: u8,
}

/// Decoded NWK header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NwkHeader {
    /// Frame control.
    pub frame_control: NwkFrameControl,
    /// Destination short address (absent for inter-PAN).
    pub dst_addr: Option<u16>,
    /// Source short address (absent for inter-PAN).
    pub src_addr: Option<u16>,
    /// Radius (absent for inter-PAN).
    pub radius: Option<u8>,
    /// Sequence number (absent for inter-PAN).
    pub sequence_number: Option<u8>,
    /// Destination IEEE address (`Debug` redacted).
    pub dst_ieee: Option<ExtendedAddress>,
    /// Source IEEE address (`Debug` redacted).
    pub src_ieee: Option<ExtendedAddress>,
    /// Raw multicast control octet.
    pub multicast_control: Option<u8>,
    /// Source route subframe metadata.
    pub source_route: Option<SourceRoute>,
    /// Octets consumed by the NWK header (excluding the auxiliary header).
    pub header_len: usize,
}

/// NWK key identifier (auxiliary header security control bits 3..=4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NwkKeyIdentifier {
    /// `0` data key (link key).
    DataKey,
    /// `1` network key.
    NetworkKey,
    /// `2` key-transport key.
    KeyTransportKey,
    /// `3` key-load key.
    KeyLoadKey,
}

impl NwkKeyIdentifier {
    /// Decode from the low two bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::DataKey,
            1 => Self::NetworkKey,
            2 => Self::KeyTransportKey,
            _ => Self::KeyLoadKey,
        }
    }
}

/// Metadata of the auxiliary header in front of NWK-secured payloads.
///
/// The over-the-air security level sub-field is normally zero (receivers
/// substitute the network's configured level); it is reported raw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NwkSecurityHeader {
    /// Raw security control octet.
    pub security_control: u8,
    /// Security level sub-field as transmitted (bits 0..=2).
    pub security_level_raw: u8,
    /// Key identifier.
    pub key_identifier: NwkKeyIdentifier,
    /// Extended nonce: the source IEEE address is included.
    pub extended_nonce: bool,
    /// Frame counter.
    pub frame_counter: u32,
    /// Source IEEE address (present when `extended_nonce`).
    pub source_address: Option<ExtendedAddress>,
    /// Key sequence number (present for the network key).
    pub key_sequence_number: Option<u8>,
    /// Length of the auxiliary header in octets.
    pub len: usize,
}

/// A decoded NWK frame.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NwkFrame<'a> {
    /// Header metadata.
    pub header: NwkHeader,
    /// Auxiliary security header, when NWK security is applied.
    pub security: Option<NwkSecurityHeader>,
    /// Bytes after the header(s). When `security` is `Some`, this is opaque
    /// ciphertext followed by the MIC and is never interpreted.
    pub payload: &'a [u8],
}

/// Prints the payload length instead of payload bytes.
impl core::fmt::Debug for NwkFrame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NwkFrame")
            .field("header", &self.header)
            .field("security", &self.security)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

fn parse_nwk_security(r: &mut Reader<'_>) -> Result<NwkSecurityHeader, Error> {
    let start = r.position();
    let security_control = r.u8()?;
    let key_identifier = NwkKeyIdentifier::from_bits(security_control >> 3);
    let extended_nonce = (security_control >> 5) & 1 == 1;
    let frame_counter = r.u32_le()?;
    let source_address = if extended_nonce {
        Some(ExtendedAddress::new(r.u64_le()?))
    } else {
        None
    };
    let key_sequence_number = if matches!(key_identifier, NwkKeyIdentifier::NetworkKey) {
        Some(r.u8()?)
    } else {
        None
    };
    Ok(NwkSecurityHeader {
        security_control,
        security_level_raw: security_control & 0b111,
        key_identifier,
        extended_nonce,
        frame_counter,
        source_address,
        key_sequence_number,
        len: r.position().saturating_sub(start),
    })
}

/// Parse a Zigbee NWK frame (the MAC payload of a data frame).
///
/// # Errors
///
/// [`Error::NwkReservedFrameType`] for frame type `0b10`; [`Error::Truncated`]
/// when a header field or the auxiliary header extends past the input.
pub fn parse_nwk_frame(bytes: &[u8]) -> Result<NwkFrame<'_>, Error> {
    let mut r = Reader::new(bytes);
    let frame_control = NwkFrameControl::from_raw(r.u16_le()?);
    match frame_control.frame_type() {
        NwkFrameType::Reserved => return Err(Error::NwkReservedFrameType),
        NwkFrameType::InterPan => {
            return Ok(NwkFrame {
                header: NwkHeader {
                    frame_control,
                    dst_addr: None,
                    src_addr: None,
                    radius: None,
                    sequence_number: None,
                    dst_ieee: None,
                    src_ieee: None,
                    multicast_control: None,
                    source_route: None,
                    header_len: r.position(),
                },
                security: None,
                payload: r.remaining(),
            });
        }
        NwkFrameType::Data | NwkFrameType::Command => {}
    }
    let dst_addr = r.u16_le()?;
    let src_addr = r.u16_le()?;
    let radius = r.u8()?;
    let sequence_number = r.u8()?;
    let dst_ieee = if frame_control.dst_ieee_present() {
        Some(ExtendedAddress::new(r.u64_le()?))
    } else {
        None
    };
    let src_ieee = if frame_control.src_ieee_present() {
        Some(ExtendedAddress::new(r.u64_le()?))
    } else {
        None
    };
    let multicast_control = if frame_control.multicast() {
        Some(r.u8()?)
    } else {
        None
    };
    let source_route = if frame_control.source_route() {
        let relay_count = r.u8()?;
        let relay_index = r.u8()?;
        // At most 255 relays × 2 octets; bounded by the input length.
        r.take(2 * usize::from(relay_count))?;
        Some(SourceRoute {
            relay_count,
            relay_index,
        })
    } else {
        None
    };
    let header_len = r.position();
    let security = if frame_control.security() {
        Some(parse_nwk_security(&mut r)?)
    } else {
        None
    };
    Ok(NwkFrame {
        header: NwkHeader {
            frame_control,
            dst_addr: Some(dst_addr),
            src_addr: Some(src_addr),
            radius: Some(radius),
            sequence_number: Some(sequence_number),
            dst_ieee,
            src_ieee,
            multicast_control,
            source_route,
            header_len,
        },
        security,
        payload: r.remaining(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_control_fields() {
        // 0x1A48 = 0001 1010 0100 1000:
        // type 00 data, version (bits 2..5) = 0b0010, discover route (6..7) = 01,
        // security bit 9 = 1, dst IEEE bit 11 = 1, src IEEE bit 12 = 1.
        let fc = NwkFrameControl::from_raw(0x1A48);
        assert_eq!(fc.frame_type(), NwkFrameType::Data);
        assert_eq!(fc.protocol_version(), 2);
        assert_eq!(fc.discover_route(), 1);
        assert!(!fc.multicast());
        assert!(fc.security());
        assert!(!fc.source_route());
        assert!(fc.dst_ieee_present());
        assert!(fc.src_ieee_present());
        assert!(!fc.end_device_initiator());
    }

    #[test]
    fn inter_pan_stub_header() {
        // 0x000B: frame type 0b11, protocol version 2.
        let bytes = [0x0B, 0x00, 0x21];
        let f = parse_nwk_frame(&bytes).unwrap();
        assert_eq!(f.header.frame_control.frame_type(), NwkFrameType::InterPan);
        assert_eq!(f.header.header_len, 2);
        assert_eq!(f.payload, &[0x21]);
    }

    #[test]
    fn reserved_frame_type() {
        assert_eq!(parse_nwk_frame(&[0x0A, 0x00]), Err(Error::NwkReservedFrameType));
    }

    #[test]
    fn source_route_truncated() {
        // FC 0x0408: data, version 2, source route. Then dst, src, radius, seq,
        // relay count 3, relay index 0, but only one relay (2 octets) follows.
        let bytes = [0x08, 0x04, 0, 0, 1, 0, 30, 7, 3, 0, 0xAA, 0xBB];
        assert_eq!(parse_nwk_frame(&bytes), Err(Error::Truncated));
    }

    #[test]
    fn security_header_with_extended_nonce_and_network_key() {
        // FC 0x0208: data, version 2, security.
        // Aux security control 0x28: level 0, key id 01 (network key), ext nonce.
        let bytes = [
            0x08, 0x02, // FC
            0x00, 0x00, // dst 0x0000
            0x01, 0x00, // src 0x0001
            0x1E, // radius 30
            0x07, // seq 7
            0x28, // security control
            0x10, 0x00, 0x00, 0x00, // frame counter 16
            0x01, 0, 0, 0, 0, 0, 0, 0x02, // source IEEE 0x0200000000000001
            0x00, // key sequence number 0
            0xDE, 0xAD, // ciphertext + MIC (opaque)
        ];
        let f = parse_nwk_frame(&bytes).unwrap();
        let s = f.security.unwrap();
        assert_eq!(s.key_identifier, NwkKeyIdentifier::NetworkKey);
        assert!(s.extended_nonce);
        assert_eq!(s.frame_counter, 16);
        assert_eq!(s.source_address.map(ExtendedAddress::get), Some(0x0200_0000_0000_0001));
        assert_eq!(s.key_sequence_number, Some(0));
        assert_eq!(s.len, 14);
        assert_eq!(f.header.header_len, 8);
        assert_eq!(f.payload, &[0xDE, 0xAD]);
    }
}
