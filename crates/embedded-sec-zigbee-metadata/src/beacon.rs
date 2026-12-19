//! IEEE 802.15.4 (2003/2006) beacon payload and Zigbee beacon payload metadata.
//!
//! Beacon MAC payload layout (IEEE Std 802.15.4-2006 §7.2.2.1): superframe
//! specification (2) | GTS specification (1) | [GTS directions (1) | GTS list
//! (3 × count)] | pending address specification (1) | address list
//! (2 × short + 8 × extended) | beacon payload.
//!
//! Superframe specification bits (§7.2.2.1.2): 0..=3 beacon order, 4..=7
//! superframe order, 8..=11 final CAP slot, 12 battery life extension,
//! 13 reserved, 14 PAN coordinator, 15 association permit.
//!
//! Zigbee beacon payload (Zigbee specification 05-3474, §3.6.7 in revision 21,
//! "NWK information in the MAC beacons"; paraphrased): protocol ID (1, value 0)
//! | stack profile (bits 0..=3) + nwkcProtocolVersion (bits 4..=7) | reserved
//! (bits 0..=1) + router capacity (bit 2) + device depth (bits 3..=6) + end
//! device capacity (bit 7) | extended PAN ID (8, little-endian) | TX offset (3)
//! | nwkUpdateId (1). 15 octets in total. Section and bit numbering should be
//! re-confirmed against the specification revision in use.
//!
//! Enhanced beacons (frame version 2015) carry IEs instead and are not decoded.

use crate::address::ExtendedPanId;
use crate::reader::Reader;
use crate::Error;

/// Length of the Zigbee beacon payload decoded by [`parse_beacon`].
pub const ZIGBEE_BEACON_PAYLOAD_LEN: usize = 15;

/// The 16-bit superframe specification field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuperframeSpec(u16);

impl SuperframeSpec {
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

    /// Beacon order (bits 0..=3); 15 means a non-beacon-enabled PAN.
    #[must_use]
    pub const fn beacon_order(self) -> u8 {
        (self.0 & 0x0F) as u8
    }

    /// Superframe order (bits 4..=7).
    #[must_use]
    pub const fn superframe_order(self) -> u8 {
        ((self.0 >> 4) & 0x0F) as u8
    }

    /// Final CAP slot (bits 8..=11).
    #[must_use]
    pub const fn final_cap_slot(self) -> u8 {
        ((self.0 >> 8) & 0x0F) as u8
    }

    /// Battery life extension (bit 12).
    #[must_use]
    pub const fn battery_life_extension(self) -> bool {
        (self.0 >> 12) & 1 == 1
    }

    /// PAN coordinator (bit 14).
    #[must_use]
    pub const fn pan_coordinator(self) -> bool {
        (self.0 >> 14) & 1 == 1
    }

    /// Association permit (bit 15): the coordinator accepts association, which
    /// a Zigbee router/coordinator sets while joining is permitted.
    #[must_use]
    pub const fn association_permit(self) -> bool {
        (self.0 >> 15) & 1 == 1
    }
}

/// Decoded Zigbee beacon payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ZigbeeBeaconPayload {
    /// Protocol ID (0 for Zigbee).
    pub protocol_id: u8,
    /// Stack profile (2 = Zigbee PRO).
    pub stack_profile: u8,
    /// NWK protocol version.
    pub protocol_version: u8,
    /// Router capacity: the sender accepts router children.
    pub router_capacity: bool,
    /// Device depth in the network.
    pub device_depth: u8,
    /// End device capacity: the sender accepts end device children.
    pub end_device_capacity: bool,
    /// Extended PAN ID (`Debug` redacted).
    pub extended_pan_id: ExtendedPanId,
    /// TX offset (24-bit).
    pub tx_offset: u32,
    /// nwkUpdateId.
    pub update_id: u8,
}

/// Decoded beacon payload metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BeaconInfo {
    /// Superframe specification.
    pub superframe: SuperframeSpec,
    /// GTS descriptor count (0..=7).
    pub gts_descriptor_count: u8,
    /// GTS permit.
    pub gts_permit: bool,
    /// Number of pending short addresses (0..=7).
    pub pending_short: u8,
    /// Number of pending extended addresses (0..=7).
    pub pending_extended: u8,
    /// Length of the (upper-layer) beacon payload.
    pub beacon_payload_len: usize,
    /// Zigbee beacon payload, when the payload is at least 15 octets and the
    /// protocol ID is 0.
    pub zigbee: Option<ZigbeeBeaconPayload>,
}

fn parse_zigbee_payload(payload: &[u8]) -> Result<Option<ZigbeeBeaconPayload>, Error> {
    if payload.len() < ZIGBEE_BEACON_PAYLOAD_LEN {
        return Ok(None);
    }
    let mut r = Reader::new(payload);
    let protocol_id = r.u8()?;
    if protocol_id != 0 {
        return Ok(None);
    }
    let b1 = r.u8()?;
    let b2 = r.u8()?;
    let extended_pan_id = ExtendedPanId::new(r.u64_le()?);
    let tx_offset = r.u24_le()?;
    let update_id = r.u8()?;
    Ok(Some(ZigbeeBeaconPayload {
        protocol_id,
        stack_profile: b1 & 0x0F,
        protocol_version: b1 >> 4,
        router_capacity: (b2 >> 2) & 1 == 1,
        device_depth: (b2 >> 3) & 0x0F,
        end_device_capacity: (b2 >> 7) & 1 == 1,
        extended_pan_id,
        tx_offset,
        update_id,
    }))
}

/// Parse the MAC payload of a 2003/2006 beacon frame.
///
/// # Errors
///
/// [`Error::Truncated`] when the GTS or pending address lists extend past the input.
pub fn parse_beacon(payload: &[u8]) -> Result<BeaconInfo, Error> {
    let mut r = Reader::new(payload);
    let superframe = SuperframeSpec::from_raw(r.u16_le()?);
    let gts_spec = r.u8()?;
    let gts_descriptor_count = gts_spec & 0x07;
    let gts_permit = gts_spec & 0x80 != 0;
    if gts_descriptor_count > 0 {
        // GTS directions octet plus 3 octets per descriptor (max 1 + 21).
        r.take(1 + 3 * usize::from(gts_descriptor_count))?;
    }
    let pending_spec = r.u8()?;
    let pending_short = pending_spec & 0x07;
    let pending_extended = (pending_spec >> 4) & 0x07;
    r.take(2 * usize::from(pending_short) + 8 * usize::from(pending_extended))?;
    let rest = r.remaining();
    Ok(BeaconInfo {
        superframe,
        gts_descriptor_count,
        gts_permit,
        pending_short,
        pending_extended,
        beacon_payload_len: rest.len(),
        zigbee: parse_zigbee_payload(rest)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superframe_bits() {
        // 0xCFFF: BO 15, SO 15, final CAP 15, BLE 0, bit13 0, PAN coord 1, permit 1.
        let s = SuperframeSpec::from_raw(0xCFFF);
        assert_eq!(s.beacon_order(), 15);
        assert_eq!(s.superframe_order(), 15);
        assert_eq!(s.final_cap_slot(), 15);
        assert!(!s.battery_life_extension());
        assert!(s.pan_coordinator());
        assert!(s.association_permit());
        assert!(!SuperframeSpec::from_raw(0x4FFF).association_permit());
    }

    #[test]
    fn minimal_beacon_without_payload() {
        let p = [0xFF, 0x4F, 0x00, 0x00];
        let b = parse_beacon(&p).unwrap();
        assert!(!b.superframe.association_permit());
        assert_eq!(b.beacon_payload_len, 0);
        assert!(b.zigbee.is_none());
    }

    #[test]
    fn gts_and_pending_lists_are_skipped() {
        // GTS spec: count 1, permit -> 0x81; directions 0x00; one 3-octet descriptor.
        // Pending spec: 1 short, 1 extended -> 0x11; 2 + 8 address octets.
        let mut p = [0u8; 2 + 1 + 1 + 3 + 1 + 10 + 1];
        p[0] = 0xFF;
        p[1] = 0x8F;
        p[2] = 0x81;
        p[7] = 0x11;
        p[18] = 0x42; // 1-octet beacon payload
        let b = parse_beacon(&p).unwrap();
        assert_eq!(b.gts_descriptor_count, 1);
        assert!(b.gts_permit);
        assert_eq!(b.pending_short, 1);
        assert_eq!(b.pending_extended, 1);
        assert_eq!(b.beacon_payload_len, 1);
    }

    #[test]
    fn truncated_pending_list() {
        // Declares 7 extended pending addresses (56 octets) but none follow.
        let p = [0xFF, 0x4F, 0x00, 0x70];
        assert_eq!(parse_beacon(&p), Err(Error::Truncated));
    }

    #[test]
    fn zigbee_payload_fields() {
        let p = [
            0xFF, 0xCF, // superframe: association permit set
            0x00, // GTS spec
            0x00, // pending address spec
            0x00, // protocol ID 0
            0x22, // stack profile 2, protocol version 2
            0x84, // router capacity (bit 2), depth 0, end device capacity (bit 7)
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // EPID 0x0200000000000001
            0xFF, 0xFF, 0xFF, // TX offset
            0x00, // update id
        ];
        let b = parse_beacon(&p).unwrap();
        let z = b.zigbee.unwrap();
        assert_eq!(z.stack_profile, 2);
        assert_eq!(z.protocol_version, 2);
        assert!(z.router_capacity);
        assert!(z.end_device_capacity);
        assert_eq!(z.device_depth, 0);
        assert_eq!(z.extended_pan_id.get(), 0x0200_0000_0000_0001);
        assert_eq!(z.tx_offset, 0x00FF_FFFF);
    }
}
