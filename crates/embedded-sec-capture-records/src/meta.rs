//! Metadata-only capture records.
//!
//! A [`CaptureRecordMeta`] describes a captured frame without any of its bytes:
//! suitable for long-running logs where storing payloads or identifiers is not
//! permitted. It has a fixed 28-byte little-endian encoding:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | format version (`1`) |
//! | 1 | 1 | flags: bit 0 channel present, bit 1 RSSI present, bits 2–3 direction (0 unknown, 1 inbound, 2 outbound); other bits zero |
//! | 2 | 1 | RSSI in dBm (`i8`, two's complement; 0 if absent) |
//! | 3 | 1 | reserved, zero |
//! | 4 | 2 | interface id |
//! | 6 | 2 | link type (registry value) |
//! | 8 | 4 | timestamp seconds |
//! | 12 | 4 | timestamp nanoseconds |
//! | 16 | 4 | captured length |
//! | 20 | 4 | original length |
//! | 24 | 2 | channel (0 if absent) |
//! | 26 | 2 | reserved, zero |

use crate::header::array_at;
use crate::{Error, LinkType, PcapRecord, Timestamp};

/// Encoded size of a [`CaptureRecordMeta`] in bytes.
pub const META_RECORD_LEN: usize = 28;
/// Current metadata encoding version.
pub const META_VERSION: u8 = 1;

const FLAG_CHANNEL: u8 = 0x01;
const FLAG_RSSI: u8 = 0x02;
const DIR_SHIFT: u8 = 2;
const DIR_MASK: u8 = 0x03 << DIR_SHIFT;
const KNOWN_FLAGS: u8 = FLAG_CHANNEL | FLAG_RSSI | DIR_MASK;

/// Direction of a captured frame relative to the capturing interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    /// Not known (e.g. monitor-mode radio capture).
    #[default]
    Unknown,
    /// Received by the interface.
    Inbound,
    /// Sent by the interface.
    Outbound,
}

impl Direction {
    const fn to_bits(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Inbound => 1,
            Self::Outbound => 2,
        }
    }

    const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            0 => Some(Self::Unknown),
            1 => Some(Self::Inbound),
            2 => Some(Self::Outbound),
            _ => None,
        }
    }
}

/// Metadata describing one captured frame, without its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CaptureRecordMeta {
    /// Capture time.
    pub timestamp: Timestamp,
    /// Caller-assigned interface number.
    pub interface_id: u16,
    /// Link-layer type of the frame.
    pub link_type: LinkType,
    /// Bytes captured (stored or inspected).
    pub captured_len: u32,
    /// Bytes on the wire / air (`>= captured_len`).
    pub original_len: u32,
    /// Direction relative to the interface.
    pub direction: Direction,
    /// Radio channel number, if applicable.
    pub channel: Option<u16>,
    /// Received signal strength in dBm, if applicable.
    pub rssi_dbm: Option<i8>,
}

impl CaptureRecordMeta {
    /// Creates a record with interface 0, unknown direction and no radio data.
    ///
    /// # Errors
    ///
    /// [`Error::OriginalBelowCaptured`] if `original_len < captured_len`.
    pub const fn new(
        timestamp: Timestamp,
        link_type: LinkType,
        captured_len: u32,
        original_len: u32,
    ) -> Result<Self, Error> {
        if original_len < captured_len {
            return Err(Error::OriginalBelowCaptured);
        }
        Ok(Self {
            timestamp,
            interface_id: 0,
            link_type,
            captured_len,
            original_len,
            direction: Direction::Unknown,
            channel: None,
            rssi_dbm: None,
        })
    }

    /// Builds metadata from a pcap record. An original length below the
    /// captured length (non-conforming file) is raised to the captured length,
    /// which draft-ietf-opsawg-pcap §5 permits readers to do.
    #[must_use]
    pub fn from_pcap_record(record: &PcapRecord<'_>, link_type: LinkType) -> Self {
        let h = record.header;
        Self {
            timestamp: h.timestamp,
            interface_id: 0,
            link_type,
            captured_len: h.captured_len,
            original_len: h.original_len.max(h.captured_len),
            direction: Direction::Unknown,
            channel: None,
            rssi_dbm: None,
        }
    }

    /// Returns a copy with the given interface id.
    #[must_use]
    pub const fn with_interface(mut self, interface_id: u16) -> Self {
        self.interface_id = interface_id;
        self
    }

    /// Returns a copy with the given direction.
    #[must_use]
    pub const fn with_direction(mut self, direction: Direction) -> Self {
        self.direction = direction;
        self
    }

    /// Returns a copy with the given radio channel.
    #[must_use]
    pub const fn with_channel(mut self, channel: u16) -> Self {
        self.channel = Some(channel);
        self
    }

    /// Returns a copy with the given RSSI in dBm.
    #[must_use]
    pub const fn with_rssi_dbm(mut self, rssi_dbm: i8) -> Self {
        self.rssi_dbm = Some(rssi_dbm);
        self
    }

    /// Encodes the record (layout in the module documentation).
    #[must_use]
    pub fn encode(&self) -> [u8; META_RECORD_LEN] {
        let mut flags = self.direction.to_bits() << DIR_SHIFT;
        if self.channel.is_some() {
            flags |= FLAG_CHANNEL;
        }
        if self.rssi_dbm.is_some() {
            flags |= FLAG_RSSI;
        }
        let mut out = [0u8; META_RECORD_LEN];
        out[0] = META_VERSION;
        out[1] = flags;
        out[2] = self.rssi_dbm.unwrap_or(0).to_le_bytes()[0];
        // out[3] reserved = 0
        out[4..6].copy_from_slice(&self.interface_id.to_le_bytes());
        out[6..8].copy_from_slice(&self.link_type.to_u16().to_le_bytes());
        out[8..12].copy_from_slice(&self.timestamp.secs().to_le_bytes());
        out[12..16].copy_from_slice(&self.timestamp.subsec_nanos().to_le_bytes());
        out[16..20].copy_from_slice(&self.captured_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.original_len.to_le_bytes());
        out[24..26].copy_from_slice(&self.channel.unwrap_or(0).to_le_bytes());
        // out[26..28] reserved = 0
        out
    }

    /// Encodes into the start of `out` and returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out.len() < META_RECORD_LEN`.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let dst = out.get_mut(..META_RECORD_LEN).ok_or(Error::BufferTooSmall)?;
        dst.copy_from_slice(&self.encode());
        Ok(META_RECORD_LEN)
    }

    /// Decodes a record from the start of `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::UnsupportedMetaVersion`],
    /// [`Error::InvalidMetaFlags`], [`Error::InvalidSubsecond`],
    /// [`Error::OriginalBelowCaptured`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let b: [u8; META_RECORD_LEN] = array_at(bytes, 0).ok_or(Error::Truncated)?;
        if b[0] != META_VERSION {
            return Err(Error::UnsupportedMetaVersion);
        }
        let flags = b[1];
        if flags & !KNOWN_FLAGS != 0 || b[3] != 0 || b[26] != 0 || b[27] != 0 {
            return Err(Error::InvalidMetaFlags);
        }
        let direction =
            Direction::from_bits((flags & DIR_MASK) >> DIR_SHIFT).ok_or(Error::InvalidMetaFlags)?;
        let rssi = i8::from_le_bytes([b[2]]);
        let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let timestamp = Timestamp::new(u32_at(8), u32_at(12))?;
        let mut meta = Self::new(
            timestamp,
            LinkType::from_u16(u16_at(6)),
            u32_at(16),
            u32_at(20),
        )?;
        meta.interface_id = u16_at(4);
        meta.direction = direction;
        if flags & FLAG_CHANNEL != 0 {
            meta.channel = Some(u16_at(24));
        } else if u16_at(24) != 0 {
            return Err(Error::InvalidMetaFlags);
        }
        if flags & FLAG_RSSI != 0 {
            meta.rssi_dbm = Some(rssi);
        } else if rssi != 0 {
            return Err(Error::InvalidMetaFlags);
        }
        Ok(meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CaptureRecordMeta {
        CaptureRecordMeta::new(Timestamp::new(0x0102_0304, 5).unwrap(), LinkType::Ieee80211Radiotap, 100, 1500)
            .unwrap()
            .with_interface(3)
            .with_direction(Direction::Inbound)
            .with_channel(6)
            .with_rssi_dbm(-42)
    }

    #[test]
    fn known_encoding() {
        let bytes = sample().encode();
        // version 1; flags = channel(1) | rssi(2) | inbound(1 << 2 = 4) = 0x07;
        // rssi -42 = 0xD6 (256 - 42 = 214); reserved 0; interface 3; link 127 = 0x7F.
        assert_eq!(&bytes[0..8], &[1, 0x07, 0xD6, 0, 3, 0, 0x7F, 0]);
        assert_eq!(&bytes[8..12], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(&bytes[12..16], &[5, 0, 0, 0]);
        // 100 = 0x64; 1500 = 0x05DC.
        assert_eq!(&bytes[16..24], &[0x64, 0, 0, 0, 0xDC, 0x05, 0, 0]);
        assert_eq!(&bytes[24..28], &[6, 0, 0, 0]);
    }

    #[test]
    fn round_trip_with_and_without_options() {
        let full = sample();
        assert_eq!(CaptureRecordMeta::decode(&full.encode()), Ok(full));
        let bare = CaptureRecordMeta::new(Timestamp::ZERO, LinkType::Other(4000), 0, 0).unwrap();
        assert_eq!(CaptureRecordMeta::decode(&bare.encode()), Ok(bare));
        let out = bare.with_direction(Direction::Outbound).with_rssi_dbm(0);
        assert_eq!(CaptureRecordMeta::decode(&out.encode()), Ok(out));
    }

    #[test]
    fn new_rejects_original_below_captured() {
        assert_eq!(
            CaptureRecordMeta::new(Timestamp::ZERO, LinkType::Ethernet, 2, 1),
            Err(Error::OriginalBelowCaptured)
        );
    }

    #[test]
    fn decode_rejections() {
        let good = sample().encode();
        assert_eq!(CaptureRecordMeta::decode(&good[..27]), Err(Error::Truncated));
        let mut b = good;
        b[0] = 2;
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::UnsupportedMetaVersion));
        let mut b = good;
        b[1] |= 0x10;
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::InvalidMetaFlags));
        let mut b = good;
        b[1] |= 0x0C; // direction 3 is reserved
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::InvalidMetaFlags));
        let mut b = good;
        b[3] = 1;
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::InvalidMetaFlags));
        let mut b = good;
        b[27] = 1;
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::InvalidMetaFlags));
        let mut b = good;
        b[1] &= !FLAG_CHANNEL; // channel value present but flag clear
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::InvalidMetaFlags));
        let mut b = good;
        b[12..16].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::InvalidSubsecond));
        let mut b = good;
        b[20..24].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(CaptureRecordMeta::decode(&b), Err(Error::OriginalBelowCaptured));
    }

    #[test]
    fn encode_into_bounds() {
        let m = sample();
        let mut small = [0u8; META_RECORD_LEN - 1];
        assert_eq!(m.encode_into(&mut small), Err(Error::BufferTooSmall));
        let mut exact = [0u8; META_RECORD_LEN];
        assert_eq!(m.encode_into(&mut exact), Ok(META_RECORD_LEN));
        assert_eq!(exact, m.encode());
    }
}
