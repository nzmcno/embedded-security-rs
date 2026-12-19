//! Classic pcap file header and record header codecs.
//!
//! Layout per draft-ietf-opsawg-pcap §4 and §5 (paraphrased):
//!
//! File header, 24 bytes, all fields in the writer's byte order:
//! `magic u32 | major u16 | minor u16 | reserved1 u32 | reserved2 u32 | snaplen u32 | linktype u32`.
//!
//! Record header, 16 bytes: `secs u32 | subsec u32 | captured_len u32 | original_len u32`.

use crate::{Error, LinkType, LinkTypeField, Timestamp};

/// Size of the classic pcap file header in bytes.
pub const FILE_HEADER_LEN: usize = 24;
/// Size of a classic pcap record header in bytes.
pub const RECORD_HEADER_LEN: usize = 16;
/// Magic number for microsecond timestamps.
pub const MAGIC_MICROS: u32 = 0xA1B2_C3D4;
/// Magic number for nanosecond timestamps.
pub const MAGIC_NANOS: u32 = 0xA1B2_3C4D;
/// The only supported major version.
pub const VERSION_MAJOR: u16 = 2;
/// The only supported minor version.
pub const VERSION_MINOR: u16 = 4;
/// Conventional "no practical limit" SnapLen used by common tools.
pub const DEFAULT_SNAPLEN: u32 = 262_144;

/// Byte order of all multi-byte fields in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Endianness {
    /// Little-endian (the native order of ESP32, ARM Cortex-M, RISC-V and x86 hosts).
    #[default]
    Little,
    /// Big-endian.
    Big,
}

impl Endianness {
    pub(crate) const fn u16_bytes(self, v: u16) -> [u8; 2] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    pub(crate) const fn u32_bytes(self, v: u32) -> [u8; 4] {
        match self {
            Self::Little => v.to_le_bytes(),
            Self::Big => v.to_be_bytes(),
        }
    }

    pub(crate) const fn read_u16(self, b: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        }
    }

    pub(crate) const fn read_u32(self, b: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }
}

/// Unit of the sub-second timestamp field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TimestampResolution {
    /// Microseconds (magic `0xA1B2C3D4`).
    #[default]
    Micro,
    /// Nanoseconds (magic `0xA1B23C4D`).
    Nano,
}

impl TimestampResolution {
    /// The magic number announcing this resolution.
    #[must_use]
    pub const fn magic(self) -> u32 {
        match self {
            Self::Micro => MAGIC_MICROS,
            Self::Nano => MAGIC_NANOS,
        }
    }

    /// Encodes the sub-second part of `ts` (microseconds are truncated).
    #[must_use]
    pub const fn encode_subsec(self, ts: Timestamp) -> u32 {
        match self {
            Self::Micro => ts.subsec_micros(),
            Self::Nano => ts.subsec_nanos(),
        }
    }

    /// Decodes a record timestamp.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSubsecond`] if `subsec` is `>= 1_000_000` (µs) or
    /// `>= 1_000_000_000` (ns).
    pub const fn decode(self, secs: u32, subsec: u32) -> Result<Timestamp, Error> {
        match self {
            Self::Micro => {
                if subsec >= 1_000_000 {
                    return Err(Error::InvalidSubsecond);
                }
                // < 1e6 * 1e3 = 1e9, fits u32.
                Timestamp::new(secs, subsec * 1_000)
            }
            Self::Nano => Timestamp::new(secs, subsec),
        }
    }
}

/// Reads a fixed-size array at `offset`, or `None` if out of range.
pub(crate) fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    let slice = bytes.get(offset..end)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Some(out)
}

/// Classic pcap file (global) header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PcapHeader {
    endianness: Endianness,
    resolution: TimestampResolution,
    snaplen: u32,
    link: LinkTypeField,
}

impl PcapHeader {
    /// Creates a little-endian, microsecond header.
    ///
    /// # Errors
    ///
    /// [`Error::ZeroSnaplen`] if `snaplen == 0`.
    pub const fn new(link_type: LinkType, snaplen: u32) -> Result<Self, Error> {
        if snaplen == 0 {
            return Err(Error::ZeroSnaplen);
        }
        Ok(Self {
            endianness: Endianness::Little,
            resolution: TimestampResolution::Micro,
            snaplen,
            link: LinkTypeField::new(link_type),
        })
    }

    /// Returns a copy with the given byte order.
    #[must_use]
    pub const fn with_endianness(mut self, endianness: Endianness) -> Self {
        self.endianness = endianness;
        self
    }

    /// Returns a copy with the given timestamp resolution.
    #[must_use]
    pub const fn with_resolution(mut self, resolution: TimestampResolution) -> Self {
        self.resolution = resolution;
        self
    }

    /// Returns a copy with the given LinkType field (e.g. to declare an FCS length).
    #[must_use]
    pub const fn with_link_field(mut self, link: LinkTypeField) -> Self {
        self.link = link;
        self
    }

    /// Byte order.
    #[must_use]
    pub const fn endianness(&self) -> Endianness {
        self.endianness
    }

    /// Timestamp resolution.
    #[must_use]
    pub const fn resolution(&self) -> TimestampResolution {
        self.resolution
    }

    /// Maximum stored bytes per record (never zero).
    #[must_use]
    pub const fn snaplen(&self) -> u32 {
        self.snaplen
    }

    /// Link-layer type.
    #[must_use]
    pub const fn link_type(&self) -> LinkType {
        self.link.link_type()
    }

    /// Full LinkType/additional-information field.
    #[must_use]
    pub const fn link_field(&self) -> LinkTypeField {
        self.link
    }

    /// Encodes the 24-byte header. Reserved words are written as zero.
    #[must_use]
    pub fn encode(&self) -> [u8; FILE_HEADER_LEN] {
        let e = self.endianness;
        let mut out = [0u8; FILE_HEADER_LEN];
        out[0..4].copy_from_slice(&e.u32_bytes(self.resolution.magic()));
        out[4..6].copy_from_slice(&e.u16_bytes(VERSION_MAJOR));
        out[6..8].copy_from_slice(&e.u16_bytes(VERSION_MINOR));
        // 8..16: reserved1 and reserved2 stay zero.
        out[16..20].copy_from_slice(&e.u32_bytes(self.snaplen));
        out[20..24].copy_from_slice(&e.u32_bytes(self.link.to_u32()));
        out
    }

    /// Parses and validates a file header from the start of `bytes`.
    ///
    /// Reserved words are ignored, as the format requires of readers.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::BadMagic`], [`Error::UnsupportedVersion`],
    /// [`Error::ZeroSnaplen`], [`Error::ReservedLinkTypeBits`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let magic_bytes: [u8; 4] = array_at(bytes, 0).ok_or(Error::Truncated)?;
        let (endianness, resolution) = detect_magic(magic_bytes).ok_or(Error::BadMagic)?;
        let field = |off: usize| array_at::<4>(bytes, off).ok_or(Error::Truncated);
        let half = |off: usize| array_at::<2>(bytes, off).ok_or(Error::Truncated);
        let major = endianness.read_u16(half(4)?);
        let minor = endianness.read_u16(half(6)?);
        let snaplen = endianness.read_u32(field(16)?);
        let link_raw = endianness.read_u32(field(20)?);
        if major != VERSION_MAJOR || minor != VERSION_MINOR {
            return Err(Error::UnsupportedVersion { major, minor });
        }
        if snaplen == 0 {
            return Err(Error::ZeroSnaplen);
        }
        let link = LinkTypeField::from_u32(link_raw)?;
        Ok(Self {
            endianness,
            resolution,
            snaplen,
            link,
        })
    }
}

/// Identifies byte order and resolution from the first four bytes.
fn detect_magic(b: [u8; 4]) -> Option<(Endianness, TimestampResolution)> {
    match (u32::from_le_bytes(b), u32::from_be_bytes(b)) {
        (MAGIC_MICROS, _) => Some((Endianness::Little, TimestampResolution::Micro)),
        (MAGIC_NANOS, _) => Some((Endianness::Little, TimestampResolution::Nano)),
        (_, MAGIC_MICROS) => Some((Endianness::Big, TimestampResolution::Micro)),
        (_, MAGIC_NANOS) => Some((Endianness::Big, TimestampResolution::Nano)),
        _ => None,
    }
}

/// A classic pcap record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordHeader {
    /// Capture time.
    pub timestamp: Timestamp,
    /// Number of packet bytes stored in the file.
    pub captured_len: u32,
    /// Length of the packet on the wire / air before truncation.
    pub original_len: u32,
}

impl RecordHeader {
    /// Returns `true` if the stored data is shorter than the original packet.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.original_len > self.captured_len
    }

    /// Encodes the 16-byte record header for the given file header settings.
    #[must_use]
    pub fn encode(&self, file: &PcapHeader) -> [u8; RECORD_HEADER_LEN] {
        let e = file.endianness();
        let mut out = [0u8; RECORD_HEADER_LEN];
        out[0..4].copy_from_slice(&e.u32_bytes(self.timestamp.secs()));
        out[4..8].copy_from_slice(&e.u32_bytes(file.resolution().encode_subsec(self.timestamp)));
        out[8..12].copy_from_slice(&e.u32_bytes(self.captured_len));
        out[12..16].copy_from_slice(&e.u32_bytes(self.original_len));
        out
    }

    /// Parses a record header from the start of `bytes`.
    ///
    /// Only field-level checks are made here (sub-second range); length
    /// checks against SnapLen are done by [`PcapReader`](crate::PcapReader).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::InvalidSubsecond`].
    pub fn parse(bytes: &[u8], file: &PcapHeader) -> Result<Self, Error> {
        let e = file.endianness();
        let field = |off: usize| array_at::<4>(bytes, off).ok_or(Error::Truncated);
        let secs = e.read_u32(field(0)?);
        let subsec = e.read_u32(field(4)?);
        let captured_len = e.read_u32(field(8)?);
        let original_len = e.read_u32(field(12)?);
        let timestamp = file.resolution().decode(secs, subsec)?;
        Ok(Self {
            timestamp,
            captured_len,
            original_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethernet_le_micro_known_bytes() {
        // Hand-derived from draft-ietf-opsawg-pcap §4:
        // magic 0xA1B2C3D4 LE = D4 C3 B2 A1; major 2 = 02 00; minor 4 = 04 00;
        // reserved 8 x 00; snaplen 65535 = FF FF 00 00; linktype 1 = 01 00 00 00.
        let h = PcapHeader::new(LinkType::Ethernet, 65_535).unwrap();
        let expected: [u8; 24] = [
            0xD4, 0xC3, 0xB2, 0xA1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        assert_eq!(h.encode(), expected);
    }

    #[test]
    fn radiotap_be_nano_known_bytes() {
        // magic 0xA1B23C4D BE = A1 B2 3C 4D; 2.4 BE = 00 02 00 04;
        // snaplen 2048 = 00 00 08 00; linktype 127 = 00 00 00 7F.
        let h = PcapHeader::new(LinkType::Ieee80211Radiotap, 2048)
            .unwrap()
            .with_endianness(Endianness::Big)
            .with_resolution(TimestampResolution::Nano);
        let expected: [u8; 24] = [
            0xA1, 0xB2, 0x3C, 0x4D, 0x00, 0x02, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x00,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x7F,
        ];
        assert_eq!(h.encode(), expected);
    }

    #[test]
    fn header_round_trip_all_combinations() {
        for e in [Endianness::Little, Endianness::Big] {
            for r in [TimestampResolution::Micro, TimestampResolution::Nano] {
                let h = PcapHeader::new(LinkType::BluetoothLeLl, 300)
                    .unwrap()
                    .with_endianness(e)
                    .with_resolution(r);
                assert_eq!(PcapHeader::parse(&h.encode()), Ok(h));
            }
        }
    }

    #[test]
    fn zero_snaplen_rejected() {
        assert_eq!(PcapHeader::new(LinkType::Ethernet, 0), Err(Error::ZeroSnaplen));
        let mut bytes = PcapHeader::new(LinkType::Ethernet, 1).unwrap().encode();
        bytes[16] = 0;
        assert_eq!(PcapHeader::parse(&bytes), Err(Error::ZeroSnaplen));
    }

    #[test]
    fn bad_magic_and_truncation() {
        assert_eq!(PcapHeader::parse(&[]), Err(Error::Truncated));
        assert_eq!(PcapHeader::parse(&[0xD4, 0xC3, 0xB2]), Err(Error::Truncated));
        assert_eq!(PcapHeader::parse(&[0; 24]), Err(Error::BadMagic));
        // pcapng section header block type is not classic pcap.
        assert_eq!(PcapHeader::parse(&[0x0A, 0x0D, 0x0D, 0x0A]), Err(Error::BadMagic));
        let bytes = PcapHeader::new(LinkType::Ethernet, 1).unwrap().encode();
        for len in 4..FILE_HEADER_LEN {
            assert_eq!(PcapHeader::parse(&bytes[..len]), Err(Error::Truncated), "len {len}");
        }
    }

    #[test]
    fn version_checked() {
        let mut bytes = PcapHeader::new(LinkType::Ethernet, 1).unwrap().encode();
        bytes[6] = 3; // minor 3, little-endian
        assert_eq!(
            PcapHeader::parse(&bytes),
            Err(Error::UnsupportedVersion { major: 2, minor: 3 })
        );
        bytes[6] = 4;
        bytes[4] = 1; // major 1
        assert_eq!(
            PcapHeader::parse(&bytes),
            Err(Error::UnsupportedVersion { major: 1, minor: 4 })
        );
    }

    #[test]
    fn reserved_words_ignored() {
        let mut bytes = PcapHeader::new(LinkType::Ethernet, 1).unwrap().encode();
        bytes[8..16].copy_from_slice(&[0xFF; 8]);
        assert!(PcapHeader::parse(&bytes).is_ok());
    }

    #[test]
    fn record_header_encode_parse() {
        let h = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let rec = RecordHeader {
            timestamp: Timestamp::new(10, 123_456_000).unwrap(),
            captured_len: 60,
            original_len: 1514,
        };
        let bytes = rec.encode(&h);
        // secs 10 LE = 0A 00 00 00; 123_456 us = 0x0001_E240 -> 40 E2 01 00.
        assert_eq!(&bytes[0..8], &[0x0A, 0, 0, 0, 0x40, 0xE2, 0x01, 0x00]);
        assert_eq!(RecordHeader::parse(&bytes, &h), Ok(rec));
        assert!(rec.is_truncated());
    }

    #[test]
    fn micro_resolution_truncates_nanos() {
        let h = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let rec = RecordHeader {
            timestamp: Timestamp::new(1, 999_999_999).unwrap(),
            captured_len: 0,
            original_len: 0,
        };
        let parsed = RecordHeader::parse(&rec.encode(&h), &h).unwrap();
        assert_eq!(parsed.timestamp.subsec_nanos(), 999_999_000);
    }

    #[test]
    fn subsecond_range_checked() {
        assert_eq!(TimestampResolution::Micro.decode(0, 999_999).map(|t| t.subsec_micros()), Ok(999_999));
        assert_eq!(TimestampResolution::Micro.decode(0, 1_000_000), Err(Error::InvalidSubsecond));
        assert!(TimestampResolution::Nano.decode(0, 999_999_999).is_ok());
        assert_eq!(TimestampResolution::Nano.decode(0, 1_000_000_000), Err(Error::InvalidSubsecond));
    }

    #[test]
    fn array_at_bounds() {
        let b = [1u8, 2, 3];
        assert_eq!(array_at::<2>(&b, 1), Some([2, 3]));
        assert_eq!(array_at::<2>(&b, 2), None);
        assert_eq!(array_at::<1>(&b, usize::MAX), None);
    }
}
