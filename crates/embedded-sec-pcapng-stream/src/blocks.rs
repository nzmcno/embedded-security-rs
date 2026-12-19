//! Typed, borrowed block views and their body parsers
//! (draft-ietf-opsawg-pcapng-06, sections 3.1, 4.1-4.8, 10.1).
//!
//! Parsers here are pure: they never touch the reader state. The reader
//! commits state changes (section, interface table) only after a block
//! parsed successfully.

use core::fmt;

use crate::endian::{pad4, Cursor, Endianness};
use crate::nrb::{split_records, NameRecords};
use crate::options::{Options, EPB_FLAGS, IF_TSOFFSET, IF_TSRESOL};
use crate::time::{InterfaceInfo, TsResolution};
use crate::{Error, Limits};

/// Section Header Block type code (`"\n\r\r\n"`, palindromic).
pub const BLOCK_TYPE_SHB: u32 = 0x0A0D_0D0A;
/// Interface Description Block type code.
pub const BLOCK_TYPE_IDB: u32 = 0x0000_0001;
/// Obsolete Packet Block type code (returned as [`Block::Unknown`]).
pub const BLOCK_TYPE_PACKET: u32 = 0x0000_0002;
/// Simple Packet Block type code.
pub const BLOCK_TYPE_SPB: u32 = 0x0000_0003;
/// Name Resolution Block type code.
pub const BLOCK_TYPE_NRB: u32 = 0x0000_0004;
/// Interface Statistics Block type code.
pub const BLOCK_TYPE_ISB: u32 = 0x0000_0005;
/// Enhanced Packet Block type code.
pub const BLOCK_TYPE_EPB: u32 = 0x0000_0006;
/// Decryption Secrets Block type code.
pub const BLOCK_TYPE_DSB: u32 = 0x0000_000A;
/// Custom Block that rewriters may copy.
pub const BLOCK_TYPE_CUSTOM_COPY: u32 = 0x0000_0BAD;
/// Custom Block that rewriters should not copy.
pub const BLOCK_TYPE_CUSTOM_NO_COPY: u32 = 0x4000_0BAD;

/// Minimum Block Total Length: type, length and trailing length.
pub const MIN_BLOCK_LEN: u32 = 12;

/// Fixed SHB body size: magic(4) + versions(4) + section length(8).
pub(crate) const SHB_FIXED_BODY: usize = 16;
const IDB_FIXED_BODY: usize = 8;
const EPB_FIXED_BODY: usize = 20;
const SPB_FIXED_BODY: usize = 4;
const ISB_FIXED_BODY: usize = 12;
const DSB_FIXED_BODY: usize = 8;

/// Block type code classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BlockType {
    /// Section Header Block.
    SectionHeader,
    /// Interface Description Block.
    InterfaceDescription,
    /// Obsolete Packet Block (not decoded).
    Packet,
    /// Simple Packet Block.
    SimplePacket,
    /// Name Resolution Block.
    NameResolution,
    /// Interface Statistics Block.
    InterfaceStatistics,
    /// Enhanced Packet Block.
    EnhancedPacket,
    /// Decryption Secrets Block.
    DecryptionSecrets,
    /// Custom Block (copyable, `0x00000BAD`).
    CustomCopy,
    /// Custom Block (do not copy, `0x40000BAD`).
    CustomNoCopy,
    /// Any other code (other standardized, experimental or local-use).
    Other(u32),
}

impl BlockType {
    /// Classifies a block type code.
    #[must_use]
    pub const fn from_code(code: u32) -> Self {
        match code {
            BLOCK_TYPE_SHB => Self::SectionHeader,
            BLOCK_TYPE_IDB => Self::InterfaceDescription,
            BLOCK_TYPE_PACKET => Self::Packet,
            BLOCK_TYPE_SPB => Self::SimplePacket,
            BLOCK_TYPE_NRB => Self::NameResolution,
            BLOCK_TYPE_ISB => Self::InterfaceStatistics,
            BLOCK_TYPE_EPB => Self::EnhancedPacket,
            BLOCK_TYPE_DSB => Self::DecryptionSecrets,
            BLOCK_TYPE_CUSTOM_COPY => Self::CustomCopy,
            BLOCK_TYPE_CUSTOM_NO_COPY => Self::CustomNoCopy,
            other => Self::Other(other),
        }
    }

    /// The numeric block type code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::SectionHeader => BLOCK_TYPE_SHB,
            Self::InterfaceDescription => BLOCK_TYPE_IDB,
            Self::Packet => BLOCK_TYPE_PACKET,
            Self::SimplePacket => BLOCK_TYPE_SPB,
            Self::NameResolution => BLOCK_TYPE_NRB,
            Self::InterfaceStatistics => BLOCK_TYPE_ISB,
            Self::EnhancedPacket => BLOCK_TYPE_EPB,
            Self::DecryptionSecrets => BLOCK_TYPE_DSB,
            Self::CustomCopy => BLOCK_TYPE_CUSTOM_COPY,
            Self::CustomNoCopy => BLOCK_TYPE_CUSTOM_NO_COPY,
            Self::Other(c) => c,
        }
    }

    /// `true` for codes with the most significant bit set (reserved for
    /// local use, draft section 3.1).
    #[must_use]
    pub const fn is_local_use(self) -> bool {
        self.code() & 0x8000_0000 != 0
    }
}

/// Section Length field of the SHB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SectionLength {
    /// `-1`: the section length is not specified.
    Unspecified,
    /// Length in octets of the section after the SHB (multiple of 4).
    Bytes(u64),
}

/// One parsed block, borrowing from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Block<'a> {
    /// Section Header Block.
    SectionHeader(SectionHeader<'a>),
    /// Interface Description Block.
    InterfaceDescription(InterfaceDescription<'a>),
    /// Enhanced Packet Block.
    EnhancedPacket(EnhancedPacket<'a>),
    /// Simple Packet Block.
    SimplePacket(SimplePacket<'a>),
    /// Name Resolution Block.
    NameResolution(NameResolution<'a>),
    /// Interface Statistics Block.
    InterfaceStatistics(InterfaceStatistics<'a>),
    /// Decryption Secrets Block (type and lengths only).
    DecryptionSecrets(DecryptionSecrets),
    /// Any other block (custom, obsolete, experimental, local use),
    /// preserved by type, length and body.
    Unknown(UnknownBlock<'a>),
}

impl Block<'_> {
    /// Block type of this block.
    #[must_use]
    pub const fn block_type(&self) -> BlockType {
        match self {
            Self::SectionHeader(_) => BlockType::SectionHeader,
            Self::InterfaceDescription(_) => BlockType::InterfaceDescription,
            Self::EnhancedPacket(_) => BlockType::EnhancedPacket,
            Self::SimplePacket(_) => BlockType::SimplePacket,
            Self::NameResolution(_) => BlockType::NameResolution,
            Self::InterfaceStatistics(_) => BlockType::InterfaceStatistics,
            Self::DecryptionSecrets(_) => BlockType::DecryptionSecrets,
            Self::Unknown(u) => BlockType::from_code(u.block_type),
        }
    }
}

/// Redacted placeholder for byte content in `Debug` output.
struct Redacted(usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} octets redacted>", self.0)
    }
}

/// Section Header Block view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SectionHeader<'a> {
    /// Byte order of this section.
    pub endianness: Endianness,
    /// Major version (always 1 when parsed successfully).
    pub major_version: u16,
    /// Minor version (0 or 2; readers treat 2 as 0, draft 4.1).
    pub minor_version: u16,
    /// Section Length.
    pub section_length: SectionLength,
    /// Options (`shb_hardware` = 2, `shb_os` = 3, `shb_userappl` = 4, ...).
    pub options: Options<'a>,
}

/// Interface Description Block view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InterfaceDescription<'a> {
    /// Interface ID assigned to this IDB within the section (0-based).
    pub interface_id: u32,
    /// Metadata derived from the fixed fields and `if_tsresol`/`if_tsoffset`.
    pub info: InterfaceInfo,
    /// All options, including unknown codes.
    pub options: Options<'a>,
}

/// Enhanced Packet Block view. `Debug` redacts packet data.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EnhancedPacket<'a> {
    /// Interface ID (validated against the section's interface table).
    pub interface_id: u32,
    /// Metadata of the referenced interface.
    pub interface: InterfaceInfo,
    /// Raw 64-bit timestamp in units of the interface resolution.
    pub timestamp: u64,
    /// Captured Packet Length (length of `data`).
    pub captured_len: u32,
    /// Original Packet Length on the wire.
    pub original_len: u32,
    /// Captured packet data without padding.
    pub data: &'a [u8],
    /// Options (`epb_flags` = 2, `epb_hash` = 3, ...).
    pub options: Options<'a>,
}

impl EnhancedPacket<'_> {
    /// Timestamp in nanoseconds since 1970-01-01 UTC (see
    /// [`InterfaceInfo::timestamp_ns`]).
    pub fn timestamp_ns(&self) -> Result<u64, Error> {
        self.interface.timestamp_ns(self.timestamp)
    }

    /// `epb_flags` word if present with the correct length (4 octets).
    #[must_use]
    pub fn flags(&self) -> Option<u32> {
        let v = self.options.first(EPB_FLAGS)?;
        let b: [u8; 4] = v.try_into().ok()?;
        Some(self.options.endianness().u32(b))
    }

    /// `true` if the packet was truncated by the capture (captured length
    /// smaller than original length).
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.captured_len < self.original_len
    }
}

impl fmt::Debug for EnhancedPacket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnhancedPacket")
            .field("interface_id", &self.interface_id)
            .field("timestamp", &self.timestamp)
            .field("captured_len", &self.captured_len)
            .field("original_len", &self.original_len)
            .field("data", &Redacted(self.data.len()))
            .field("options", &self.options)
            .finish()
    }
}

/// Simple Packet Block view. `Debug` redacts packet data.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SimplePacket<'a> {
    /// Metadata of interface 0 (the implicit SPB interface).
    pub interface: InterfaceInfo,
    /// Original Packet Length on the wire.
    pub original_len: u32,
    /// Packet data: `min(original_len, snap_len)` octets (snap_len 0 = no limit).
    pub data: &'a [u8],
}

impl fmt::Debug for SimplePacket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimplePacket")
            .field("original_len", &self.original_len)
            .field("data", &Redacted(self.data.len()))
            .finish()
    }
}

/// Name Resolution Block view. `Debug` redacts addresses and names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NameResolution<'a> {
    /// Validated records (excluding `nrb_record_end`).
    pub records: NameRecords<'a>,
    /// Options (`ns_dnsname` = 2, `ns_dnsIP4addr` = 3, `ns_dnsIP6addr` = 4).
    pub options: Options<'a>,
}

/// Interface Statistics Block view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InterfaceStatistics<'a> {
    /// Interface ID (validated against the section's interface table).
    pub interface_id: u32,
    /// Metadata of the referenced interface.
    pub interface: InterfaceInfo,
    /// Raw 64-bit timestamp in units of the interface resolution.
    pub timestamp: u64,
    /// Options (`isb_starttime` = 2 ... `isb_usrdeliv` = 8).
    pub options: Options<'a>,
}

impl InterfaceStatistics<'_> {
    /// Timestamp in nanoseconds since 1970-01-01 UTC.
    pub fn timestamp_ns(&self) -> Result<u64, Error> {
        self.interface.timestamp_ns(self.timestamp)
    }
}

/// Secrets Type codes of the Decryption Secrets Block (draft 4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecretsType {
    /// SSH key log (`0x5353484B`).
    SshKeyLog,
    /// TLS key log (`0x544C534B`).
    TlsKeyLog,
    /// OPC UA key log (`0x55414B4C`).
    OpcUaKeyLog,
    /// WireGuard key log (`0x57474B4C`).
    WireGuardKeyLog,
    /// Zigbee NWK key (`0x5A4E574B`).
    ZigbeeNwkKey,
    /// Zigbee APS key (`0x5A415053`).
    ZigbeeApsKey,
    /// ESP security association keys (`0x45535053`).
    EspSaKeys,
    /// Unassigned code.
    Unknown(u32),
}

impl SecretsType {
    /// Maps a Secrets Type code.
    #[must_use]
    pub const fn from_code(code: u32) -> Self {
        match code {
            0x5353_484B => Self::SshKeyLog,
            0x544C_534B => Self::TlsKeyLog,
            0x5541_4B4C => Self::OpcUaKeyLog,
            0x5747_4B4C => Self::WireGuardKeyLog,
            0x5A4E_574B => Self::ZigbeeNwkKey,
            0x5A41_5053 => Self::ZigbeeApsKey,
            0x4553_5053 => Self::EspSaKeys,
            other => Self::Unknown(other),
        }
    }
}

/// Decryption Secrets Block summary.
///
/// Deliberately holds **no** reference to the secrets or the options: only
/// the type and lengths are exposed, so neither `Debug` nor any accessor can
/// leak key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DecryptionSecrets {
    /// Secrets Type.
    pub secrets_type: SecretsType,
    /// Secrets Length (unpadded) in octets.
    pub secrets_len: u32,
    /// Block Total Length.
    pub total_len: u32,
}

/// A block this crate does not decode, preserved by type and length.
/// `Debug` redacts the body.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownBlock<'a> {
    /// Block type code.
    pub block_type: u32,
    /// Block Total Length.
    pub total_len: u32,
    /// Block body (between the leading length and the trailing length).
    pub body: &'a [u8],
}

impl UnknownBlock<'_> {
    /// `true` for the two Custom Block type codes (draft 4.8).
    #[must_use]
    pub const fn is_custom(&self) -> bool {
        matches!(self.block_type, BLOCK_TYPE_CUSTOM_COPY | BLOCK_TYPE_CUSTOM_NO_COPY)
    }
}

impl fmt::Debug for UnknownBlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnknownBlock")
            .field("block_type", &format_args!("{:#010x}", self.block_type))
            .field("total_len", &self.total_len)
            .field("body", &Redacted(self.body.len()))
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Body parsers. `body` excludes the 8-octet header and the trailing length.
// ---------------------------------------------------------------------------

const fn too_short(block_type: u32, total_len: u32) -> Error {
    Error::BlockTooShort { block_type, total_len }
}

fn lookup(interfaces: &[InterfaceInfo], id: u32) -> Result<InterfaceInfo, Error> {
    let idx = usize::try_from(id).map_err(|_| Error::UnknownInterface(id))?;
    interfaces.get(idx).copied().ok_or(Error::UnknownInterface(id))
}

/// Parses an SHB body whose byte order was already detected.
pub(crate) fn parse_shb<'a>(
    body: &'a [u8],
    e: Endianness,
    total_len: u32,
    limits: &Limits,
) -> Result<SectionHeader<'a>, Error> {
    let short = too_short(BLOCK_TYPE_SHB, total_len);
    if body.len() < SHB_FIXED_BODY {
        return Err(short);
    }
    let mut c = Cursor::new(body, e);
    let _magic = c.u32().ok_or(short)?;
    let major = c.u16().ok_or(short)?;
    let minor = c.u16().ok_or(short)?;
    if major != 1 || !(minor == 0 || minor == 2) {
        return Err(Error::UnsupportedVersion { major, minor });
    }
    let raw_len = c.u64().ok_or(short)?;
    let section_length = if raw_len == u64::MAX {
        SectionLength::Unspecified
    } else if raw_len > i64::MAX as u64 || raw_len % 4 != 0 {
        // Negative values other than -1, or unaligned lengths.
        return Err(Error::InvalidSectionLength);
    } else {
        SectionLength::Bytes(raw_len)
    };
    let options = Options::parse(c.rest(), e, limits.max_options)?;
    Ok(SectionHeader { endianness: e, major_version: major, minor_version: minor, section_length, options })
}

/// Parses an IDB body. `interface_id` is the index it will receive.
pub(crate) fn parse_idb<'a>(
    body: &'a [u8],
    e: Endianness,
    total_len: u32,
    interface_id: u32,
    limits: &Limits,
) -> Result<InterfaceDescription<'a>, Error> {
    let short = too_short(BLOCK_TYPE_IDB, total_len);
    if body.len() < IDB_FIXED_BODY {
        return Err(short);
    }
    let mut c = Cursor::new(body, e);
    let link_type = c.u16().ok_or(short)?;
    let _reserved = c.u16().ok_or(short)?;
    let snap_len = c.u32().ok_or(short)?;
    let options = Options::parse(c.rest(), e, limits.max_options)?;

    let mut ts_resolution = TsResolution::MICROSECONDS;
    let mut ts_offset_s: i64 = 0;
    let mut seen_resol = false;
    let mut seen_offset = false;
    for opt in options.iter() {
        let len = u16::try_from(opt.value.len()).unwrap_or(u16::MAX);
        if opt.code == IF_TSRESOL && !seen_resol {
            let [b] = opt.value else {
                return Err(Error::InvalidOptionLength { code: IF_TSRESOL, len });
            };
            ts_resolution = TsResolution::from_byte(*b);
            seen_resol = true;
        } else if opt.code == IF_TSOFFSET && !seen_offset {
            let raw: [u8; 8] = opt
                .value
                .try_into()
                .map_err(|_| Error::InvalidOptionLength { code: IF_TSOFFSET, len })?;
            // Signed 64-bit seconds in section byte order (two's complement).
            ts_offset_s = i64::from_ne_bytes(e.u64(raw).to_ne_bytes());
            seen_offset = true;
        }
    }
    Ok(InterfaceDescription {
        interface_id,
        info: InterfaceInfo::new(link_type, snap_len, ts_resolution, ts_offset_s),
        options,
    })
}

/// Parses an EPB body against the active interface table.
pub(crate) fn parse_epb<'a>(
    body: &'a [u8],
    e: Endianness,
    total_len: u32,
    interfaces: &[InterfaceInfo],
    limits: &Limits,
) -> Result<EnhancedPacket<'a>, Error> {
    let short = too_short(BLOCK_TYPE_EPB, total_len);
    if body.len() < EPB_FIXED_BODY {
        return Err(short);
    }
    let mut c = Cursor::new(body, e);
    let interface_id = c.u32().ok_or(short)?;
    let ts_hi = c.u32().ok_or(short)?;
    let ts_lo = c.u32().ok_or(short)?;
    let captured_len = c.u32().ok_or(short)?;
    let original_len = c.u32().ok_or(short)?;
    let interface = lookup(interfaces, interface_id)?;

    let exceeds = Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_EPB, len: captured_len };
    let cap = usize::try_from(captured_len).map_err(|_| exceeds)?;
    let padded = pad4(cap).ok_or(exceeds)?;
    let data_padded = c.take(padded).ok_or(exceeds)?;
    let data = data_padded.get(..cap).ok_or(exceeds)?;
    let options = Options::parse(c.rest(), e, limits.max_options)?;
    Ok(EnhancedPacket {
        interface_id,
        interface,
        timestamp: (u64::from(ts_hi) << 32) | u64::from(ts_lo),
        captured_len,
        original_len,
        data,
        options,
    })
}

/// Parses an SPB body; it implicitly refers to interface 0.
pub(crate) fn parse_spb<'a>(
    body: &'a [u8],
    e: Endianness,
    total_len: u32,
    interfaces: &[InterfaceInfo],
) -> Result<SimplePacket<'a>, Error> {
    let short = too_short(BLOCK_TYPE_SPB, total_len);
    if body.len() < SPB_FIXED_BODY {
        return Err(short);
    }
    let mut c = Cursor::new(body, e);
    let original_len = c.u32().ok_or(short)?;
    let interface = lookup(interfaces, 0)?;
    // Draft 4.4: data length = min(original length, snaplen); snaplen 0 = no limit.
    let data_len = if interface.snap_len == 0 {
        original_len
    } else {
        original_len.min(interface.snap_len)
    };
    let exceeds = Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_SPB, len: data_len };
    let n = usize::try_from(data_len).map_err(|_| exceeds)?;
    let data = c.rest().get(..n).ok_or(exceeds)?;
    Ok(SimplePacket { interface, original_len, data })
}

/// Parses an NRB body.
pub(crate) fn parse_nrb<'a>(body: &'a [u8], e: Endianness, limits: &Limits) -> Result<NameResolution<'a>, Error> {
    let (count, records, opts) = split_records(body, e, limits.max_name_records)?;
    let options = Options::parse(opts, e, limits.max_options)?;
    Ok(NameResolution { records: NameRecords::new(records, e, count), options })
}

/// Parses an ISB body against the active interface table.
pub(crate) fn parse_isb<'a>(
    body: &'a [u8],
    e: Endianness,
    total_len: u32,
    interfaces: &[InterfaceInfo],
    limits: &Limits,
) -> Result<InterfaceStatistics<'a>, Error> {
    let short = too_short(BLOCK_TYPE_ISB, total_len);
    if body.len() < ISB_FIXED_BODY {
        return Err(short);
    }
    let mut c = Cursor::new(body, e);
    let interface_id = c.u32().ok_or(short)?;
    let ts_hi = c.u32().ok_or(short)?;
    let ts_lo = c.u32().ok_or(short)?;
    let interface = lookup(interfaces, interface_id)?;
    let options = Options::parse(c.rest(), e, limits.max_options)?;
    Ok(InterfaceStatistics {
        interface_id,
        interface,
        timestamp: (u64::from(ts_hi) << 32) | u64::from(ts_lo),
        options,
    })
}

/// Parses a DSB body, validating structure without retaining secrets.
pub(crate) fn parse_dsb(body: &[u8], e: Endianness, total_len: u32, limits: &Limits) -> Result<DecryptionSecrets, Error> {
    let short = too_short(BLOCK_TYPE_DSB, total_len);
    if body.len() < DSB_FIXED_BODY {
        return Err(short);
    }
    let mut c = Cursor::new(body, e);
    let secrets_type = c.u32().ok_or(short)?;
    let secrets_len = c.u32().ok_or(short)?;
    let exceeds = Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_DSB, len: secrets_len };
    let n = usize::try_from(secrets_len).map_err(|_| exceeds)?;
    let padded = pad4(n).ok_or(exceeds)?;
    // Skip the secrets without keeping a reference to them.
    c.take(padded).ok_or(exceeds)?;
    // Options are validated for structural integrity but not exposed.
    Options::parse(c.rest(), e, limits.max_options)?;
    Ok(DecryptionSecrets { secrets_type: SecretsType::from_code(secrets_type), secrets_len, total_len })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_type_round_trip() {
        for code in [
            BLOCK_TYPE_SHB,
            BLOCK_TYPE_IDB,
            BLOCK_TYPE_PACKET,
            BLOCK_TYPE_SPB,
            BLOCK_TYPE_NRB,
            BLOCK_TYPE_ISB,
            BLOCK_TYPE_EPB,
            BLOCK_TYPE_DSB,
            BLOCK_TYPE_CUSTOM_COPY,
            BLOCK_TYPE_CUSTOM_NO_COPY,
            7,
            0x8000_0001,
        ] {
            assert_eq!(BlockType::from_code(code).code(), code);
        }
        assert!(BlockType::from_code(0x8000_0001).is_local_use());
        assert!(!BlockType::from_code(BLOCK_TYPE_EPB).is_local_use());
        assert_eq!(BlockType::from_code(7), BlockType::Other(7));
    }

    #[test]
    fn secrets_type_codes() {
        // 0x544C534B is ASCII "TLSK", 0x5353484B is "SSHK" (draft 4.7).
        assert_eq!(SecretsType::from_code(u32::from_be_bytes(*b"TLSK")), SecretsType::TlsKeyLog);
        assert_eq!(SecretsType::from_code(u32::from_be_bytes(*b"SSHK")), SecretsType::SshKeyLog);
        assert_eq!(SecretsType::from_code(1), SecretsType::Unknown(1));
    }

    #[test]
    fn dsb_body_is_not_retained() {
        let limits = Limits::DEFAULT;
        // type TLSK (LE), len 5, 5 secret-ish octets + 3 pad, no options.
        let mut body = [0u8; 16];
        body[..4].copy_from_slice(&0x544C_534Bu32.to_le_bytes());
        body[4..8].copy_from_slice(&5u32.to_le_bytes());
        body[8..13].copy_from_slice(b"KEY!!");
        let d = parse_dsb(&body, Endianness::Little, 28, &limits).unwrap();
        assert_eq!(d.secrets_type, SecretsType::TlsKeyLog);
        assert_eq!(d.secrets_len, 5);
        let s = std::format!("{d:?}");
        assert!(!s.contains("KEY"));
        assert!(!s.contains("75")); // 'K' as decimal octet
    }

    #[test]
    fn dsb_secrets_length_exceeds() {
        let limits = Limits::DEFAULT;
        let mut body = [0u8; 12];
        body[4..8].copy_from_slice(&5u32.to_le_bytes()); // needs 8 padded, 4 available
        assert_eq!(
            parse_dsb(&body, Endianness::Little, 24, &limits),
            Err(Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_DSB, len: 5 })
        );
    }

    #[test]
    fn spb_snaplen_rules() {
        let info = InterfaceInfo::new(1, 4, TsResolution::MICROSECONDS, 0);
        // original 10, snaplen 4 -> 4 data octets.
        let body = [10, 0, 0, 0, 1, 2, 3, 4];
        let p = parse_spb(&body, Endianness::Little, 24, &[info]).unwrap();
        assert_eq!(p.data, &[1, 2, 3, 4]);
        // No interface -> unknown interface 0.
        assert_eq!(parse_spb(&body, Endianness::Little, 24, &[]), Err(Error::UnknownInterface(0)));
        // snaplen 0 = no limit: original 10 does not fit 4 octets.
        let unlimited = InterfaceInfo::new(1, 0, TsResolution::MICROSECONDS, 0);
        assert_eq!(
            parse_spb(&body, Endianness::Little, 24, &[unlimited]),
            Err(Error::PayloadExceedsBlock { block_type: BLOCK_TYPE_SPB, len: 10 })
        );
    }

    #[test]
    fn idb_option_length_errors() {
        let limits = Limits::DEFAULT;
        // link 1, reserved, snaplen 0, if_tsresol with length 2.
        let body = [1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 0, 6, 6, 0, 0];
        assert_eq!(
            parse_idb(&body, Endianness::Little, 28, 0, &limits),
            Err(Error::InvalidOptionLength { code: IF_TSRESOL, len: 2 })
        );
        // if_tsoffset with length 4.
        let body = [1, 0, 0, 0, 0, 0, 0, 0, 14, 0, 4, 0, 1, 0, 0, 0];
        assert_eq!(
            parse_idb(&body, Endianness::Little, 28, 0, &limits),
            Err(Error::InvalidOptionLength { code: IF_TSOFFSET, len: 4 })
        );
    }

    #[test]
    fn idb_tsoffset_negative_big_endian() {
        let limits = Limits::DEFAULT;
        // BE: link 1, reserved, snaplen 0, if_tsoffset = -2.
        let mut body = [0u8; 20];
        body[..8].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        body[8..12].copy_from_slice(&[0, 14, 0, 8]);
        body[12..20].copy_from_slice(&(-2i64).to_be_bytes());
        let idb = parse_idb(&body, Endianness::Big, 32, 3, &limits).unwrap();
        assert_eq!(idb.interface_id, 3);
        assert_eq!(idb.info.ts_offset_s, -2);
        assert_eq!(idb.info.link_type, 1);
    }

    #[test]
    fn debug_redacts_unknown_body() {
        let u = UnknownBlock { block_type: 0x8000_0000, total_len: 16, body: b"ABCD" };
        let s = std::format!("{u:?}");
        assert!(s.contains("0x80000000"));
        assert!(!s.contains("65")); // 'A'
        assert!(s.contains("redacted"));
    }
}
