//! IEEE 802.15.4 MAC header (MHR) decoding.
//!
//! Sources (cited, paraphrased): IEEE Std 802.15.4-2006 §7.2.1 (general MAC
//! frame format), §7.2.1.1.5 (PAN ID compression), §7.6.2 (auxiliary security
//! header); IEEE Std 802.15.4-2015 §7.2.2 (frame control incl. sequence number
//! suppression and IE present), Table 7-2 (PAN ID field presence), §7.4.2
//! (header IE descriptor), §9.4 (auxiliary security header with frame counter
//! suppression).
//!
//! Field order in the MHR: frame control (2) | sequence number (0/1) |
//! destination PAN (0/2) | destination address (0/2/8) | source PAN (0/2) |
//! source address (0/2/8) | auxiliary security header (0/5..14) | header IEs.
//! All multi-octet fields are little-endian.

use crate::address::ExtendedAddress;
use crate::crc::crc16_kermit;
use crate::reader::Reader;
use crate::Error;

/// Upper bound on header IEs skipped in one IEEE 802.15.4-2015 frame.
pub const MAX_HEADER_IES: u8 = 16;

/// Header IE element ID "Header Termination 1": payload IEs follow.
const HT1: u16 = 0x7E;
/// Header IE element ID "Header Termination 2": the MAC payload follows.
const HT2: u16 = 0x7F;

/// Whether the caller's buffer ends with the 2-octet FCS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FcsMode {
    /// The buffer ends with the MAC payload (radio already stripped/checked the FCS).
    Absent,
    /// The last two octets are the FCS (little-endian CRC-16/KERMIT).
    Present,
}

/// Result of the FCS check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FcsStatus {
    /// The caller said there is no FCS in the buffer.
    NotPresent,
    /// The received FCS equals the computed CRC.
    Valid,
    /// The received FCS differs from the computed CRC; decoded fields may be corrupt.
    Mismatch {
        /// FCS read from the frame.
        received: u16,
        /// CRC computed over the MHR and MAC payload.
        computed: u16,
    },
}

/// MAC frame type (frame control bits 0..=2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `0b000` beacon.
    Beacon,
    /// `0b001` data.
    Data,
    /// `0b010` acknowledgment.
    Ack,
    /// `0b011` MAC command.
    MacCommand,
    /// `0b100` reserved.
    Reserved,
    /// `0b101` multipurpose (2015); different header layout, not decoded.
    Multipurpose,
    /// `0b110` fragment / Frak (2015); not decoded.
    Fragment,
    /// `0b111` extended (2015); not decoded.
    Extended,
}

impl FrameType {
    /// Decode from the low three bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b111 {
            0 => Self::Beacon,
            1 => Self::Data,
            2 => Self::Ack,
            3 => Self::MacCommand,
            4 => Self::Reserved,
            5 => Self::Multipurpose,
            6 => Self::Fragment,
            _ => Self::Extended,
        }
    }

    /// The 3-bit code point.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        match self {
            Self::Beacon => 0,
            Self::Data => 1,
            Self::Ack => 2,
            Self::MacCommand => 3,
            Self::Reserved => 4,
            Self::Multipurpose => 5,
            Self::Fragment => 6,
            Self::Extended => 7,
        }
    }
}

/// MAC frame version (frame control bits 12..=13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameVersion {
    /// `0b00` IEEE 802.15.4-2003 (used by most Zigbee data frames).
    Ieee2003,
    /// `0b01` IEEE 802.15.4-2006.
    Ieee2006,
    /// `0b10` IEEE 802.15.4-2015 and later.
    Ieee2015,
    /// `0b11` reserved.
    Reserved,
}

impl FrameVersion {
    /// Decode from the low two bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::Ieee2003,
            1 => Self::Ieee2006,
            2 => Self::Ieee2015,
            _ => Self::Reserved,
        }
    }
}

/// Addressing mode (frame control bits 10..=11 destination, 14..=15 source).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressingMode {
    /// `0b00` no address (and, under the 2003/2006 rules, no PAN ID).
    None,
    /// `0b01` reserved.
    Reserved,
    /// `0b10` 16-bit short address.
    Short,
    /// `0b11` 64-bit extended address.
    Extended,
}

impl AddressingMode {
    /// Decode from the low two bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::None,
            1 => Self::Reserved,
            2 => Self::Short,
            _ => Self::Extended,
        }
    }

    const fn is_present(self) -> bool {
        matches!(self, Self::Short | Self::Extended)
    }
}

/// The 16-bit MAC frame control field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameControl(u16);

impl FrameControl {
    /// Wrap a raw frame control value (already converted from little-endian).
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

    /// Frame type (bits 0..=2).
    #[must_use]
    pub const fn frame_type(self) -> FrameType {
        FrameType::from_bits((self.0 & 0b111) as u8)
    }

    /// Security Enabled (bit 3).
    #[must_use]
    pub const fn security_enabled(self) -> bool {
        self.bit(3)
    }

    /// Frame Pending (bit 4).
    #[must_use]
    pub const fn frame_pending(self) -> bool {
        self.bit(4)
    }

    /// Acknowledgment Request, AR (bit 5).
    #[must_use]
    pub const fn ack_request(self) -> bool {
        self.bit(5)
    }

    /// PAN ID Compression (bit 6).
    #[must_use]
    pub const fn pan_id_compression(self) -> bool {
        self.bit(6)
    }

    /// Sequence Number Suppression (bit 8; meaningful for frame version 2015 only).
    #[must_use]
    pub const fn sequence_number_suppression(self) -> bool {
        self.bit(8)
    }

    /// IE Present (bit 9; meaningful for frame version 2015 only).
    #[must_use]
    pub const fn ie_present(self) -> bool {
        self.bit(9)
    }

    /// Destination addressing mode (bits 10..=11).
    #[must_use]
    pub const fn dst_addressing_mode(self) -> AddressingMode {
        AddressingMode::from_bits(((self.0 >> 10) & 0b11) as u8)
    }

    /// Frame version (bits 12..=13).
    #[must_use]
    pub const fn frame_version(self) -> FrameVersion {
        FrameVersion::from_bits(((self.0 >> 12) & 0b11) as u8)
    }

    /// Source addressing mode (bits 14..=15).
    #[must_use]
    pub const fn src_addressing_mode(self) -> AddressingMode {
        AddressingMode::from_bits(((self.0 >> 14) & 0b11) as u8)
    }
}

/// A decoded MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MacAddress {
    /// 16-bit short address (network-assigned).
    Short(u16),
    /// 64-bit extended address (`Debug` redacted).
    Extended(ExtendedAddress),
}

/// Security level (auxiliary security header, security control bits 0..=2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityLevel {
    /// `0` no protection.
    None,
    /// `1` MIC-32, authentication only.
    Mic32,
    /// `2` MIC-64, authentication only.
    Mic64,
    /// `3` MIC-128, authentication only.
    Mic128,
    /// `4` encryption without authentication (removed in IEEE 802.15.4-2015).
    Enc,
    /// `5` ENC-MIC-32.
    EncMic32,
    /// `6` ENC-MIC-64.
    EncMic64,
    /// `7` ENC-MIC-128.
    EncMic128,
}

impl SecurityLevel {
    /// Decode from the low three bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b111 {
            0 => Self::None,
            1 => Self::Mic32,
            2 => Self::Mic64,
            3 => Self::Mic128,
            4 => Self::Enc,
            5 => Self::EncMic32,
            6 => Self::EncMic64,
            _ => Self::EncMic128,
        }
    }

    /// Length in octets of the MIC appended to the MAC payload.
    #[must_use]
    pub const fn mic_len(self) -> usize {
        match self {
            Self::None | Self::Enc => 0,
            Self::Mic32 | Self::EncMic32 => 4,
            Self::Mic64 | Self::EncMic64 => 8,
            Self::Mic128 | Self::EncMic128 => 16,
        }
    }

    /// Whether the MAC payload is encrypted at this level.
    #[must_use]
    pub const fn encrypts(self) -> bool {
        matches!(
            self,
            Self::Enc | Self::EncMic32 | Self::EncMic64 | Self::EncMic128
        )
    }
}

/// Key identifier mode (security control bits 3..=4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyIdMode {
    /// `0` key determined implicitly; no key identifier field.
    Implicit,
    /// `1` 1-octet key index.
    Index,
    /// `2` 4-octet key source + 1-octet key index.
    Source4Index,
    /// `3` 8-octet key source + 1-octet key index.
    Source8Index,
}

impl KeyIdMode {
    /// Decode from the low two bits of `bits`.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::Implicit,
            1 => Self::Index,
            2 => Self::Source4Index,
            _ => Self::Source8Index,
        }
    }

    /// Length of the key source sub-field in octets.
    #[must_use]
    pub const fn key_source_len(self) -> usize {
        match self {
            Self::Implicit | Self::Index => 0,
            Self::Source4Index => 4,
            Self::Source8Index => 8,
        }
    }
}

/// Metadata of the IEEE 802.15.4 (2006+) auxiliary security header.
///
/// The key source octets are skipped, not stored; no key material exists in
/// the frame and none is handled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AuxSecurityHeader {
    /// Raw security control octet.
    pub security_control: u8,
    /// Security level.
    pub security_level: SecurityLevel,
    /// Key identifier mode.
    pub key_id_mode: KeyIdMode,
    /// Frame counter suppression (2015 only; always `false` for 2006 frames).
    pub frame_counter_suppressed: bool,
    /// Frame counter, if not suppressed.
    pub frame_counter: Option<u32>,
    /// Key index, present for key identifier modes 1..=3.
    pub key_index: Option<u8>,
    /// Length of the auxiliary security header in octets.
    pub len: usize,
}

/// How MAC-layer security appears in this frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MacSecurity {
    /// Security Enabled bit clear.
    Disabled,
    /// Security Enabled with a decoded (2006+) auxiliary security header.
    Auxiliary(AuxSecurityHeader),
    /// Security Enabled in a 2003-version frame. The 2003 security material
    /// layout differs from the auxiliary security header and is not decoded;
    /// the payload is treated as opaque.
    Legacy2003,
}

/// How the header IE list (IEEE 802.15.4-2015) ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IeTermination {
    /// No termination IE; the header IEs ran to the end of the frame body.
    None,
    /// Header Termination 1 (element ID 0x7E): payload IEs follow (not parsed).
    PayloadIesFollow,
    /// Header Termination 2 (element ID 0x7F): the MAC payload follows.
    PayloadFollows,
}

/// Summary of skipped IEEE 802.15.4-2015 header IEs (contents are not decoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeaderIeSummary {
    /// Number of header IEs skipped, including the termination IE.
    pub count: u8,
    /// How the list ended.
    pub termination: IeTermination,
}

/// Decoded MAC header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MacHeader {
    /// Frame control field.
    pub frame_control: FrameControl,
    /// Sequence number; `None` only when suppressed in a 2015 frame.
    pub sequence_number: Option<u8>,
    /// Destination PAN ID, if carried.
    pub dst_pan: Option<u16>,
    /// Destination address, if carried.
    pub dst_addr: Option<MacAddress>,
    /// Source PAN ID, if carried (not filled in when compressed).
    pub src_pan: Option<u16>,
    /// Source address, if carried.
    pub src_addr: Option<MacAddress>,
    /// MAC-layer security metadata.
    pub security: MacSecurity,
    /// Header IE summary for 2015 frames with IE Present set.
    pub header_ies: Option<HeaderIeSummary>,
    /// Octets consumed by the MHR (including header IEs).
    pub header_len: usize,
}

impl MacHeader {
    /// Source PAN ID taking PAN ID compression into account: the carried source
    /// PAN, otherwise the destination PAN when a source address is present.
    #[must_use]
    pub fn src_pan_effective(&self) -> Option<u16> {
        if self.src_addr.is_some() {
            self.src_pan.or(self.dst_pan)
        } else {
            None
        }
    }

    /// PAN ID of the frame for keying purposes: destination PAN, otherwise source PAN.
    #[must_use]
    pub fn pan_effective(&self) -> Option<u16> {
        self.dst_pan.or(self.src_pan)
    }

    /// For 2003/2006 frames: PAN ID Compression is set although not both
    /// addresses are present. The 2003/2006 text defines compression only for
    /// frames with both addresses; this crate then applies the plain rule
    /// (each PAN ID present iff its address is present, except a compressed
    /// source PAN). Always `false` for 2015 frames, where Table 7-2 defines
    /// every combination.
    #[must_use]
    pub fn pan_id_compression_unusual(&self) -> bool {
        let fc = self.frame_control;
        let legacy = matches!(
            fc.frame_version(),
            FrameVersion::Ieee2003 | FrameVersion::Ieee2006
        );
        legacy
            && fc.pan_id_compression()
            && !(fc.dst_addressing_mode().is_present() && fc.src_addressing_mode().is_present())
    }

    /// Whether 2015 header IEs announced that payload IEs start the MAC payload.
    #[must_use]
    pub fn payload_ies_follow(&self) -> bool {
        matches!(
            self.header_ies,
            Some(HeaderIeSummary {
                termination: IeTermination::PayloadIesFollow,
                ..
            })
        )
    }
}

/// A decoded MAC frame: header metadata plus borrowed payload views.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacFrame<'a> {
    /// Header metadata.
    pub header: MacHeader,
    /// MAC payload (excludes header IEs, MIC and FCS). Opaque ciphertext when
    /// the security level encrypts.
    pub payload: &'a [u8],
    /// MIC octets (empty when the security level has no MIC). Not verified.
    pub mic: &'a [u8],
    /// FCS check result.
    pub fcs: FcsStatus,
}

/// Prints lengths instead of payload and MIC bytes.
impl core::fmt::Debug for MacFrame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MacFrame")
            .field("header", &self.header)
            .field("payload_len", &self.payload.len())
            .field("mic_len", &self.mic.len())
            .field("fcs", &self.fcs)
            .finish()
    }
}

/// Determine which PAN ID fields are present: `(dst_pan, src_pan)`.
///
/// 2003/2006 (§7.2.1.1.5 of 802.15.4-2006): each PAN ID accompanies its
/// address, except that the source PAN is elided when PAN ID Compression is
/// set and both addresses are present. 2015: Table 7-2 of 802.15.4-2015.
fn pan_presence(
    version: FrameVersion,
    dst: AddressingMode,
    src: AddressingMode,
    compress: bool,
) -> (bool, bool) {
    let d = dst.is_present();
    let s = src.is_present();
    match version {
        FrameVersion::Ieee2015 => match (d, s) {
            (false, false) => (compress, false),
            (true, false) => (!compress, false),
            (false, true) => (false, !compress),
            (true, true) => {
                let both_extended =
                    matches!(dst, AddressingMode::Extended) && matches!(src, AddressingMode::Extended);
                if both_extended {
                    (!compress, false)
                } else {
                    (true, !compress)
                }
            }
        },
        // 2003, 2006 (Reserved is rejected before this is called).
        _ => (d, s && !(compress && d)),
    }
}

fn read_address(r: &mut Reader<'_>, mode: AddressingMode) -> Result<Option<MacAddress>, Error> {
    Ok(match mode {
        AddressingMode::None => None,
        AddressingMode::Short => Some(MacAddress::Short(r.u16_le()?)),
        AddressingMode::Extended => Some(MacAddress::Extended(ExtendedAddress::new(r.u64_le()?))),
        AddressingMode::Reserved => return Err(Error::ReservedAddressingMode),
    })
}

fn read_aux_security(r: &mut Reader<'_>, version: FrameVersion) -> Result<AuxSecurityHeader, Error> {
    let start = r.position();
    let security_control = r.u8()?;
    let security_level = SecurityLevel::from_bits(security_control);
    let key_id_mode = KeyIdMode::from_bits(security_control >> 3);
    // Bit 5 is Frame Counter Suppression in 2015; reserved in 2006.
    let frame_counter_suppressed =
        matches!(version, FrameVersion::Ieee2015) && (security_control >> 5) & 1 == 1;
    let frame_counter = if frame_counter_suppressed {
        None
    } else {
        Some(r.u32_le()?)
    };
    r.take(key_id_mode.key_source_len())?;
    let key_index = match key_id_mode {
        KeyIdMode::Implicit => None,
        _ => Some(r.u8()?),
    };
    Ok(AuxSecurityHeader {
        security_control,
        security_level,
        key_id_mode,
        frame_counter_suppressed,
        frame_counter,
        key_index,
        len: r.position().saturating_sub(start),
    })
}

/// Skip header IEs in `body` (which already excludes MIC and FCS).
/// Returns the summary and the number of octets consumed.
fn skip_header_ies(body: &[u8]) -> Result<(HeaderIeSummary, usize), Error> {
    let mut r = Reader::new(body);
    let mut count: u8 = 0;
    let mut termination = IeTermination::None;
    while !r.remaining().is_empty() {
        if count >= MAX_HEADER_IES {
            return Err(Error::TooManyInformationElements);
        }
        let descriptor = r.u16_le()?;
        // Bit 15 = 0 identifies a header IE.
        if descriptor & 0x8000 != 0 {
            return Err(Error::MalformedInformationElement);
        }
        let len = usize::from(descriptor & 0x7F);
        let element_id = (descriptor >> 7) & 0xFF;
        r.take(len)?;
        count = count.saturating_add(1);
        if element_id == HT1 {
            termination = IeTermination::PayloadIesFollow;
            break;
        }
        if element_id == HT2 {
            termination = IeTermination::PayloadFollows;
            break;
        }
    }
    Ok((HeaderIeSummary { count, termination }, r.position()))
}

/// Parse one IEEE 802.15.4 PSDU.
///
/// `frame` starts at the frame control field. With [`FcsMode::Present`] the
/// last two octets are taken as the FCS and checked; a mismatch is reported in
/// [`MacFrame::fcs`], not as an error.
///
/// # Errors
///
/// [`Error::Truncated`] for short input, [`Error::ReservedFrameVersion`],
/// [`Error::ReservedAddressingMode`], [`Error::UnsupportedFrameLayout`] for
/// frame types other than beacon/data/ack/MAC command, and the IE errors for
/// malformed 2015 header IE lists.
pub fn parse_mac_frame(frame: &[u8], fcs_mode: FcsMode) -> Result<MacFrame<'_>, Error> {
    let (content, fcs) = match fcs_mode {
        FcsMode::Absent => (frame, FcsStatus::NotPresent),
        FcsMode::Present => {
            let split = frame.len().checked_sub(2).ok_or(Error::Truncated)?;
            let (content, tail) = frame.split_at_checked(split).ok_or(Error::Truncated)?;
            let received_bytes: &[u8; 2] = tail.first_chunk::<2>().ok_or(Error::Truncated)?;
            let received = u16::from_le_bytes(*received_bytes);
            let computed = crc16_kermit(content);
            let status = if received == computed {
                FcsStatus::Valid
            } else {
                FcsStatus::Mismatch { received, computed }
            };
            (content, status)
        }
    };

    let mut r = Reader::new(content);
    let frame_control = FrameControl::from_raw(r.u16_le()?);
    let version = frame_control.frame_version();
    if matches!(version, FrameVersion::Reserved) {
        return Err(Error::ReservedFrameVersion);
    }
    match frame_control.frame_type() {
        FrameType::Beacon | FrameType::Data | FrameType::Ack | FrameType::MacCommand => {}
        FrameType::Reserved
        | FrameType::Multipurpose
        | FrameType::Fragment
        | FrameType::Extended => return Err(Error::UnsupportedFrameLayout),
    }
    let dst_mode = frame_control.dst_addressing_mode();
    let src_mode = frame_control.src_addressing_mode();
    if matches!(dst_mode, AddressingMode::Reserved) || matches!(src_mode, AddressingMode::Reserved) {
        return Err(Error::ReservedAddressingMode);
    }

    let is_2015 = matches!(version, FrameVersion::Ieee2015);
    let sequence_number = if is_2015 && frame_control.sequence_number_suppression() {
        None
    } else {
        Some(r.u8()?)
    };

    let (dst_pan_present, src_pan_present) =
        pan_presence(version, dst_mode, src_mode, frame_control.pan_id_compression());
    let dst_pan = if dst_pan_present { Some(r.u16_le()?) } else { None };
    let dst_addr = read_address(&mut r, dst_mode)?;
    let src_pan = if src_pan_present { Some(r.u16_le()?) } else { None };
    let src_addr = read_address(&mut r, src_mode)?;

    let security = if !frame_control.security_enabled() {
        MacSecurity::Disabled
    } else if matches!(version, FrameVersion::Ieee2003) {
        MacSecurity::Legacy2003
    } else {
        MacSecurity::Auxiliary(read_aux_security(&mut r, version)?)
    };
    let mic_len = match security {
        MacSecurity::Auxiliary(aux) => aux.security_level.mic_len(),
        MacSecurity::Disabled | MacSecurity::Legacy2003 => 0,
    };

    let after_mhr_fixed = r.remaining();
    let body_len = after_mhr_fixed.len().checked_sub(mic_len).ok_or(Error::Truncated)?;
    let (body, mic) = after_mhr_fixed
        .split_at_checked(body_len)
        .ok_or(Error::Truncated)?;

    let (header_ies, ie_len) = if is_2015 && frame_control.ie_present() {
        let (summary, used) = skip_header_ies(body)?;
        (Some(summary), used)
    } else {
        (None, 0)
    };
    let payload = body.get(ie_len..).ok_or(Error::Truncated)?;

    Ok(MacFrame {
        header: MacHeader {
            frame_control,
            sequence_number,
            dst_pan,
            dst_addr,
            src_pan,
            src_addr,
            security,
            header_ies,
            header_len: r.position().saturating_add(ie_len),
        },
        payload,
        mic,
        fcs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_type_round_trip_all_code_points() {
        for bits in 0u8..8 {
            assert_eq!(FrameType::from_bits(bits).to_bits(), bits);
        }
    }

    #[test]
    fn pan_presence_2006_rules() {
        use AddressingMode::{Extended as E, None as N, Short as S};
        let v = FrameVersion::Ieee2006;
        assert_eq!(pan_presence(v, N, N, false), (false, false));
        assert_eq!(pan_presence(v, S, N, false), (true, false));
        assert_eq!(pan_presence(v, N, S, false), (false, true));
        assert_eq!(pan_presence(v, S, S, false), (true, true));
        assert_eq!(pan_presence(v, S, E, true), (true, false));
        assert_eq!(pan_presence(v, E, E, true), (true, false));
        // Compression with only a source address: source PAN still carried.
        assert_eq!(pan_presence(v, N, S, true), (false, true));
    }

    #[test]
    fn pan_presence_2015_table() {
        use AddressingMode::{Extended as E, None as N, Short as S};
        let v = FrameVersion::Ieee2015;
        assert_eq!(pan_presence(v, N, N, false), (false, false));
        assert_eq!(pan_presence(v, N, N, true), (true, false));
        assert_eq!(pan_presence(v, S, N, false), (true, false));
        assert_eq!(pan_presence(v, E, N, true), (false, false));
        assert_eq!(pan_presence(v, N, E, false), (false, true));
        assert_eq!(pan_presence(v, N, S, true), (false, false));
        assert_eq!(pan_presence(v, E, E, false), (true, false));
        assert_eq!(pan_presence(v, E, E, true), (false, false));
        assert_eq!(pan_presence(v, S, S, false), (true, true));
        assert_eq!(pan_presence(v, S, E, false), (true, true));
        assert_eq!(pan_presence(v, E, S, true), (true, false));
        assert_eq!(pan_presence(v, S, S, true), (true, false));
    }

    #[test]
    fn mic_lengths_per_level() {
        let expected = [0usize, 4, 8, 16, 0, 4, 8, 16];
        for (bits, mic) in expected.iter().enumerate() {
            let level = SecurityLevel::from_bits(bits as u8);
            assert_eq!(level.mic_len(), *mic);
            assert_eq!(level.encrypts(), bits >= 4);
        }
    }

    #[test]
    fn header_ie_skip_ht2() {
        // IE descriptor, little-endian: len 2, element ID 0x1A, type 0:
        // value = 2 | (0x1A << 7) = 0x0D02 -> bytes 02 0D, then 2 content bytes.
        // HT2: len 0, id 0x7F -> 0x7F << 7 = 0x3F80 -> bytes 80 3F.
        let body = [0x02, 0x0D, 0xAA, 0xBB, 0x80, 0x3F, 0x55];
        let (summary, used) = skip_header_ies(&body).unwrap();
        assert_eq!(summary.count, 2);
        assert_eq!(summary.termination, IeTermination::PayloadFollows);
        assert_eq!(used, 6);
    }

    #[test]
    fn header_ie_payload_type_rejected() {
        // Bit 15 set: a payload IE descriptor.
        let body = [0x00, 0x80];
        assert_eq!(skip_header_ies(&body), Err(Error::MalformedInformationElement));
    }

    #[test]
    fn header_ie_limit() {
        // 17 empty header IEs with element ID 0x00 (descriptor 0x0000).
        let body = [0u8; 34];
        assert_eq!(skip_header_ies(&body), Err(Error::TooManyInformationElements));
        // Exactly 16 is accepted (runs to end, no termination).
        let body16 = [0u8; 32];
        let (summary, used) = skip_header_ies(&body16).unwrap();
        assert_eq!(summary.count, 16);
        assert_eq!(summary.termination, IeTermination::None);
        assert_eq!(used, 32);
    }

    #[test]
    fn header_ie_truncated_content() {
        // Declares 5 content bytes, only 1 present.
        let body = [0x05, 0x00, 0x01];
        assert_eq!(skip_header_ies(&body), Err(Error::Truncated));
    }
}
