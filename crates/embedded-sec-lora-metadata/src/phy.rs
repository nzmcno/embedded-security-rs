//! LoRaWAN PHYPayload decoding (metadata only; no MIC check, no decryption).
//!
//! Sources (paraphrased): LoRaWAN L2 1.0.4 Specification (TS001-1.0.4) §4.1
//! PHYPayload = MHDR | MACPayload | MIC (or MHDR | join message | MIC); §4.2
//! MHDR: MType bits 7..=5, RFU bits 4..=2, Major bits 1..=0; §4.3.1 FHDR =
//! DevAddr (4) | FCtrl (1) | FCnt (2) | FOpts (0..=15), FCtrl uplink bits:
//! ADR 7, ADRACKReq 6, ACK 5, ClassB 4, FOptsLen 3..=0; downlink: ADR 7, RFU 6,
//! ACK 5, FPending 4, FOptsLen 3..=0; §4.3.2 FPort present only when the
//! MACPayload is longer than the FHDR; §6.2.4 join-request = JoinEUI (8) |
//! DevEUI (8) | DevNonce (2); §6.2.5 join-accept = 12 or 28 encrypted octets
//! plus encrypted MIC. LoRaWAN 1.1 (TS001-1.1) §6.2.4.x rejoin-request types
//! 0/2 (NetID, DevEUI, RJcount0) and 1 (JoinEUI, DevEUI, RJcount1).
//! All multi-octet fields are little-endian.

use crate::ids::{DevAddr, Eui64, Opaque};
use crate::maccmd::{mac_commands, MacCommandIter};
use crate::reader::Reader;
use crate::Error;

/// Length of the MIC field.
pub const MIC_LEN: usize = 4;
/// Length of a join-request PHYPayload.
pub const JOIN_REQUEST_LEN: usize = 23;
/// Length of a join-accept PHYPayload without CFList.
pub const JOIN_ACCEPT_LEN: usize = 17;
/// Length of a join-accept PHYPayload with CFList.
pub const JOIN_ACCEPT_CFLIST_LEN: usize = 33;
/// Minimum data message length: MHDR (1) + FHDR (7) + MIC (4).
pub const DATA_MIN_LEN: usize = 12;

/// LoRaWAN version declared by the caller; it changes how some fields are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LorawanVersion {
    /// LoRaWAN 1.0.x: FOpts in cleartext; MType `0b110` is RFU.
    V1_0,
    /// LoRaWAN 1.1: FOpts encrypted (not parsed); MType `0b110` is rejoin-request.
    V1_1,
}

/// Message direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// End device to network.
    Uplink,
    /// Network to end device.
    Downlink,
}

/// Message type (MHDR bits 7..=5). The 3-bit field is fully enumerated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MType {
    /// `000` join-request.
    JoinRequest,
    /// `001` join-accept.
    JoinAccept,
    /// `010` unconfirmed data up.
    UnconfirmedDataUp,
    /// `011` unconfirmed data down.
    UnconfirmedDataDown,
    /// `100` confirmed data up.
    ConfirmedDataUp,
    /// `101` confirmed data down.
    ConfirmedDataDown,
    /// `110` rejoin-request in LoRaWAN 1.1; RFU in 1.0.x.
    RejoinOrRfu,
    /// `111` proprietary.
    Proprietary,
}

/// The MHDR octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mhdr(u8);

impl Mhdr {
    /// Wrap a raw MHDR octet.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    /// Raw value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Message type.
    #[must_use]
    pub const fn mtype(self) -> MType {
        match self.0 >> 5 {
            0 => MType::JoinRequest,
            1 => MType::JoinAccept,
            2 => MType::UnconfirmedDataUp,
            3 => MType::UnconfirmedDataDown,
            4 => MType::ConfirmedDataUp,
            5 => MType::ConfirmedDataDown,
            6 => MType::RejoinOrRfu,
            _ => MType::Proprietary,
        }
    }

    /// RFU bits 4..=2.
    #[must_use]
    pub const fn rfu(self) -> u8 {
        (self.0 >> 2) & 0b111
    }

    /// Major version bits 1..=0 (0 = LoRaWAN R1; others RFU).
    #[must_use]
    pub const fn major(self) -> u8 {
        self.0 & 0b11
    }
}

/// The FCtrl octet together with the direction that defines its bit 6 and 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FCtrl {
    raw: u8,
    direction: Direction,
}

impl FCtrl {
    /// Wrap a raw FCtrl octet for `direction`.
    #[must_use]
    pub const fn new(raw: u8, direction: Direction) -> Self {
        Self { raw, direction }
    }

    /// Raw value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.raw
    }

    const fn is_uplink(self) -> bool {
        matches!(self.direction, Direction::Uplink)
    }

    /// ADR (bit 7).
    #[must_use]
    pub const fn adr(self) -> bool {
        self.raw & 0x80 != 0
    }

    /// ADRACKReq (bit 6, uplink only).
    #[must_use]
    pub const fn adr_ack_req(self) -> bool {
        self.is_uplink() && self.raw & 0x40 != 0
    }

    /// Bit 6 set in a downlink, where it is RFU.
    #[must_use]
    pub const fn downlink_rfu_bit(self) -> bool {
        !self.is_uplink() && self.raw & 0x40 != 0
    }

    /// ACK (bit 5).
    #[must_use]
    pub const fn ack(self) -> bool {
        self.raw & 0x20 != 0
    }

    /// FPending (bit 4, downlink only).
    #[must_use]
    pub const fn f_pending(self) -> bool {
        !self.is_uplink() && self.raw & 0x10 != 0
    }

    /// ClassB (bit 4, uplink only).
    #[must_use]
    pub const fn class_b(self) -> bool {
        self.is_uplink() && self.raw & 0x10 != 0
    }

    /// FOptsLen (bits 3..=0), 0..=15.
    #[must_use]
    pub const fn fopts_len(self) -> u8 {
        self.raw & 0x0F
    }
}

/// Category of an FPort value (§4.3.2 of 1.0.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FPortKind {
    /// 0: FRMPayload carries MAC commands only (encrypted; not parsed).
    MacCommands,
    /// 1..=223: application specific.
    Application,
    /// 224: reserved for the LoRaWAN MAC layer test protocol.
    TestProtocol,
    /// 225..=255: RFU.
    Rfu,
}

impl FPortKind {
    /// Classify an FPort value.
    #[must_use]
    pub const fn of(port: u8) -> Self {
        match port {
            0 => Self::MacCommands,
            1..=223 => Self::Application,
            224 => Self::TestProtocol,
            _ => Self::Rfu,
        }
    }
}

/// A data message (confirmed/unconfirmed, up/down).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DataMessage<'a> {
    /// MHDR.
    pub mhdr: Mhdr,
    /// Direction from the MType.
    pub direction: Direction,
    /// Confirmed message type.
    pub confirmed: bool,
    /// DevAddr (`Debug` redacted).
    pub dev_addr: DevAddr,
    /// FCtrl.
    pub fctrl: FCtrl,
    /// 16 least-significant bits of the frame counter.
    pub fcnt: u16,
    /// FOpts bytes (cleartext MAC commands in 1.0.x; encrypted in 1.1).
    pub fopts: Opaque<'a>,
    /// FPort, if present.
    pub fport: Option<u8>,
    /// FRMPayload (encrypted; never interpreted).
    pub frm_payload: Opaque<'a>,
    /// MIC (not verified).
    pub mic: [u8; MIC_LEN],
    /// MACPayload length (PHYPayload minus MHDR and MIC).
    pub mac_payload_len: usize,
}

impl<'a> DataMessage<'a> {
    /// Iterate over MAC commands in FOpts. Only meaningful for LoRaWAN 1.0.x,
    /// where FOpts is cleartext.
    #[must_use]
    pub fn fopts_commands(&self) -> MacCommandIter<'a> {
        mac_commands(self.fopts.as_bytes(), self.direction)
    }
}

/// A join-request (identifiers `Debug` redacted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct JoinRequest {
    /// JoinEUI (AppEUI in 1.0.0–1.0.2).
    pub join_eui: Eui64,
    /// DevEUI.
    pub dev_eui: Eui64,
    /// DevNonce.
    pub dev_nonce: u16,
    /// MIC (not verified).
    pub mic: [u8; MIC_LEN],
}

/// A rejoin-request (LoRaWAN 1.1 only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RejoinRequest {
    /// Rejoin type (0, 1, 2 defined).
    pub rejoin_type: u8,
    /// DevEUI, for rejoin types 0, 1 and 2.
    pub dev_eui: Option<Eui64>,
    /// RJcount0 (types 0/2) or RJcount1 (type 1).
    pub rj_count: Option<u16>,
    /// Total PHYPayload length.
    pub len: usize,
}

/// A decoded PHYPayload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PhyPayload<'a> {
    /// Join-request.
    JoinRequest(JoinRequest),
    /// Join-accept: everything after the MHDR is encrypted (including the MIC).
    JoinAccept {
        /// Encrypted bytes after the MHDR.
        encrypted: Opaque<'a>,
        /// Whether the length indicates a CFList.
        cf_list: bool,
    },
    /// Data message.
    Data(DataMessage<'a>),
    /// Rejoin-request (1.1).
    RejoinRequest(RejoinRequest),
    /// MType `0b110` under LoRaWAN 1.0.x (RFU).
    Rfu {
        /// Bytes after the MHDR.
        payload: Opaque<'a>,
    },
    /// Proprietary message (format not defined by the specification).
    Proprietary {
        /// Bytes after the MHDR.
        payload: Opaque<'a>,
    },
}

impl PhyPayload<'_> {
    /// Message type implied by the variant (`RejoinOrRfu` for both rejoin
    /// requests and 1.0.x RFU messages).
    #[must_use]
    pub fn mtype(&self) -> MType {
        match self {
            Self::JoinRequest(_) => MType::JoinRequest,
            Self::JoinAccept { .. } => MType::JoinAccept,
            Self::Data(d) => d.mhdr.mtype(),
            Self::RejoinRequest(_) | Self::Rfu { .. } => MType::RejoinOrRfu,
            Self::Proprietary { .. } => MType::Proprietary,
        }
    }
}

/// Split `bytes` (starting after MHDR) into body and the trailing 4-octet MIC.
fn split_mic(after_mhdr: &[u8]) -> Result<(&[u8], [u8; MIC_LEN]), Error> {
    let body_len = after_mhdr.len().checked_sub(MIC_LEN).ok_or(Error::Truncated)?;
    let (body, mic) = after_mhdr.split_at_checked(body_len).ok_or(Error::Truncated)?;
    let mic: [u8; MIC_LEN] = <[u8; MIC_LEN]>::try_from(mic).map_err(|_| Error::Truncated)?;
    Ok((body, mic))
}

fn parse_join_request(bytes: &[u8]) -> Result<JoinRequest, Error> {
    if bytes.len() != JOIN_REQUEST_LEN {
        return Err(Error::InvalidLength);
    }
    let mut r = Reader::new(bytes);
    r.u8()?; // MHDR
    let join_eui = Eui64::new(r.u64_le()?);
    let dev_eui = Eui64::new(r.u64_le()?);
    let dev_nonce = r.u16_le()?;
    let mic = r.array::<MIC_LEN>()?;
    Ok(JoinRequest {
        join_eui,
        dev_eui,
        dev_nonce,
        mic,
    })
}

fn parse_rejoin(bytes: &[u8]) -> Result<RejoinRequest, Error> {
    let mut r = Reader::new(bytes);
    r.u8()?; // MHDR
    let rejoin_type = r.u8()?;
    let (expected_len, dev_eui, rj_count) = match rejoin_type {
        0 | 2 => {
            r.take(3)?; // NetID
            let dev_eui = Eui64::new(r.u64_le()?);
            (Some(19usize), Some(dev_eui), Some(r.u16_le()?))
        }
        1 => {
            r.take(8)?; // JoinEUI
            let dev_eui = Eui64::new(r.u64_le()?);
            (Some(24usize), Some(dev_eui), Some(r.u16_le()?))
        }
        _ => (None, None, None),
    };
    match expected_len {
        Some(n) if bytes.len() != n => return Err(Error::InvalidLength),
        Some(_) => {}
        None => {
            // Unknown rejoin type: require at least MHDR, type and MIC.
            if bytes.len() < 2 + MIC_LEN {
                return Err(Error::Truncated);
            }
        }
    }
    Ok(RejoinRequest {
        rejoin_type,
        dev_eui,
        rj_count,
        len: bytes.len(),
    })
}

fn parse_data(bytes: &[u8], mhdr: Mhdr) -> Result<DataMessage<'_>, Error> {
    let (direction, confirmed) = match mhdr.mtype() {
        MType::UnconfirmedDataUp => (Direction::Uplink, false),
        MType::ConfirmedDataUp => (Direction::Uplink, true),
        MType::UnconfirmedDataDown => (Direction::Downlink, false),
        _ => (Direction::Downlink, true),
    };
    let after_mhdr = bytes.get(1..).ok_or(Error::Truncated)?;
    let (mac_payload, mic) = split_mic(after_mhdr)?;
    let mut r = Reader::new(mac_payload);
    let dev_addr = DevAddr::new(r.u32_le()?);
    let fctrl = FCtrl::new(r.u8()?, direction);
    let fcnt = r.u16_le()?;
    let fopts = Opaque::new(r.take(usize::from(fctrl.fopts_len()))?);
    let rest = r.remaining();
    let (fport, frm_payload) = match rest.split_first() {
        Some((port, payload)) => (Some(*port), payload),
        None => (None, rest),
    };
    Ok(DataMessage {
        mhdr,
        direction,
        confirmed,
        dev_addr,
        fctrl,
        fcnt,
        fopts,
        fport,
        frm_payload: Opaque::new(frm_payload),
        mic,
        mac_payload_len: mac_payload.len(),
    })
}

/// Parse one PHYPayload.
///
/// # Errors
///
/// [`Error::Truncated`] for empty input or data messages shorter than 12
/// octets / shorter than FHDR + FOpts + MIC; [`Error::UnsupportedMajor`] when
/// Major ≠ 0; [`Error::InvalidLength`] for join-request (≠ 23), join-accept
/// (≠ 17 and ≠ 33) and rejoin-request (type 0/2 ≠ 19, type 1 ≠ 24) lengths.
pub fn parse_phy_payload(bytes: &[u8], version: LorawanVersion) -> Result<PhyPayload<'_>, Error> {
    let (&first, after_mhdr) = bytes.split_first().ok_or(Error::Truncated)?;
    let mhdr = Mhdr::from_raw(first);
    if mhdr.major() != 0 {
        return Err(Error::UnsupportedMajor);
    }
    match mhdr.mtype() {
        MType::JoinRequest => parse_join_request(bytes).map(PhyPayload::JoinRequest),
        MType::JoinAccept => {
            if bytes.len() == JOIN_ACCEPT_LEN || bytes.len() == JOIN_ACCEPT_CFLIST_LEN {
                Ok(PhyPayload::JoinAccept {
                    encrypted: Opaque::new(after_mhdr),
                    cf_list: bytes.len() == JOIN_ACCEPT_CFLIST_LEN,
                })
            } else {
                Err(Error::InvalidLength)
            }
        }
        MType::UnconfirmedDataUp
        | MType::UnconfirmedDataDown
        | MType::ConfirmedDataUp
        | MType::ConfirmedDataDown => parse_data(bytes, mhdr).map(PhyPayload::Data),
        MType::RejoinOrRfu => match version {
            LorawanVersion::V1_0 => Ok(PhyPayload::Rfu {
                payload: Opaque::new(after_mhdr),
            }),
            LorawanVersion::V1_1 => parse_rejoin(bytes).map(PhyPayload::RejoinRequest),
        },
        MType::Proprietary => Ok(PhyPayload::Proprietary {
            payload: Opaque::new(after_mhdr),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mhdr_fields() {
        // 0x40 = 010 000 00: unconfirmed data up, RFU 0, Major 0.
        let m = Mhdr::from_raw(0x40);
        assert_eq!(m.mtype(), MType::UnconfirmedDataUp);
        assert_eq!(m.rfu(), 0);
        assert_eq!(m.major(), 0);
        // 0xE1 = 111 000 01: proprietary, Major 1.
        let m = Mhdr::from_raw(0xE1);
        assert_eq!(m.mtype(), MType::Proprietary);
        assert_eq!(m.major(), 1);
        for raw in 0u8..=255 {
            let _ = Mhdr::from_raw(raw).mtype();
        }
    }

    #[test]
    fn fctrl_direction_dependent_bits() {
        let up = FCtrl::new(0xF3, Direction::Uplink);
        assert!(up.adr() && up.adr_ack_req() && up.ack() && up.class_b());
        assert!(!up.f_pending() && !up.downlink_rfu_bit());
        assert_eq!(up.fopts_len(), 3);
        let down = FCtrl::new(0xF3, Direction::Downlink);
        assert!(down.f_pending() && down.downlink_rfu_bit());
        assert!(!down.adr_ack_req() && !down.class_b());
    }

    #[test]
    fn fport_kinds() {
        assert_eq!(FPortKind::of(0), FPortKind::MacCommands);
        assert_eq!(FPortKind::of(1), FPortKind::Application);
        assert_eq!(FPortKind::of(223), FPortKind::Application);
        assert_eq!(FPortKind::of(224), FPortKind::TestProtocol);
        assert_eq!(FPortKind::of(225), FPortKind::Rfu);
        assert_eq!(FPortKind::of(255), FPortKind::Rfu);
    }

    #[test]
    fn minimal_data_message_has_no_fport() {
        // MHDR 0x40 | DevAddr 0x26010203 LE | FCtrl 0 | FCnt 1 | MIC.
        let b = [0x40, 0x03, 0x02, 0x01, 0x26, 0x00, 0x01, 0x00, 0xA1, 0xA2, 0xA3, 0xA4];
        let PhyPayload::Data(d) = parse_phy_payload(&b, LorawanVersion::V1_0).unwrap() else {
            panic!("expected data");
        };
        assert_eq!(d.dev_addr.get(), 0x2601_0203);
        assert_eq!(d.fcnt, 1);
        assert_eq!(d.fport, None);
        assert!(d.frm_payload.is_empty());
        assert_eq!(d.mic, [0xA1, 0xA2, 0xA3, 0xA4]);
        assert_eq!(d.mac_payload_len, 7);
    }

    #[test]
    fn data_shorter_than_minimum() {
        let b = [0x40, 0x03, 0x02, 0x01, 0x26, 0x00, 0x01, 0x00, 0xA1, 0xA2, 0xA3];
        assert_eq!(parse_phy_payload(&b, LorawanVersion::V1_0), Err(Error::Truncated));
        assert_eq!(parse_phy_payload(&[], LorawanVersion::V1_0), Err(Error::Truncated));
    }

    #[test]
    fn rejoin_lengths() {
        let mut t0 = [0u8; 19];
        t0[0] = 0xC0; // MType 110
        assert!(matches!(
            parse_phy_payload(&t0, LorawanVersion::V1_1),
            Ok(PhyPayload::RejoinRequest(RejoinRequest { rejoin_type: 0, .. }))
        ));
        assert!(matches!(
            parse_phy_payload(&t0, LorawanVersion::V1_0),
            Ok(PhyPayload::Rfu { .. })
        ));
        let mut t1 = [0u8; 24];
        t1[0] = 0xC0;
        t1[1] = 1;
        assert!(parse_phy_payload(&t1, LorawanVersion::V1_1).is_ok());
        // All fields present but one octet short of the fixed length.
        assert_eq!(
            parse_phy_payload(&t1[..23], LorawanVersion::V1_1),
            Err(Error::InvalidLength)
        );
        // DevEUI cut off.
        assert_eq!(
            parse_phy_payload(&t1[..10], LorawanVersion::V1_1),
            Err(Error::Truncated)
        );
        let mut t1_long = [0u8; 25];
        t1_long[0] = 0xC0;
        t1_long[1] = 1;
        assert_eq!(
            parse_phy_payload(&t1_long, LorawanVersion::V1_1),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn rejoin_type2_fields() {
        // MHDR 0xC0 (MType 110), type 2, NetID 01 02 03, DevEUI little-endian
        // 08 07 06 05 04 03 02 01 (= 0x0102_0304_0506_0708), RJcount0
        // little-endian 34 12 (= 0x1234), MIC A1..A4: 1+1+3+8+2+4 = 19 octets.
        let b = [
            0xC0, 0x02, 0x01, 0x02, 0x03, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x34,
            0x12, 0xA1, 0xA2, 0xA3, 0xA4,
        ];
        let Ok(PhyPayload::RejoinRequest(rj)) = parse_phy_payload(&b, LorawanVersion::V1_1) else {
            panic!("expected a type 2 rejoin-request");
        };
        assert_eq!(rj.rejoin_type, 2);
        assert_eq!(rj.dev_eui, Some(Eui64::new(0x0102_0304_0506_0708)));
        assert_eq!(rj.rj_count, Some(0x1234));
        assert_eq!(rj.len, 19);
        // Type 2 shares the type 0 layout: 18 and 20 octets are wrong lengths.
        assert_eq!(
            parse_phy_payload(&b[..18], LorawanVersion::V1_1),
            Err(Error::InvalidLength)
        );
        let mut long = [0u8; 20];
        long[..19].copy_from_slice(&b);
        assert_eq!(
            parse_phy_payload(&long, LorawanVersion::V1_1),
            Err(Error::InvalidLength)
        );
        // Cut inside RJcount0 (MHDR + type + NetID + DevEUI + 1 = 14 octets).
        assert_eq!(
            parse_phy_payload(&b[..14], LorawanVersion::V1_1),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn rejoin_unknown_type() {
        // Type 3 is not defined: only MHDR, type and a 4-octet MIC are required,
        // and no DevEUI or counter is decoded.
        let b = [0xC0, 0x03, 0xA1, 0xA2, 0xA3, 0xA4];
        assert_eq!(
            parse_phy_payload(&b, LorawanVersion::V1_1),
            Ok(PhyPayload::RejoinRequest(RejoinRequest {
                rejoin_type: 3,
                dev_eui: None,
                rj_count: None,
                len: 6,
            }))
        );
        let mut longer = [0u8; 12];
        longer[0] = 0xC0;
        longer[1] = 0xFF;
        let Ok(PhyPayload::RejoinRequest(rj)) = parse_phy_payload(&longer, LorawanVersion::V1_1)
        else {
            panic!("expected an unknown-type rejoin-request");
        };
        assert_eq!((rj.rejoin_type, rj.dev_eui, rj.rj_count, rj.len), (0xFF, None, None, 12));
        // One octet short of MHDR + type + MIC.
        assert_eq!(
            parse_phy_payload(&b[..5], LorawanVersion::V1_1),
            Err(Error::Truncated)
        );
        // Only the MHDR: the type octet itself is missing.
        assert_eq!(
            parse_phy_payload(&b[..1], LorawanVersion::V1_1),
            Err(Error::Truncated)
        );
    }
}
