//! Minimal, receive-only management-frame header parser.
//!
//! Implemented independently from IEEE Std 802.11-2020 clause 9.2.4.1 (Frame
//! Control field) and clause 9.3.3 (management frame format), paraphrased:
//!
//! ```text
//! offset  size  field
//!      0     2  Frame Control (little-endian u16)
//!      2     2  Duration/ID   (little-endian u16)
//!      4     6  Address 1     (receiver / destination)
//!     10     6  Address 2     (transmitter / source)
//!     16     6  Address 3     (BSSID)
//!     22     2  Sequence Control (little-endian: fragment bits 0-3, sequence bits 4-15)
//!     24     4  HT Control    (only when Frame Control bit 15, +HTC/Order, is set)
//!   24|28     -  Frame body
//! ```
//!
//! Frame Control bits: 0–1 protocol version, 2–3 type (0 = management),
//! 4–7 subtype, 8 To DS, 9 From DS, 10 More Fragments, 11 Retry, 12 Power
//! Management, 13 More Data, 14 Protected Frame, 15 +HTC/Order.
//!
//! The `ieee80211` crate covers far more of the standard but declares Rust
//! 1.87 and also offers frame-construction APIs; this package keeps the
//! 1.81 MSRV and a strictly receive-only surface, so it carries this small
//! parser instead. Nothing here builds or serializes frames.

use crate::body::BodyView;
use crate::error::{Field, ParseError};
use crate::mac::MacAddr;

/// Length of the management header without HT Control.
pub const MGMT_HEADER_LEN: usize = 24;
/// Length of the management header with HT Control.
pub const MGMT_HEADER_HTC_LEN: usize = 28;
/// Length of the Frame Check Sequence.
pub const FCS_LEN: usize = 4;

/// The 16-bit Frame Control field (host order, decoded from little-endian).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameControl(u16);

impl FrameControl {
    /// Wraps a raw Frame Control value (already decoded from little-endian).
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Protocol version (bits 0–1).
    #[must_use]
    pub const fn protocol_version(self) -> u8 {
        (self.0 & 0x0003) as u8
    }

    /// Frame type (bits 2–3): 0 management, 1 control, 2 data, 3 extension.
    #[must_use]
    pub const fn frame_type(self) -> u8 {
        ((self.0 >> 2) & 0x0003) as u8
    }

    /// Subtype (bits 4–7).
    #[must_use]
    pub const fn subtype(self) -> u8 {
        ((self.0 >> 4) & 0x000f) as u8
    }

    /// To DS (bit 8).
    #[must_use]
    pub const fn to_ds(self) -> bool {
        self.0 & 0x0100 != 0
    }

    /// From DS (bit 9).
    #[must_use]
    pub const fn from_ds(self) -> bool {
        self.0 & 0x0200 != 0
    }

    /// More Fragments (bit 10).
    #[must_use]
    pub const fn more_fragments(self) -> bool {
        self.0 & 0x0400 != 0
    }

    /// Retry (bit 11).
    #[must_use]
    pub const fn retry(self) -> bool {
        self.0 & 0x0800 != 0
    }

    /// Power Management (bit 12).
    #[must_use]
    pub const fn power_management(self) -> bool {
        self.0 & 0x1000 != 0
    }

    /// More Data (bit 13).
    #[must_use]
    pub const fn more_data(self) -> bool {
        self.0 & 0x2000 != 0
    }

    /// Protected Frame (bit 14).
    #[must_use]
    pub const fn protected(self) -> bool {
        self.0 & 0x4000 != 0
    }

    /// +HTC/Order (bit 15). For management frames a set bit means an HT
    /// Control field follows Sequence Control.
    #[must_use]
    pub const fn order(self) -> bool {
        self.0 & 0x8000 != 0
    }
}

impl core::fmt::Debug for FrameControl {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameControl")
            .field("raw", &format_args!("{:#06x}", self.0))
            .field("version", &self.protocol_version())
            .field("type", &self.frame_type())
            .field("subtype", &self.subtype())
            .field("to_ds", &self.to_ds())
            .field("from_ds", &self.from_ds())
            .field("retry", &self.retry())
            .field("protected", &self.protected())
            .field("order", &self.order())
            .finish()
    }
}

/// Management frame subtypes (IEEE Std 802.11-2020, Table 9-1; paraphrased).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MgmtSubtype {
    /// 0
    AssociationRequest,
    /// 1
    AssociationResponse,
    /// 2
    ReassociationRequest,
    /// 3
    ReassociationResponse,
    /// 4
    ProbeRequest,
    /// 5
    ProbeResponse,
    /// 6
    TimingAdvertisement,
    /// 8
    Beacon,
    /// 9
    Atim,
    /// 10
    Disassociation,
    /// 11
    Authentication,
    /// 12
    Deauthentication,
    /// 13
    Action,
    /// 14
    ActionNoAck,
    /// Reserved values (7 and 15).
    Reserved(u8),
}

impl MgmtSubtype {
    /// Maps the 4-bit subtype value; values above 15 are masked to 4 bits.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value & 0x0f {
            0 => Self::AssociationRequest,
            1 => Self::AssociationResponse,
            2 => Self::ReassociationRequest,
            3 => Self::ReassociationResponse,
            4 => Self::ProbeRequest,
            5 => Self::ProbeResponse,
            6 => Self::TimingAdvertisement,
            8 => Self::Beacon,
            9 => Self::Atim,
            10 => Self::Disassociation,
            11 => Self::Authentication,
            12 => Self::Deauthentication,
            13 => Self::Action,
            14 => Self::ActionNoAck,
            other => Self::Reserved(other),
        }
    }

    /// The 4-bit wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::AssociationRequest => 0,
            Self::AssociationResponse => 1,
            Self::ReassociationRequest => 2,
            Self::ReassociationResponse => 3,
            Self::ProbeRequest => 4,
            Self::ProbeResponse => 5,
            Self::TimingAdvertisement => 6,
            Self::Beacon => 8,
            Self::Atim => 9,
            Self::Disassociation => 10,
            Self::Authentication => 11,
            Self::Deauthentication => 12,
            Self::Action => 13,
            Self::ActionNoAck => 14,
            Self::Reserved(v) => v & 0x0f,
        }
    }
}

/// Decoded management header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MgmtHeader {
    /// Frame Control.
    pub frame_control: FrameControl,
    /// Duration/ID (little-endian u16).
    pub duration: u16,
    /// Address 1: receiver / destination.
    pub addr1: MacAddr,
    /// Address 2: transmitter / source.
    pub addr2: MacAddr,
    /// Address 3: BSSID.
    pub addr3: MacAddr,
    /// Sequence Control (raw, little-endian decoded).
    pub sequence_control: u16,
    /// HT Control (little-endian u32) when +HTC/Order is set.
    pub ht_control: Option<u32>,
}

impl MgmtHeader {
    /// Subtype decoded from Frame Control.
    #[must_use]
    pub const fn subtype(&self) -> MgmtSubtype {
        MgmtSubtype::from_u8(self.frame_control.subtype())
    }

    /// Sequence number (bits 4–15 of Sequence Control).
    #[must_use]
    pub const fn sequence_number(&self) -> u16 {
        self.sequence_control >> 4
    }

    /// Fragment number (bits 0–3 of Sequence Control).
    #[must_use]
    pub const fn fragment_number(&self) -> u8 {
        (self.sequence_control & 0x000f) as u8
    }

    /// Receiver address (Address 1).
    #[must_use]
    pub const fn receiver(&self) -> MacAddr {
        self.addr1
    }

    /// Transmitter address (Address 2).
    #[must_use]
    pub const fn transmitter(&self) -> MacAddr {
        self.addr2
    }

    /// BSSID (Address 3 of a management frame).
    #[must_use]
    pub const fn bssid(&self) -> MacAddr {
        self.addr3
    }

    /// Header length on the wire: 24, or 28 with HT Control.
    #[must_use]
    pub const fn header_len(&self) -> usize {
        if self.ht_control.is_some() {
            MGMT_HEADER_HTC_LEN
        } else {
            MGMT_HEADER_LEN
        }
    }
}

/// A parsed management frame: header plus a borrowed body.
///
/// `Debug` prints the header (with redacted addresses) and the body length,
/// never body bytes (which may contain SSIDs).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MgmtFrame<'a> {
    header: MgmtHeader,
    body: &'a [u8],
}

impl core::fmt::Debug for MgmtFrame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MgmtFrame")
            .field("header", &self.header)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl<'a> MgmtFrame<'a> {
    /// Parses a management frame whose bytes start at Frame Control and do
    /// **not** include the FCS (as delivered by `esp-radio`'s sniffer).
    ///
    /// # Errors
    ///
    /// [`ParseError::Truncated`] with the field that did not fit,
    /// [`ParseError::UnsupportedProtocolVersion`] for a version other than 0,
    /// [`ParseError::NotManagement`] for non-management frame types. The
    /// version and type are checked as soon as Frame Control is available.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(bytes);
        let frame_control = FrameControl::from_raw(u16::from_le_bytes(r.take(Field::FrameControl)?));
        let version = frame_control.protocol_version();
        if version != 0 {
            return Err(ParseError::UnsupportedProtocolVersion(version));
        }
        let frame_type = frame_control.frame_type();
        if frame_type != 0 {
            return Err(ParseError::NotManagement { frame_type });
        }
        let duration = u16::from_le_bytes(r.take(Field::Duration)?);
        let addr1 = MacAddr::new(r.take(Field::Address1)?);
        let addr2 = MacAddr::new(r.take(Field::Address2)?);
        let addr3 = MacAddr::new(r.take(Field::Address3)?);
        let sequence_control = u16::from_le_bytes(r.take(Field::SequenceControl)?);
        let ht_control = if frame_control.order() {
            Some(u32::from_le_bytes(r.take(Field::HtControl)?))
        } else {
            None
        };
        Ok(Self {
            header: MgmtHeader {
                frame_control,
                duration,
                addr1,
                addr2,
                addr3,
                sequence_control,
                ht_control,
            },
            body: r.rest(),
        })
    }

    /// Like [`MgmtFrame::parse`] for buffers that end with the 4-octet FCS
    /// (ESP-IDF's `rx_ctrl.sig_len` includes it). The FCS is removed without
    /// being verified.
    ///
    /// # Errors
    ///
    /// [`ParseError::Truncated`] with [`Field::Fcs`] when fewer than 4 octets
    /// are supplied; otherwise as [`MgmtFrame::parse`].
    pub fn parse_with_fcs(bytes: &'a [u8]) -> Result<Self, ParseError> {
        let Some(len) = bytes.len().checked_sub(FCS_LEN) else {
            return Err(ParseError::Truncated { field: Field::Fcs });
        };
        let Some(frame) = bytes.get(..len) else {
            return Err(ParseError::Truncated { field: Field::Fcs });
        };
        Self::parse(frame)
    }

    /// The decoded header.
    #[must_use]
    pub const fn header(&self) -> &MgmtHeader {
        &self.header
    }

    /// The frame body (after the header; possibly empty).
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// Shortcut for `header().subtype()`.
    #[must_use]
    pub const fn subtype(&self) -> MgmtSubtype {
        self.header.subtype()
    }

    /// Interprets the body for the subtypes this crate analyses.
    ///
    /// # Errors
    ///
    /// [`ParseError::Truncated`] when a fixed field of an analysed body
    /// (Reason Code, Timestamp, Beacon Interval, Capability Information) is
    /// cut short. Element-level problems are reported in
    /// [`crate::ElementWalk`] instead.
    pub fn body_view(&self) -> Result<BodyView<'a>, ParseError> {
        crate::body::view(&self.header, self.body)
    }
}

/// Parses a management frame without FCS. See [`MgmtFrame::parse`].
///
/// # Errors
///
/// As [`MgmtFrame::parse`].
pub fn parse_mgmt_frame(bytes: &[u8]) -> Result<MgmtFrame<'_>, ParseError> {
    MgmtFrame::parse(bytes)
}

/// Bounds-checked forward reader.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn take<const N: usize>(&mut self, field: Field) -> Result<[u8; N], ParseError> {
        let Some((head, tail)) = self.rest.split_first_chunk::<N>() else {
            return Err(ParseError::Truncated { field });
        };
        self.rest = tail;
        Ok(*head)
    }

    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.rest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deauthentication, synthetic addresses.
    const DEAUTH: [u8; 26] = [
        0xc0, 0x08, // [0..2]   Frame Control: 0x08c0 -> type 0, subtype 12 (deauth), Retry set
        0x3a, 0x01, // [2..4]   Duration: 0x013a = 314
        0x02, 0x00, 0x00, 0x00, 0x00, 0x10, // [4..10]  A1 receiver
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 transmitter
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 BSSID
        0x35, 0x12, // [22..24] Sequence Control: 0x1235 -> seq 0x123 = 291, frag 5
        0x07, 0x00, // [24..26] Reason Code 7
    ];

    #[test]
    fn decodes_every_header_offset() {
        let f = MgmtFrame::parse(&DEAUTH).unwrap();
        let h = f.header();
        assert_eq!(h.frame_control.raw(), 0x08c0);
        assert_eq!(h.frame_control.protocol_version(), 0);
        assert_eq!(h.frame_control.frame_type(), 0);
        assert_eq!(h.frame_control.subtype(), 12);
        assert!(h.frame_control.retry());
        assert!(!h.frame_control.protected());
        assert!(!h.frame_control.to_ds());
        assert!(!h.frame_control.from_ds());
        assert!(!h.frame_control.order());
        assert_eq!(h.subtype(), MgmtSubtype::Deauthentication);
        assert_eq!(h.duration, 314);
        assert_eq!(h.addr1.octets(), [2, 0, 0, 0, 0, 0x10]);
        assert_eq!(h.addr2.octets(), [2, 0, 0, 0, 0, 0x01]);
        assert_eq!(h.addr3.octets(), [2, 0, 0, 0, 0, 0x01]);
        assert_eq!(h.receiver(), h.addr1);
        assert_eq!(h.transmitter(), h.addr2);
        assert_eq!(h.bssid(), h.addr3);
        assert_eq!(h.sequence_control, 0x1235);
        assert_eq!(h.sequence_number(), 0x123);
        assert_eq!(h.fragment_number(), 5);
        assert_eq!(h.ht_control, None);
        assert_eq!(h.header_len(), 24);
        assert_eq!(f.body(), &[0x07, 0x00]);
    }

    #[test]
    fn every_truncation_reports_the_field() {
        let expected = |len: usize| -> Field {
            match len {
                0..=1 => Field::FrameControl,
                2..=3 => Field::Duration,
                4..=9 => Field::Address1,
                10..=15 => Field::Address2,
                16..=21 => Field::Address3,
                _ => Field::SequenceControl,
            }
        };
        for len in 0..MGMT_HEADER_LEN {
            let err = MgmtFrame::parse(&DEAUTH[..len]).unwrap_err();
            assert_eq!(err, ParseError::Truncated { field: expected(len) }, "len {len}");
        }
        // Exactly 24 octets: header only, empty body.
        let f = MgmtFrame::parse(&DEAUTH[..24]).unwrap();
        assert!(f.body().is_empty());
    }

    #[test]
    fn ht_control_is_read_when_order_set() {
        let mut bytes = [0u8; 30];
        bytes[..24].copy_from_slice(&DEAUTH[..24]);
        bytes[1] = 0x80; // flags: +HTC/Order only
        bytes[24..28].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]); // HT Control 0x04030201
        bytes[28..30].copy_from_slice(&[0x03, 0x00]); // Reason Code 3
        let f = MgmtFrame::parse(&bytes).unwrap();
        assert_eq!(f.header().ht_control, Some(0x0403_0201));
        assert_eq!(f.header().header_len(), 28);
        assert_eq!(f.body(), &[0x03, 0x00]);
        for len in 24..28 {
            assert_eq!(
                MgmtFrame::parse(&bytes[..len]).unwrap_err(),
                ParseError::Truncated {
                    field: Field::HtControl
                }
            );
        }
    }

    #[test]
    fn rejects_other_versions_and_types() {
        let mut bytes = DEAUTH;
        bytes[0] = 0xc1; // protocol version 1
        assert_eq!(
            MgmtFrame::parse(&bytes).unwrap_err(),
            ParseError::UnsupportedProtocolVersion(1)
        );
        // Version/type are checked with only Frame Control present.
        assert_eq!(
            MgmtFrame::parse(&bytes[..2]).unwrap_err(),
            ParseError::UnsupportedProtocolVersion(1)
        );
        bytes[0] = 0xd4; // type 1 (control), subtype 13 (ACK)
        assert_eq!(
            MgmtFrame::parse(&bytes).unwrap_err(),
            ParseError::NotManagement { frame_type: 1 }
        );
        bytes[0] = 0x08; // type 2 (data)
        assert_eq!(
            MgmtFrame::parse(&bytes).unwrap_err(),
            ParseError::NotManagement { frame_type: 2 }
        );
        bytes[0] = 0x0c; // type 3 (extension)
        assert_eq!(
            MgmtFrame::parse(&bytes).unwrap_err(),
            ParseError::NotManagement { frame_type: 3 }
        );
    }

    #[test]
    fn fcs_is_stripped() {
        let mut bytes = [0u8; 30];
        bytes[..26].copy_from_slice(&DEAUTH);
        bytes[26..30].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // arbitrary, unverified FCS
        let f = MgmtFrame::parse_with_fcs(&bytes).unwrap();
        assert_eq!(f.body(), &[0x07, 0x00]);
        for len in 0..FCS_LEN {
            assert_eq!(
                MgmtFrame::parse_with_fcs(&bytes[..len]).unwrap_err(),
                ParseError::Truncated { field: Field::Fcs }
            );
        }
        // 4..=5 octets: FCS removed, then Frame Control/Duration truncated.
        assert_eq!(
            MgmtFrame::parse_with_fcs(&bytes[..5]).unwrap_err(),
            ParseError::Truncated {
                field: Field::FrameControl
            }
        );
    }

    #[test]
    fn subtype_mapping_round_trips() {
        for v in 0u8..16 {
            let s = MgmtSubtype::from_u8(v);
            assert_eq!(s.to_u8(), v);
            let reserved = matches!(s, MgmtSubtype::Reserved(_));
            assert_eq!(reserved, v == 7 || v == 15, "subtype {v}");
        }
        assert_eq!(MgmtSubtype::from_u8(0x18), MgmtSubtype::Beacon);
    }

    #[test]
    fn all_flag_bits() {
        let fc = FrameControl::from_raw(0xff00);
        assert!(fc.to_ds() && fc.from_ds() && fc.more_fragments() && fc.retry());
        assert!(fc.power_management() && fc.more_data() && fc.protected() && fc.order());
        let fc = FrameControl::from_raw(0x00ff);
        assert_eq!(fc.protocol_version(), 3);
        assert_eq!(fc.frame_type(), 3);
        assert_eq!(fc.subtype(), 15);
        assert!(!fc.to_ds() && !fc.order());
    }
}
