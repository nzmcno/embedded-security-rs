//! Body views for the management subtypes this crate analyses.
//!
//! Formats (IEEE Std 802.11-2020, paraphrased):
//!
//! - Deauthentication (clause 9.3.3.12) / Disassociation (9.3.3.5): Reason
//!   Code (2, little-endian), then optional elements. A group-addressed frame
//!   protected with BIP carries a Management MIC element (ID 76, clause
//!   9.4.2.55) as its last element. An individually addressed protected frame
//!   has the Protected Frame bit set and a CCMP/GCMP-protected body, so its
//!   Reason Code cannot be read without keys.
//! - Beacon (9.3.3.3) / Probe Response (9.3.3.10): Timestamp (8, TSF in
//!   microseconds), Beacon Interval (2, time units), Capability Information
//!   (2; bit 0 ESS, bit 1 IBSS, bit 4 Privacy — clause 9.4.1.4), then
//!   elements `id(1) len(1) body(len)`.
//! - Elements used: SSID (ID 0, 0–32 octets, 9.4.2.2), DS Parameter Set
//!   (ID 3, 1 octet Current Channel, 9.4.2.4), RSN (ID 48, 9.4.2.24: Version 2,
//!   Group Data Cipher Suite 4, Pairwise count 2 + 4·n, AKM count 2 + 4·m,
//!   RSN Capabilities 2; trailing fields may be omitted, in which case RSN
//!   Capabilities default to 0). RSN Capabilities bit 6 is MFPR (management
//!   frame protection required), bit 7 MFPC (capable).

use core::fmt;

use crate::error::{Field, ParseError};
use crate::frame::{MgmtHeader, MgmtSubtype, Reader};
use crate::reason::ReasonCode;

/// Maximum number of elements walked in one body.
pub const ELEMENT_WALK_LIMIT: usize = 256;
/// SSID element ID.
pub const ELEMENT_ID_SSID: u8 = 0;
/// DS Parameter Set element ID.
pub const ELEMENT_ID_DS_PARAMETER_SET: u8 = 3;
/// RSN element ID.
pub const ELEMENT_ID_RSN: u8 = 48;
/// Management MIC element ID (BIP protection of group-addressed frames).
pub const ELEMENT_ID_MANAGEMENT_MIC: u8 = 76;
/// RSN Capabilities: Management Frame Protection Required (bit 6).
pub const RSN_CAP_MFPR: u16 = 0x0040;
/// RSN Capabilities: Management Frame Protection Capable (bit 7).
pub const RSN_CAP_MFPC: u16 = 0x0080;
/// Capability Information: ESS (bit 0).
pub const CAP_ESS: u16 = 0x0001;
/// Capability Information: IBSS (bit 1).
pub const CAP_IBSS: u16 = 0x0002;
/// Capability Information: Privacy (bit 4).
pub const CAP_PRIVACY: u16 = 0x0010;
/// Maximum SSID length in octets.
pub const SSID_MAX_LEN: usize = 32;

/// Interpretation of a management frame body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyView<'a> {
    /// Deauthentication or Disassociation.
    Teardown(Teardown),
    /// Beacon or Probe Response.
    Beacon(BeaconInfo<'a>),
    /// A Beacon/Probe Response or another non-teardown subtype with the
    /// Protected Frame bit set; the body is not interpreted.
    Encrypted {
        /// Body length in octets.
        len: usize,
    },
    /// Any other subtype (including reserved ones); not analysed.
    Other,
}

/// Which teardown frame was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TeardownKind {
    /// Deauthentication (subtype 12).
    Deauthentication,
    /// Disassociation (subtype 10).
    Disassociation,
}

impl fmt::Display for TeardownKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Deauthentication => "deauthentication",
            Self::Disassociation => "disassociation",
        })
    }
}

/// Fields of a Deauthentication / Disassociation body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Teardown {
    /// Deauthentication or Disassociation.
    pub kind: TeardownKind,
    /// Reason Code; `None` when the Protected Frame bit is set (encrypted body).
    pub reason: Option<ReasonCode>,
    /// The Protected Frame bit was set (individually addressed PMF protection).
    pub protected: bool,
    /// A Management MIC element (ID 76) follows the Reason Code (BIP protection
    /// of a group-addressed frame). Presence only: the MIC is not verified.
    pub has_mmie: bool,
}

/// Which beacon-like frame was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BeaconKind {
    /// Beacon (subtype 8).
    Beacon,
    /// Probe Response (subtype 5).
    ProbeResponse,
}

/// Outcome of walking the elements of a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct ElementWalk {
    /// Complete elements visited.
    pub elements: u16,
    /// The walk stopped at an element whose header or body was cut short.
    pub truncated: bool,
    /// The walk stopped after [`ELEMENT_WALK_LIMIT`] elements with input left.
    pub limit_reached: bool,
    /// An interpreted element had an invalid length (SSID > 32 octets, DS
    /// Parameter Set not 1 octet); it was ignored.
    pub invalid_length: bool,
}

/// Summary of an RSN element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RsnSummary {
    /// RSN Version (1 is the only defined value); `None` if the element body
    /// was shorter than 2 octets.
    pub version: Option<u16>,
    /// RSN Capabilities; `None` when absent (the standard's default is 0).
    pub capabilities: Option<u16>,
    /// A field was only partially present (for example a suite count whose
    /// list runs past the element).
    pub malformed: bool,
}

impl RsnSummary {
    /// RSN Capabilities MFPR bit (management frame protection required).
    #[must_use]
    pub const fn mfpr(&self) -> bool {
        match self.capabilities {
            Some(c) => c & RSN_CAP_MFPR != 0,
            None => false,
        }
    }

    /// RSN Capabilities MFPC bit (management frame protection capable).
    #[must_use]
    pub const fn mfpc(&self) -> bool {
        match self.capabilities {
            Some(c) => c & RSN_CAP_MFPC != 0,
            None => false,
        }
    }
}

/// Coarse security class used for evil-twin comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SecurityClass {
    /// Privacy bit clear and no RSN element.
    Open,
    /// Privacy bit set but no RSN element (WEP or WPA1 vendor element; not
    /// distinguished here).
    PrivacyWithoutRsn,
    /// RSN element present.
    Rsn,
}

impl fmt::Display for SecurityClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::PrivacyWithoutRsn => "privacy without rsn",
            Self::Rsn => "rsn",
        })
    }
}

/// Fixed fields and selected elements of a Beacon / Probe Response.
///
/// `Debug` prints the SSID length only, never its bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BeaconInfo<'a> {
    /// Beacon or Probe Response.
    pub kind: BeaconKind,
    /// Timestamp (TSF), microseconds.
    pub tsf: u64,
    /// Beacon Interval, time units (1 TU = 1024 µs).
    pub beacon_interval: u16,
    /// Capability Information (raw).
    pub capability: u16,
    /// First SSID element body (may be empty or longer than 32 octets if
    /// malformed; see [`ElementWalk::invalid_length`]).
    pub ssid: Option<&'a [u8]>,
    /// Current Channel from the first well-formed DS Parameter Set element.
    pub ds_channel: Option<u8>,
    /// Summary of the first RSN element.
    pub rsn: Option<RsnSummary>,
    /// Element walk outcome.
    pub elements: ElementWalk,
}

impl BeaconInfo<'_> {
    /// Privacy bit of Capability Information.
    #[must_use]
    pub const fn privacy(&self) -> bool {
        self.capability & CAP_PRIVACY != 0
    }

    /// Security class: RSN element → [`SecurityClass::Rsn`]; Privacy bit
    /// without RSN → [`SecurityClass::PrivacyWithoutRsn`]; else open.
    #[must_use]
    pub const fn security_class(&self) -> SecurityClass {
        if self.rsn.is_some() {
            SecurityClass::Rsn
        } else if self.privacy() {
            SecurityClass::PrivacyWithoutRsn
        } else {
            SecurityClass::Open
        }
    }

    /// MFPR advertised in the RSN element.
    #[must_use]
    pub const fn mfpr(&self) -> bool {
        match self.rsn {
            Some(r) => r.mfpr(),
            None => false,
        }
    }

    /// `true` when there is no SSID element, or it is empty or all zero
    /// octets (common "hidden network" encodings).
    #[must_use]
    pub fn is_hidden_ssid(&self) -> bool {
        match self.ssid {
            None => true,
            Some(s) => s.iter().all(|&b| b == 0),
        }
    }
}

impl fmt::Debug for BeaconInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeaconInfo")
            .field("kind", &self.kind)
            .field("tsf", &self.tsf)
            .field("beacon_interval", &self.beacon_interval)
            .field("capability", &format_args!("{:#06x}", self.capability))
            .field("ssid_len", &self.ssid.map(<[u8]>::len))
            .field("ds_channel", &self.ds_channel)
            .field("rsn", &self.rsn)
            .field("elements", &self.elements)
            .finish()
    }
}

/// Body interpretation entry point used by [`crate::MgmtFrame::body_view`].
pub(crate) fn view<'a>(header: &MgmtHeader, body: &'a [u8]) -> Result<BodyView<'a>, ParseError> {
    let protected = header.frame_control.protected();
    match header.subtype() {
        MgmtSubtype::Deauthentication => {
            parse_teardown(TeardownKind::Deauthentication, protected, body).map(BodyView::Teardown)
        }
        MgmtSubtype::Disassociation => {
            parse_teardown(TeardownKind::Disassociation, protected, body).map(BodyView::Teardown)
        }
        MgmtSubtype::Beacon | MgmtSubtype::ProbeResponse if protected => {
            Ok(BodyView::Encrypted { len: body.len() })
        }
        MgmtSubtype::Beacon => parse_beacon(BeaconKind::Beacon, body).map(BodyView::Beacon),
        MgmtSubtype::ProbeResponse => {
            parse_beacon(BeaconKind::ProbeResponse, body).map(BodyView::Beacon)
        }
        _ if protected => Ok(BodyView::Encrypted { len: body.len() }),
        _ => Ok(BodyView::Other),
    }
}

fn parse_teardown(kind: TeardownKind, protected: bool, body: &[u8]) -> Result<Teardown, ParseError> {
    if protected {
        return Ok(Teardown {
            kind,
            reason: None,
            protected: true,
            has_mmie: false,
        });
    }
    let mut r = Reader::new(body);
    let reason = ReasonCode::from_u16(u16::from_le_bytes(r.take(Field::ReasonCode)?));
    let mut has_mmie = false;
    walk_elements(r.rest(), |id, _| {
        if id == ELEMENT_ID_MANAGEMENT_MIC {
            has_mmie = true;
        }
    });
    Ok(Teardown {
        kind,
        reason: Some(reason),
        protected: false,
        has_mmie,
    })
}

fn parse_beacon(kind: BeaconKind, body: &[u8]) -> Result<BeaconInfo<'_>, ParseError> {
    let mut r = Reader::new(body);
    let tsf = u64::from_le_bytes(r.take(Field::Timestamp)?);
    let beacon_interval = u16::from_le_bytes(r.take(Field::BeaconInterval)?);
    let capability = u16::from_le_bytes(r.take(Field::CapabilityInfo)?);

    let mut ssid: Option<&[u8]> = None;
    let mut ds_channel: Option<u8> = None;
    let mut rsn: Option<RsnSummary> = None;
    let mut invalid_length = false;
    let mut walk = walk_elements(r.rest(), |id, data| match id {
        ELEMENT_ID_SSID if ssid.is_none() => {
            if data.len() > SSID_MAX_LEN {
                invalid_length = true;
            }
            ssid = Some(data);
        }
        ELEMENT_ID_DS_PARAMETER_SET if ds_channel.is_none() => match data {
            [channel] => ds_channel = Some(*channel),
            _ => invalid_length = true,
        },
        ELEMENT_ID_RSN if rsn.is_none() => rsn = Some(parse_rsn_summary(data)),
        _ => {}
    });
    walk.invalid_length = invalid_length;
    Ok(BeaconInfo {
        kind,
        tsf,
        beacon_interval,
        capability,
        ssid,
        ds_channel,
        rsn,
        elements: walk,
    })
}

/// Walks `id len body` elements, calling `visit` for each complete element.
/// Bounded by the input length and [`ELEMENT_WALK_LIMIT`].
pub(crate) fn walk_elements<'a>(bytes: &'a [u8], mut visit: impl FnMut(u8, &'a [u8])) -> ElementWalk {
    let mut walk = ElementWalk::default();
    let mut rest = bytes;
    while !rest.is_empty() {
        if usize::from(walk.elements) >= ELEMENT_WALK_LIMIT {
            walk.limit_reached = true;
            break;
        }
        let Some((&[id, len], tail)) = rest.split_first_chunk::<2>() else {
            walk.truncated = true;
            break;
        };
        let Some((data, next)) = tail.split_at_checked(usize::from(len)) else {
            walk.truncated = true;
            break;
        };
        visit(id, data);
        walk.elements = walk.elements.saturating_add(1);
        rest = next;
    }
    walk
}

/// Reads the RSN element body up to RSN Capabilities.
pub(crate) fn parse_rsn_summary(body: &[u8]) -> RsnSummary {
    let mut out = RsnSummary {
        version: None,
        capabilities: None,
        malformed: false,
    };
    // Version (2).
    let Some((version, rest)) = body.split_first_chunk::<2>() else {
        out.malformed = !body.is_empty();
        return out;
    };
    out.version = Some(u16::from_le_bytes(*version));
    // Group Data Cipher Suite (4).
    if rest.is_empty() {
        return out;
    }
    let Some((_, rest)) = rest.split_first_chunk::<4>() else {
        out.malformed = true;
        return out;
    };
    // Pairwise Cipher Suite Count + list, then AKM Suite Count + list.
    let mut rest = rest;
    for _ in 0..2 {
        if rest.is_empty() {
            return out;
        }
        let Some(after) = skip_suite_list(rest) else {
            out.malformed = true;
            return out;
        };
        rest = after;
    }
    // RSN Capabilities (2).
    if rest.is_empty() {
        return out;
    }
    let Some((caps, _)) = rest.split_first_chunk::<2>() else {
        out.malformed = true;
        return out;
    };
    out.capabilities = Some(u16::from_le_bytes(*caps));
    out
}

fn skip_suite_list(bytes: &[u8]) -> Option<&[u8]> {
    let (count, rest) = bytes.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_le_bytes(*count)).checked_mul(4)?;
    rest.get(len..)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::MgmtFrame;
    use std::format;

    /// Beacon with SSID, DS Parameter Set and RSN (MFPR + MFPC).
    const BEACON: [u8; 70] = [
        0x80, 0x00, // [0..2]   FC: type 0 subtype 8 (beacon), no flags
        0x00, 0x00, // [2..4]   Duration 0
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // [4..10]  A1 broadcast
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [10..16] A2 SA
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // [16..22] A3 BSSID
        0x10, 0x00, // [22..24] SeqCtl: seq 1, frag 0
        // body
        0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // [24..32] TSF LE = 0x0100_0000_0000_1000
        0x64, 0x00, // [32..34] Beacon Interval 100 TU
        0x11, 0x00, // [34..36] Capability 0x0011: ESS | Privacy
        0x00, 0x07, b'l', b'a', b'b', b'-', b'n', b'e', b't', // [36..45] SSID "lab-net"
        0x03, 0x01, 0x06, // [45..48] DS Parameter Set: channel 6
        0x30, 0x14, // [48..50] RSN, length 20
        0x01, 0x00, // [50..52] Version 1
        0x00, 0x0f, 0xac, 0x04, // [52..56] Group: CCMP-128
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // [56..62] Pairwise count 1: CCMP-128
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, // [62..68] AKM count 1: SAE
        0xc0, 0x00, // [68..70] RSN Capabilities 0x00c0: MFPR (bit 6) | MFPC (bit 7)
    ];

    fn beacon_bytes() -> [u8; 70] {
        BEACON
    }

    #[test]
    fn beacon_fixed_fields_and_elements() {
        let bytes = beacon_bytes();
        let f = MgmtFrame::parse(&bytes).unwrap();
        let BodyView::Beacon(b) = f.body_view().unwrap() else {
            panic!("not a beacon view");
        };
        assert_eq!(b.kind, BeaconKind::Beacon);
        assert_eq!(b.tsf, 0x0100_0000_0000_1000);
        assert_eq!(b.beacon_interval, 100);
        assert_eq!(b.capability, 0x0011);
        assert!(b.privacy());
        assert_eq!(b.ssid, Some(&b"lab-net"[..]));
        assert!(!b.is_hidden_ssid());
        assert_eq!(b.ds_channel, Some(6));
        let rsn = b.rsn.unwrap();
        assert_eq!(rsn.version, Some(1));
        assert_eq!(rsn.capabilities, Some(0x00c0));
        assert!(rsn.mfpr() && rsn.mfpc());
        assert!(!rsn.malformed);
        assert!(b.mfpr());
        assert_eq!(b.security_class(), SecurityClass::Rsn);
        assert_eq!(b.elements.elements, 3);
        assert!(!b.elements.truncated && !b.elements.limit_reached && !b.elements.invalid_length);
    }

    #[test]
    fn beacon_fixed_field_truncation() {
        let bytes = beacon_bytes();
        for len in 24..36 {
            let f = MgmtFrame::parse(&bytes[..len]).unwrap();
            let field = match len {
                24..=31 => Field::Timestamp,
                32..=33 => Field::BeaconInterval,
                _ => Field::CapabilityInfo,
            };
            assert_eq!(f.body_view().unwrap_err(), ParseError::Truncated { field }, "len {len}");
        }
    }

    #[test]
    fn beacon_truncated_inside_elements_never_fails() {
        let bytes = beacon_bytes();
        for len in 36..bytes.len() {
            let f = MgmtFrame::parse(&bytes[..len]).unwrap();
            let BodyView::Beacon(b) = f.body_view().unwrap() else {
                panic!("not a beacon view");
            };
            // Element boundaries are at frame offsets 36, 45, 48 and 70.
            let at_boundary = matches!(len, 36 | 45 | 48);
            assert_eq!(b.elements.truncated, !at_boundary, "len {len}");
        }
    }

    #[test]
    fn probe_response_and_open_security() {
        let mut bytes = beacon_bytes();
        bytes[0] = 0x50; // subtype 5 (probe response)
        bytes[34] = 0x01; // capability: ESS only
        // Drop the RSN element: keep 48 octets.
        let f = MgmtFrame::parse(&bytes[..48]).unwrap();
        let BodyView::Beacon(b) = f.body_view().unwrap() else {
            panic!("not a beacon view");
        };
        assert_eq!(b.kind, BeaconKind::ProbeResponse);
        assert_eq!(b.security_class(), SecurityClass::Open);
        assert!(!b.mfpr());
        bytes[34] = 0x11;
        let f = MgmtFrame::parse(&bytes[..48]).unwrap();
        let BodyView::Beacon(b) = f.body_view().unwrap() else {
            panic!("not a beacon view");
        };
        assert_eq!(b.security_class(), SecurityClass::PrivacyWithoutRsn);
    }

    #[test]
    fn protected_beacon_is_opaque() {
        let mut bytes = beacon_bytes();
        bytes[1] = 0x40;
        let f = MgmtFrame::parse(&bytes).unwrap();
        assert_eq!(f.body_view().unwrap(), BodyView::Encrypted { len: 46 });
    }

    #[test]
    fn invalid_element_lengths() {
        // DS Parameter Set with length 2, then SSID of 33 octets.
        let mut body = [0u8; 12 + 4 + 2 + 33];
        body[12..16].copy_from_slice(&[0x03, 0x02, 0x06, 0x07]);
        body[16] = 0x00;
        body[17] = 33;
        let mut frame = [0u8; 24 + 12 + 4 + 2 + 33];
        frame[0] = 0x80;
        frame[24..].copy_from_slice(&body);
        let f = MgmtFrame::parse(&frame).unwrap();
        let BodyView::Beacon(b) = f.body_view().unwrap() else {
            panic!("not a beacon view");
        };
        assert_eq!(b.ds_channel, None);
        assert_eq!(b.ssid.map(<[u8]>::len), Some(33));
        assert!(b.elements.invalid_length);
        assert!(b.is_hidden_ssid()); // 33 zero octets
    }

    #[test]
    fn first_occurrence_wins() {
        // Two DS Parameter Set elements (6 then 11) and two SSIDs.
        let mut frame = [0u8; 24 + 12 + 6 + 6];
        frame[0] = 0x80;
        frame[36..42].copy_from_slice(&[0x03, 0x01, 0x06, 0x03, 0x01, 0x0b]);
        frame[42..48].copy_from_slice(&[0x00, 0x01, b'a', 0x00, 0x01, b'b']);
        let f = MgmtFrame::parse(&frame).unwrap();
        let BodyView::Beacon(b) = f.body_view().unwrap() else {
            panic!("not a beacon view");
        };
        assert_eq!(b.ds_channel, Some(6));
        assert_eq!(b.ssid, Some(&b"a"[..]));
        assert_eq!(b.elements.elements, 4);
    }

    #[test]
    fn element_walk_limit() {
        // 300 zero-length elements (id 221, len 0).
        let mut data = [0u8; 600];
        for pair in data.chunks_exact_mut(2) {
            pair[0] = 221;
        }
        let walk = walk_elements(&data, |_, _| {});
        assert_eq!(usize::from(walk.elements), ELEMENT_WALK_LIMIT);
        assert!(walk.limit_reached);
        assert!(!walk.truncated);
        // Exactly the limit: not flagged.
        let walk = walk_elements(&data[..2 * ELEMENT_WALK_LIMIT], |_, _| {});
        assert!(!walk.limit_reached);
        // Lone trailing octet.
        let walk = walk_elements(&[0xdd], |_, _| {});
        assert!(walk.truncated);
        assert_eq!(walk.elements, 0);
        assert_eq!(walk_elements(&[], |_, _| {}), ElementWalk::default());
    }

    #[test]
    fn rsn_summary_at_every_boundary() {
        // RSN body from the beacon fixture: [50..70].
        let bytes = beacon_bytes();
        let rsn = &bytes[50..70];
        for len in 0..=rsn.len() {
            let s = parse_rsn_summary(&rsn[..len]);
            // Field boundaries: 0, 2 (after version), 6 (group), 12 (pairwise),
            // 18 (akm), 20 (capabilities).
            let boundary = matches!(len, 0 | 2 | 6 | 12 | 18 | 20);
            assert_eq!(s.malformed, !boundary, "len {len}");
            assert_eq!(s.version.is_some(), len >= 2, "len {len}");
            assert_eq!(s.capabilities.is_some(), len == 20, "len {len}");
        }
    }

    #[test]
    fn rsn_huge_suite_count_is_malformed() {
        // Version 1, group, pairwise count 0xffff with no list.
        let body = [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0xff, 0xff];
        let s = parse_rsn_summary(&body);
        assert!(s.malformed);
        assert_eq!(s.capabilities, None);
        assert!(!s.mfpr());
    }

    #[test]
    fn rsn_capability_bits() {
        let s = RsnSummary {
            version: Some(1),
            capabilities: Some(RSN_CAP_MFPC),
            malformed: false,
        };
        assert!(s.mfpc() && !s.mfpr());
    }

    #[test]
    fn debug_hides_ssid() {
        let bytes = beacon_bytes();
        let f = MgmtFrame::parse(&bytes).unwrap();
        let s = format!("{:?}", f.body_view().unwrap());
        assert!(s.contains("ssid_len: Some(7)"));
        assert!(!s.contains("lab-net"));
        // The 3-octet prefix of the address may appear, the full one never.
        let s = format!("{f:?}");
        assert!(!s.contains("00:00:01"));
    }
}
