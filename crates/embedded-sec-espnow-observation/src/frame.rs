//! Receive-only reader for 802.11 action frames that may carry ESP-NOW.
//!
//! Header layout (all multi-octet fields little-endian):
//!
//! ```text
//! offset  size  field
//!      0     2  Frame Control
//!      2     2  Duration
//!      4     6  Address 1 (receiver)
//!     10     6  Address 2 (sender)
//!     16     6  Address 3
//!     22     2  Sequence Control: bits 0-3 fragment, bits 4-15 sequence
//!     24     4  HT Control, only if Frame Control bit 15 is set
//! ```
//!
//! Content of a readable ESP-NOW frame, as Espressif documents it:
//!
//! ```text
//! 7f | 18 fe 34 | random value (4) | one or more vendor elements
//! element: dd | length | 18 fe 34 | 04 | version octet | body (0-250)
//! ```
//!
//! Nothing here builds frames, and no body octet leaves this module.

use core::fmt;

use crate::error::{Field, FrameError};
use crate::issues::Issues;
use crate::mac::MacAddr;

/// Action category "vendor specific".
pub const CATEGORY_VENDOR_SPECIFIC: u8 = 127;
/// Organization identifier that ESP-NOW uses.
pub const ESPRESSIF_OUI: [u8; 3] = [0x18, 0xfe, 0x34];
/// Element ID "vendor specific".
pub const ELEMENT_ID_VENDOR: u8 = 221;
/// Type of an ESP-NOW element.
pub const ESPNOW_ELEMENT_TYPE: u8 = 4;
/// Length of the Frame Check Sequence.
pub const FCS_LEN: usize = 4;
/// Longest body in version 1.0.
pub const MAX_BODY_LEN_V1: u16 = 250;
/// Longest body in version 2.0 (ESP-IDF v5.4.2 and later).
pub const MAX_BODY_LEN_V2: u16 = 1470;
/// Longest body in version 2.0 with ESP-IDF v5.4 and v5.4.1. Only longer
/// bodies are reported.
pub const MAX_BODY_LEN_V2_EARLY: u16 = 1490;
/// Most ESP-NOW elements in a version 2.0 frame: 1470 octets need 6 elements
/// of at most 250.
pub const MAX_ELEMENTS_V2: u8 = 6;
/// Most elements that are walked in one frame.
pub const ELEMENT_WALK_LIMIT: usize = 32;

/// Category 127 and the Espressif OUI: the first octets of a readable frame.
const ESPRESSIF_ACTION_PREFIX: [u8; 4] = [
    CATEGORY_VENDOR_SPECIFIC,
    ESPRESSIF_OUI[0],
    ESPRESSIF_OUI[1],
    ESPRESSIF_OUI[2],
];
const CCMP_HEADER_LEN: usize = 8;
const CCMP_MIC_LEN: usize = 8;
/// Category, OUI, random value and one element with an empty body.
const MIN_ESPNOW_CONTENT_LEN: usize = 1 + 3 + 4 + 7;
/// Key ID in the only published capture of protected ESP-NOW frames.
const OBSERVED_KEY_ID: u8 = 3;

/// Whether the supplied octets end with the 4-octet Frame Check Sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fcs {
    /// The FCS was already removed, for example by `esp-radio`.
    Absent,
    /// The last 4 octets are the FCS. They are cut off and not verified.
    Present,
}

/// What Address 3 contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Address3 {
    /// Broadcast, as Espressif documents it for ESP-NOW.
    Broadcast,
    /// The receiver's address. Published captures of ESP8266 devices show
    /// this for ESP-NOW; stations also use it towards their access point.
    Receiver,
    /// The sender's address, as access points use it.
    Sender,
    /// Another address.
    Other,
}

/// ESP-NOW version from the low 4 bits of the version octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Version {
    /// Value 1: version 1.0.
    V1,
    /// Value 2: version 2.0. That version 2.0 uses the value 2 is an
    /// assumption; no published capture was found.
    V2,
    /// Any other value.
    Unknown(u8),
}

impl Version {
    const fn from_octet(octet: u8) -> Self {
        match octet & 0x0f {
            1 => Self::V1,
            2 => Self::V2,
            other => Self::Unknown(other),
        }
    }
}

/// The version values seen, one bit for each of the 16 possible values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VersionSet(u16);

impl VersionSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    const fn bit(version: Version) -> u16 {
        1u16 << match version {
            Version::V1 => 1,
            Version::V2 => 2,
            Version::Unknown(value) => value & 0x0f,
        }
    }

    /// `true` if `version` was seen.
    #[must_use]
    pub const fn contains(self, version: Version) -> bool {
        self.0 & Self::bit(version) != 0
    }

    /// `true` if nothing was seen.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// `true` if a value other than 1 and 2 was seen.
    #[must_use]
    pub const fn has_unknown(self) -> bool {
        self.0 & !(Self::bit(Version::V1) | Self::bit(Version::V2)) != 0
    }

    pub(crate) fn insert(&mut self, version: Version) {
        self.0 |= Self::bit(version);
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// Metadata of a readable ESP-NOW frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct EspNowInfo {
    /// The four octets after the OUI, read as a big-endian number. Only useful
    /// for comparing frames.
    pub random_value: u32,
    /// Version of the first ESP-NOW element.
    pub version: Version,
    /// Versions of all ESP-NOW elements.
    pub versions: VersionSet,
    /// Number of ESP-NOW elements.
    pub elements: u8,
    /// Number of body octets that are present, over all ESP-NOW elements.
    pub body_len: u16,
    /// Number of octets after the last vendor element.
    pub trailing_len: usize,
}

/// How well a protected action frame matches ESP-NOW.
///
/// The category and the OUI of a protected frame are encrypted, so an outsider
/// cannot be certain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectedGuess {
    /// Unicast receiver, Address 3 broadcast, CCMP header with key ID 3, long
    /// enough. The published capture of protected ESP-NOW frames looks like
    /// this. It is one capture of one pair of devices.
    Likely,
    /// The same with another key ID.
    Possible,
    /// Anything else, for example ordinary protected management frames
    /// between a station and its access point. Protected ESP-NOW frames of a
    /// device that does not put broadcast into Address 3 also end up here.
    CannotTell,
}

/// The readable header in front of CCMP-protected content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CcmpHeader {
    /// 48-bit packet number.
    pub packet_number: u64,
    /// Key ID, 0 to 3.
    pub key_id: u8,
}

impl CcmpHeader {
    fn read(body: &[u8]) -> Option<Self> {
        let (header, _) = body.split_first_chunk::<CCMP_HEADER_LEN>()?;
        let [pn0, pn1, reserved, key, pn2, pn3, pn4, pn5] = *header;
        // Extended IV has to be set, the other low bits are reserved.
        if reserved != 0 || key & 0x3f != 0x20 {
            return None;
        }
        Some(Self {
            packet_number: u64::from_be_bytes([0, 0, pn5, pn4, pn3, pn2, pn1, pn0]),
            key_id: key >> 6,
        })
    }
}

/// Metadata of an action frame with the Protected bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ProtectedInfo {
    /// How well the frame matches ESP-NOW.
    pub guess: ProtectedGuess,
    /// CCMP header, or `None` if the content does not start with a valid one.
    pub header: Option<CcmpHeader>,
    /// Octets between the CCMP header and an 8-octet MIC, or `None` if the
    /// frame is too short for both. For one ESP-NOW element this is the body
    /// length plus 15.
    pub content_len: Option<usize>,
}

/// What an action frame contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Content {
    /// Readable ESP-NOW frame.
    EspNow(EspNowInfo),
    /// Vendor action frame with Espressif's OUI, but without an ESP-NOW
    /// element.
    EspressifOther {
        /// Type of the first vendor element with Espressif's OUI, if any.
        first_type: Option<u8>,
    },
    /// Readable action frame of another kind.
    OtherAction {
        /// Category octet.
        category: u8,
        /// OUI, only read for category 127.
        oui: Option<[u8; 3]>,
    },
    /// Action frame with the Protected bit.
    Protected(ProtectedInfo),
    /// Not the first fragment of a frame: the octets that would tell the kind
    /// are in another frame.
    Fragment,
}

/// Metadata of one action frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ActionFrame {
    /// Address 1.
    pub receiver: MacAddr,
    /// Address 2. Anybody can send a frame with any address here.
    pub sender: MacAddr,
    /// What Address 3 contains.
    pub address3: Address3,
    /// Sequence number, 0 to 4095.
    pub sequence: u16,
    /// Fragment number, 0 to 15.
    pub fragment: u8,
    /// Retry bit.
    pub retry: bool,
    /// Protected bit.
    pub protected_bit: bool,
    /// Deviations from the documented ESP-NOW format. For content other than
    /// [`Content::EspNow`] only the deviations of the header are meaningful.
    pub issues: Issues,
    /// Content.
    pub content: Content,
}

/// Reads the metadata of one 802.11 action frame.
///
/// `bytes` has to start at Frame Control. Remove a radiotap header first. For
/// ESP-IDF's promiscuous callback, `rx_ctrl.sig_len` includes the FCS.
///
/// # Errors
///
/// [`FrameError::NotAction`] for other frame types,
/// [`FrameError::UnsupportedProtocolVersion`] for a version other than 0, and
/// [`FrameError::Truncated`] if the frame ends before it can be classified.
/// A damaged ESP-NOW element is not an error; see [`ActionFrame::issues`].
pub fn inspect_frame(bytes: &[u8], fcs: Fcs) -> Result<ActionFrame, FrameError> {
    let frame = match fcs {
        Fcs::Absent => bytes,
        Fcs::Present => bytes
            .len()
            .checked_sub(FCS_LEN)
            .and_then(|len| bytes.get(..len))
            .ok_or(FrameError::Truncated { field: Field::Fcs })?,
    };
    let mut reader = Reader { rest: frame };

    let control = u16::from_le_bytes(reader.take(Field::FrameControl)?);
    let version = (control & 0x0003) as u8;
    if version != 0 {
        return Err(FrameError::UnsupportedProtocolVersion(version));
    }
    let frame_type = ((control >> 2) & 0x0003) as u8;
    let subtype = ((control >> 4) & 0x000f) as u8;
    let mut issues = Issues::NONE;
    match (frame_type, subtype) {
        (0, 13) => {}
        (0, 14) => issues.insert(Issues::ACTION_NO_ACK),
        _ => {
            return Err(FrameError::NotAction {
                frame_type,
                subtype,
            })
        }
    }
    let retry = control & 0x0800 != 0;
    let protected_bit = control & 0x4000 != 0;
    if control & 0x0300 != 0 {
        issues.insert(Issues::DS_BITS);
    }

    let _duration: [u8; 2] = reader.take(Field::Duration)?;
    let receiver = MacAddr::new(reader.take(Field::Address1)?);
    let sender = MacAddr::new(reader.take(Field::Address2)?);
    let third = MacAddr::new(reader.take(Field::Address3)?);
    let sequence_control = u16::from_le_bytes(reader.take(Field::SequenceControl)?);
    if control & 0x8000 != 0 {
        let _ht_control: [u8; 4] = reader.take(Field::HtControl)?;
    }
    if !sender.is_valid_sender() {
        issues.insert(Issues::INVALID_SENDER);
    }
    let fragment = (sequence_control & 0x000f) as u8;
    if control & 0x0400 != 0 || fragment != 0 {
        issues.insert(Issues::FRAGMENTED);
    }
    let address3 = if third.is_broadcast() {
        Address3::Broadcast
    } else if third == receiver {
        Address3::Receiver
    } else if third == sender {
        Address3::Sender
    } else {
        Address3::Other
    };

    let readable = !protected_bit || reader.rest.starts_with(&ESPRESSIF_ACTION_PREFIX);
    let content = if fragment != 0 {
        Content::Fragment
    } else if readable {
        if protected_bit {
            issues.insert(Issues::PROTECTED_BUT_READABLE);
        }
        read_content(&mut reader, &mut issues)?
    } else {
        Content::Protected(read_protected(reader.rest, receiver, address3))
    };

    Ok(ActionFrame {
        receiver,
        sender,
        address3,
        sequence: sequence_control >> 4,
        fragment,
        retry,
        protected_bit,
        issues,
        content,
    })
}

fn read_content(reader: &mut Reader<'_>, issues: &mut Issues) -> Result<Content, FrameError> {
    let [category]: [u8; 1] = reader.take(Field::Category)?;
    if category != CATEGORY_VENDOR_SPECIFIC {
        return Ok(Content::OtherAction {
            category,
            oui: None,
        });
    }
    let oui: [u8; 3] = reader.take(Field::OrganizationId)?;
    if oui != ESPRESSIF_OUI {
        return Ok(Content::OtherAction {
            category,
            oui: Some(oui),
        });
    }
    let random_value = u32::from_be_bytes(reader.take(Field::RandomValue)?);
    Ok(walk_elements(reader.rest, random_value, issues))
}

/// Walks the vendor elements. Stops at the first octet that is not the ID of a
/// vendor element, because the documentation allows no other elements.
fn walk_elements(content: &[u8], random_value: u32, issues: &mut Issues) -> Content {
    let mut rest = content;
    let mut walked = 0usize;
    let mut trailing_len = 0usize;
    let mut first: Option<Version> = None;
    let mut versions = VersionSet::EMPTY;
    let mut first_other_type: Option<u8> = None;
    let mut elements = 0u8;
    let mut body_len = 0u16;
    let mut previous_more: Option<bool> = None;

    while let Some((&id, after_id)) = rest.split_first() {
        if id != ELEMENT_ID_VENDOR {
            issues.insert(Issues::TRAILING_BYTES);
            trailing_len = rest.len();
            break;
        }
        if walked == ELEMENT_WALK_LIMIT {
            issues.insert(Issues::TOO_MANY_ELEMENTS);
            trailing_len = rest.len();
            break;
        }
        walked += 1;

        let Some((&declared, after_len)) = after_id.split_first() else {
            issues.insert(Issues::ELEMENT_TRUNCATED);
            break;
        };
        let element = match after_len.split_at_checked(usize::from(declared)) {
            Some((element, next)) => {
                rest = next;
                element
            }
            None => {
                issues.insert(Issues::ELEMENT_TRUNCATED);
                rest = &[];
                after_len
            }
        };

        let Some((oui, after_oui)) = element.split_first_chunk::<3>() else {
            issues.insert(Issues::ELEMENT_TOO_SHORT);
            continue;
        };
        if *oui != ESPRESSIF_OUI {
            issues.insert(Issues::FOREIGN_ELEMENT);
            continue;
        }
        let Some((&element_type, after_type)) = after_oui.split_first() else {
            issues.insert(Issues::ELEMENT_TOO_SHORT);
            continue;
        };
        if element_type != ESPNOW_ELEMENT_TYPE {
            issues.insert(Issues::FOREIGN_ELEMENT);
            first_other_type = first_other_type.or(Some(element_type));
            continue;
        }
        let Some((&version_octet, body)) = after_type.split_first() else {
            issues.insert(Issues::ELEMENT_TOO_SHORT);
            continue;
        };

        elements = elements.saturating_add(1);
        // One element holds at most 250 body octets, so this always fits.
        body_len = body_len.saturating_add(u16::try_from(body.len()).unwrap_or(u16::MAX));
        let version = Version::from_octet(version_octet);
        versions.insert(version);
        if first.is_some_and(|earlier| earlier != version) {
            issues.insert(Issues::MIXED_VERSIONS);
        }
        first = first.or(Some(version));
        match version {
            Version::V1 => {
                if version_octet & 0xf0 != 0 {
                    issues.insert(Issues::RESERVED_BITS);
                }
                if elements > 1 {
                    issues.insert(Issues::EXTRA_ELEMENT);
                }
            }
            Version::V2 => {
                if version_octet & 0xe0 != 0 {
                    issues.insert(Issues::RESERVED_BITS);
                }
                if previous_more == Some(false) {
                    issues.insert(Issues::MORE_DATA_MISMATCH);
                }
                previous_more = Some(version_octet & 0x10 != 0);
                if elements > MAX_ELEMENTS_V2 {
                    issues.insert(Issues::TOO_MANY_ELEMENTS);
                }
            }
            Version::Unknown(_) => {}
        }
    }

    if previous_more == Some(true) {
        issues.insert(Issues::MORE_DATA_MISMATCH);
    }
    if body_len > MAX_BODY_LEN_V2_EARLY {
        issues.insert(Issues::BODY_TOO_LONG);
    }
    match first {
        Some(version) => Content::EspNow(EspNowInfo {
            random_value,
            version,
            versions,
            elements,
            body_len,
            trailing_len,
        }),
        None => Content::EspressifOther {
            first_type: first_other_type,
        },
    }
}

fn read_protected(body: &[u8], receiver: MacAddr, address3: Address3) -> ProtectedInfo {
    let header = CcmpHeader::read(body);
    let content_len = body.len().checked_sub(CCMP_HEADER_LEN + CCMP_MIC_LEN);
    let long_enough = content_len.is_some_and(|len| len >= MIN_ESPNOW_CONTENT_LEN);
    let guess = match header {
        Some(ccmp)
            if long_enough && !receiver.is_group() && address3 == Address3::Broadcast =>
        {
            if ccmp.key_id == OBSERVED_KEY_ID {
                ProtectedGuess::Likely
            } else {
                ProtectedGuess::Possible
            }
        }
        _ => ProtectedGuess::CannotTell,
    };
    ProtectedInfo {
        guess,
        header,
        content_len,
    }
}

/// Bounds-checked forward reader.
struct Reader<'a> {
    rest: &'a [u8],
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self, field: Field) -> Result<[u8; N], FrameError> {
        let Some((head, tail)) = self.rest.split_first_chunk::<N>() else {
            return Err(FrameError::Truncated { field });
        };
        self.rest = tail;
        Ok(*head)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1 => f.write_str("1.0"),
            Self::V2 => f.write_str("2.0"),
            Self::Unknown(value) => write!(f, "unknown ({value})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn version_values_and_set() {
        assert_eq!(Version::from_octet(0x01), Version::V1);
        assert_eq!(Version::from_octet(0x12), Version::V2);
        assert_eq!(Version::from_octet(0xf0), Version::Unknown(0));
        assert_eq!(Version::from_octet(0x0f), Version::Unknown(15));
        assert_eq!(Version::V2.to_string(), "2.0");
        assert_eq!(Version::Unknown(7).to_string(), "unknown (7)");

        let mut set = VersionSet::EMPTY;
        assert!(set.is_empty());
        set.insert(Version::V1);
        set.insert(Version::V2);
        assert!(!set.has_unknown());
        assert!(set.contains(Version::V1) && set.contains(Version::V2));
        set.insert(Version::Unknown(0));
        assert!(set.has_unknown());
        assert!(!set.contains(Version::Unknown(3)));
    }

    #[test]
    fn ccmp_header_layout() {
        // PN0 = 0x01 ... PN5 = 0x06, so the packet number is 0x060504030201.
        let header = [0x01, 0x02, 0x00, 0xe0, 0x03, 0x04, 0x05, 0x06];
        assert_eq!(
            CcmpHeader::read(&header),
            Some(CcmpHeader {
                packet_number: 0x0605_0403_0201,
                key_id: 3,
            })
        );
        assert_eq!(CcmpHeader::read(&header[..7]), None);
        for (index, value) in [(2, 0x01), (3, 0xc0), (3, 0x21)] {
            let mut damaged = header;
            damaged[index] = value;
            assert_eq!(CcmpHeader::read(&damaged), None, "octet {index}");
        }
    }
}
