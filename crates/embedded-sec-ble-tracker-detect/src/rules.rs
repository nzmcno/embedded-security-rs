//! Data-driven tracker advertisement rules.
//!
//! Every built-in rule is derived from an open, cited document; see
//! `specifications/ble-tracker-detect.md` (sources S1–S10) and
//! `docs/design.md`. "Body" means the AD data after the 2-octet company
//! identifier (Manufacturer Specific Data, AD type 0xFF) or after the 2-octet
//! 16-bit service UUID (Service Data – 16-bit UUID, AD type 0x16). Both
//! identifiers are little-endian on the wire (Bluetooth CSS Part A §1.4,
//! §1.11).

use core::fmt;

use crate::ad::{AD_TYPE_MANUFACTURER_DATA, AD_TYPE_SERVICE_DATA_16};

/// Maximum number of prefix octets a rule can compare.
pub const MAX_PREFIX_LEN: usize = 4;

/// Recognised tracker advertisement format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrackerFormat {
    /// IETF DULT accessory protocol: Service Data 0xFCB2 (draft-ietf-dult-
    /// accessory-protocol-01 §3.4.2, §3.6).
    DultAccessory,
    /// Apple Find My network offline-finding advertisement: Manufacturer
    /// Specific Data, company 0x004C, type 0x12 (Heinrich et al. PoPETs 2021
    /// Table 2; AirGuard 2022 §2.2).
    AppleFindMy,
    /// Samsung SmartTag offline-finding advertisement: Service Data 0xFD5A
    /// (Yu et al., USENIX Security 2024, §4.5.1).
    SamsungSmartTag,
    /// Tile: Service Data 0xFEED or 0xFEEC (Bluetooth SIG member UUIDs
    /// assigned to Tile, Inc.; Heinrich et al. PoPETs 2024 §2.1.3). Layout
    /// not documented; no state.
    Tile,
    /// Google Find My Device / Find Hub Network: Service Data 0xFEAA, frame
    /// type 0x40 or 0x41 (Google Fast Pair FHN specification).
    GoogleFmdn,
    /// A registered tracker marker (selector and marker octets) whose
    /// remaining layout matches no documented rule. Never assigned a state.
    UnknownRegistered(Selector),
    /// Caller-defined format tag for caller-supplied rules.
    Custom(u16),
}

impl TrackerFormat {
    /// Stable 4-octet encoding used as hash input (domain separation between
    /// formats). Not a wire format.
    pub(crate) const fn tag(self) -> [u8; 4] {
        match self {
            Self::DultAccessory => [1, 0, 0, 0],
            Self::AppleFindMy => [2, 0, 0, 0],
            Self::SamsungSmartTag => [3, 0, 0, 0],
            Self::Tile => [4, 0, 0, 0],
            Self::GoogleFmdn => [5, 0, 0, 0],
            Self::UnknownRegistered(sel) => {
                let (kind, id) = sel.parts();
                let b = id.to_le_bytes();
                [6, kind, b[0], b[1]]
            }
            Self::Custom(x) => {
                let b = x.to_le_bytes();
                [7, 0, b[0], b[1]]
            }
        }
    }
}

impl fmt::Display for TrackerFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DultAccessory => f.write_str("DULT accessory"),
            Self::AppleFindMy => f.write_str("Apple Find My"),
            Self::SamsungSmartTag => f.write_str("Samsung SmartTag"),
            Self::Tile => f.write_str("Tile"),
            Self::GoogleFmdn => f.write_str("Google FMDN"),
            Self::UnknownRegistered(sel) => write!(f, "unknown registered format ({sel})"),
            Self::Custom(x) => write!(f, "custom format {x:#06x}"),
        }
    }
}

/// Owner-proximity state of a tracker, only when the format documents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeparationState {
    /// The format indicates the tracker is separated from its owner (DULT
    /// "separated mode", Find My "separated", SmartTag "(premature /
    /// overmature) offline", FMDN "unwanted tracking protection mode").
    Separated,
    /// The format indicates the tracker is near (or connected to) its owner.
    NearOwner,
    /// The format carries no documented owner-proximity indicator, or the
    /// indicator value is undocumented.
    NotIndicated,
}

impl fmt::Display for SeparationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Separated => "separated",
            Self::NearOwner => "near owner",
            Self::NotIndicated => "not indicated",
        })
    }
}

/// Confidence that a rule's identification and state reading are correct,
/// judged from the quality of its sources (see the specification table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Confidence {
    /// Indirect or inferred evidence; or an unknown registered layout.
    Low,
    /// Peer-reviewed reverse engineering or an inference across sources.
    Medium,
    /// Normative or vendor-published layout.
    High,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Which AD structure a rule inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Selector {
    /// Manufacturer Specific Data (AD type 0xFF) with this company identifier.
    ManufacturerData {
        /// Bluetooth SIG company identifier (host order).
        company_id: u16,
    },
    /// Service Data – 16-bit UUID (AD type 0x16) with this UUID.
    ServiceData16 {
        /// 16-bit service UUID (host order).
        uuid: u16,
    },
}

impl Selector {
    /// Returns the body (data after the 2-octet identifier) if this AD
    /// structure matches the selector.
    pub(crate) fn body(self, ad_type: u8, data: &[u8]) -> Option<&[u8]> {
        let (want_type, want_id) = match self {
            Self::ManufacturerData { company_id } => (AD_TYPE_MANUFACTURER_DATA, company_id),
            Self::ServiceData16 { uuid } => (AD_TYPE_SERVICE_DATA_16, uuid),
        };
        if ad_type != want_type {
            return None;
        }
        let (id, body) = data.split_first_chunk::<2>()?;
        if u16::from_le_bytes(*id) == want_id {
            Some(body)
        } else {
            None
        }
    }

    const fn parts(self) -> (u8, u16) {
        match self {
            Self::ManufacturerData { company_id } => (1, company_id),
            Self::ServiceData16 { uuid } => (2, uuid),
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ManufacturerData { company_id } => {
                write!(f, "manufacturer data {company_id:#06x}")
            }
            Self::ServiceData16 { uuid } => write!(f, "service data {uuid:#06x}"),
        }
    }
}

/// Masked comparison of the first `len` body octets (at most
/// [`MAX_PREFIX_LEN`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    bytes: [u8; MAX_PREFIX_LEN],
    mask: [u8; MAX_PREFIX_LEN],
    len: u8,
}

impl Prefix {
    /// Matches any body.
    pub const ANY: Self = Self {
        bytes: [0; MAX_PREFIX_LEN],
        mask: [0; MAX_PREFIX_LEN],
        len: 0,
    };

    /// General constructor: compares `len` octets (clamped to
    /// [`MAX_PREFIX_LEN`]) as `body[i] & mask[i] == bytes[i] & mask[i]`.
    #[must_use]
    pub const fn new(len: u8, bytes: [u8; MAX_PREFIX_LEN], mask: [u8; MAX_PREFIX_LEN]) -> Self {
        let len = if len as usize > MAX_PREFIX_LEN {
            MAX_PREFIX_LEN as u8
        } else {
            len
        };
        Self { bytes, mask, len }
    }

    /// One exact octet.
    #[must_use]
    pub const fn exact1(b0: u8) -> Self {
        Self::new(1, [b0, 0, 0, 0], [0xFF, 0, 0, 0])
    }

    /// Two exact octets.
    #[must_use]
    pub const fn exact2(b0: u8, b1: u8) -> Self {
        Self::new(2, [b0, b1, 0, 0], [0xFF, 0xFF, 0, 0])
    }

    /// One masked octet: `body[0] & mask == value & mask`.
    #[must_use]
    pub const fn masked1(value: u8, mask: u8) -> Self {
        Self::new(1, [value, 0, 0, 0], [mask, 0, 0, 0])
    }

    /// Number of compared octets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// `true` if no octets are compared.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` if the first `min(n, len)` octets of `body` match. A body
    /// shorter than the compared length never matches.
    pub(crate) fn matches_first(&self, body: &[u8], n: usize) -> bool {
        let n = n.min(self.len());
        let Some(head) = body.get(..n) else {
            return false;
        };
        head.iter()
            .zip(self.bytes.iter().zip(self.mask.iter()))
            .all(|(&b, (&want, &m))| b & m == want & m)
    }

    /// `true` if all compared octets match.
    pub(crate) fn matches(&self, body: &[u8]) -> bool {
        self.matches_first(body, self.len())
    }
}

/// Set of small values (0..=15) used by [`StateRule::Field`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ValueSet(u16);

impl ValueSet {
    /// The empty set.
    pub const EMPTY: Self = Self(0);

    /// Set of the given values; values ≥ 16 are ignored.
    #[must_use]
    pub const fn of(values: &[u8]) -> Self {
        let mut bits = 0u16;
        let mut i = 0;
        while i < values.len() {
            let v = values[i];
            if v < 16 {
                bits |= 1u16 << v;
            }
            i += 1;
        }
        Self(bits)
    }

    /// Membership test; values ≥ 16 are never members.
    #[must_use]
    pub const fn contains(self, v: u8) -> bool {
        v < 16 && (self.0 >> v) & 1 == 1
    }
}

/// How a rule derives [`SeparationState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StateRule {
    /// The matched layout itself documents the state.
    Fixed(SeparationState),
    /// `value = (body[offset] >> shift) & mask`; `separated` / `near_owner`
    /// list the documented values; anything else (or a missing octet) is
    /// [`SeparationState::NotIndicated`].
    Field {
        /// Body offset of the state octet.
        offset: u8,
        /// Right shift applied before masking (≥ 8 yields 0).
        shift: u8,
        /// Mask applied after shifting.
        mask: u8,
        /// Values meaning separated.
        separated: ValueSet,
        /// Values meaning near owner.
        near_owner: ValueSet,
    },
}

impl StateRule {
    pub(crate) fn evaluate(self, body: &[u8]) -> SeparationState {
        match self {
            Self::Fixed(s) => s,
            Self::Field {
                offset,
                shift,
                mask,
                separated,
                near_owner,
            } => {
                let Some(&b) = body.get(usize::from(offset)) else {
                    return SeparationState::NotIndicated;
                };
                let v = b.checked_shr(u32::from(shift)).unwrap_or(0) & mask;
                if separated.contains(v) {
                    SeparationState::Separated
                } else if near_owner.contains(v) {
                    SeparationState::NearOwner
                } else {
                    SeparationState::NotIndicated
                }
            }
        }
    }
}

/// Where a rule finds a payload fragment that a cited source documents as
/// stable for a whole rotation period (used for correlation instead of the
/// address). Use [`FragmentRule::None`] when no such fragment is documented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FragmentRule {
    /// No documented stable fragment: correlate per address.
    None,
    /// `body[offset .. offset + len]`; absent if not fully present or empty.
    Range {
        /// Body offset.
        offset: u8,
        /// Fragment length.
        len: u8,
    },
    /// `body[offset ..]`; absent if empty.
    Rest {
        /// Body offset.
        offset: u8,
    },
    /// `body[offset ..]`, only if it is at least `min_len` octets long
    /// (and non-empty); a shorter remainder yields no fragment, so the
    /// candidate is correlated per address. Use this when a source only
    /// makes a remainder of some minimum length identifying (DULT §3.8).
    RestAtLeast {
        /// Body offset.
        offset: u8,
        /// Minimum fragment length in octets.
        min_len: u8,
    },
}

impl FragmentRule {
    pub(crate) fn extract(self, body: &[u8]) -> Option<&[u8]> {
        let frag = match self {
            Self::None => return None,
            Self::Range { offset, len } => {
                let start = usize::from(offset);
                let end = start.checked_add(usize::from(len))?;
                body.get(start..end)?
            }
            Self::Rest { offset } => body.get(usize::from(offset)..)?,
            Self::RestAtLeast { offset, min_len } => {
                let rest = body.get(usize::from(offset)..)?;
                if rest.len() < usize::from(min_len) {
                    return None;
                }
                rest
            }
        };
        if frag.is_empty() {
            None
        } else {
            Some(frag)
        }
    }
}

/// One data-driven identification rule.
///
/// A rule *fully matches* an AD structure when the [`Selector`] matches, the
/// [`Prefix`] matches and the body length is within `[min_len, max_len]`. It
/// *marker-matches* when the selector and the first `marker_len` prefix
/// octets match; a marker match without any full match yields
/// [`TrackerFormat::UnknownRegistered`].
///
/// Build with the `const` builder:
///
/// ```rust
/// use embedded_sec_ble_tracker_detect::{
///     Confidence, Prefix, Selector, SeparationState, StateRule, TrackerFormat, TrackerRule,
/// };
/// // Caller-defined rule for a (hypothetical) in-house test tag that uses the
/// // Bluetooth SIG "reserved for testing" company identifier 0xFFFF.
/// const MY_RULE: TrackerRule = TrackerRule::new(
///     TrackerFormat::Custom(1),
///     Selector::ManufacturerData { company_id: 0xFFFF },
///     Confidence::Low,
/// )
/// .with_prefix(Prefix::exact1(0x7E), 1)
/// .with_body_len(1, 8)
/// .with_state(StateRule::Fixed(SeparationState::NotIndicated));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TrackerRule {
    format: TrackerFormat,
    selector: Selector,
    confidence: Confidence,
    prefix: Prefix,
    marker_len: u8,
    min_len: u8,
    max_len: u8,
    state: StateRule,
    fragment: FragmentRule,
    network_id_at: Option<u8>,
}

impl TrackerRule {
    /// New rule: any prefix, marker = selector only, any body length,
    /// state [`SeparationState::NotIndicated`], no fragment, no network id.
    #[must_use]
    pub const fn new(format: TrackerFormat, selector: Selector, confidence: Confidence) -> Self {
        Self {
            format,
            selector,
            confidence,
            prefix: Prefix::ANY,
            marker_len: 0,
            min_len: 0,
            max_len: u8::MAX,
            state: StateRule::Fixed(SeparationState::NotIndicated),
            fragment: FragmentRule::None,
            network_id_at: None,
        }
    }

    /// Sets the prefix and how many of its leading octets identify the format
    /// family (marker; clamped to the prefix length when matching).
    #[must_use]
    pub const fn with_prefix(mut self, prefix: Prefix, marker_len: u8) -> Self {
        self.prefix = prefix;
        self.marker_len = marker_len;
        self
    }

    /// Sets the inclusive body length range.
    #[must_use]
    pub const fn with_body_len(mut self, min_len: u8, max_len: u8) -> Self {
        self.min_len = min_len;
        self.max_len = max_len;
        self
    }

    /// Sets the state rule.
    #[must_use]
    pub const fn with_state(mut self, state: StateRule) -> Self {
        self.state = state;
        self
    }

    /// Sets the stable-fragment rule. Only use a fragment that a source
    /// documents as constant for a whole rotation period.
    #[must_use]
    pub const fn with_fragment(mut self, fragment: FragmentRule) -> Self {
        self.fragment = fragment;
        self
    }

    /// Body offset of a 1-octet network identifier (DULT Network ID).
    #[must_use]
    pub const fn with_network_id_at(mut self, offset: u8) -> Self {
        self.network_id_at = Some(offset);
        self
    }

    /// Format reported on a full match.
    #[must_use]
    pub const fn format(&self) -> TrackerFormat {
        self.format
    }

    /// Selector.
    #[must_use]
    pub const fn selector(&self) -> Selector {
        self.selector
    }

    /// Confidence reported on a full match.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    pub(crate) fn full_match(&self, body: &[u8]) -> bool {
        let len = body.len();
        len >= usize::from(self.min_len)
            && len <= usize::from(self.max_len)
            && self.prefix.matches(body)
    }

    pub(crate) fn marker_match(&self, body: &[u8]) -> bool {
        self.prefix.matches_first(body, usize::from(self.marker_len))
    }

    pub(crate) fn state_of(&self, body: &[u8]) -> SeparationState {
        self.state.evaluate(body)
    }

    pub(crate) fn fragment_of<'a>(&self, body: &'a [u8]) -> Option<&'a [u8]> {
        self.fragment.extract(body)
    }

    pub(crate) fn network_id_of(&self, body: &[u8]) -> Option<u8> {
        let off = self.network_id_at?;
        body.get(usize::from(off)).copied()
    }
}

const SEL_DULT: Selector = Selector::ServiceData16 { uuid: 0xFCB2 };
const SEL_APPLE: Selector = Selector::ManufacturerData { company_id: 0x004C };
const SEL_SAMSUNG: Selector = Selector::ServiceData16 { uuid: 0xFD5A };
const SEL_TILE: Selector = Selector::ServiceData16 { uuid: 0xFEED };
const SEL_TILE_FEEC: Selector = Selector::ServiceData16 { uuid: 0xFEEC };
const SEL_FMDN: Selector = Selector::ServiceData16 { uuid: 0xFEAA };

/// Minimum DULT proprietary payload length (octets) used as a correlation
/// fragment. draft-ietf-dult-accessory-protocol-01 §3.8: a payload that lets
/// the owner's platform recognise its accessory "without ambiguity" is
/// "a value of 6 bytes minimum". Shorter payloads are not made identifying
/// by any source and could be identical across accessories.
pub(crate) const DULT_MIN_FRAGMENT_LEN: u8 = 6;

/// Built-in rules, in precedence order. Each row cites its sources; see the
/// specification for the full table with confidence rationale.
pub const BUILTIN_RULES: &[TrackerRule] = &[
    // 0. DULT accessory (draft-ietf-dult-accessory-protocol-01 §3.4.2
    //    Table 1, §3.6–§3.9). Body: [0] Network ID, [1] bit 0 near-owner
    //    (1 near-owner, 0 separated), [2..=23] optional proprietary payload.
    //    §3.8: payload values "which may be different between accessories
    //    SHALL rotate at the same time and interval as the MAC address"
    //    (stable within an address rotation period), but the draft does not
    //    make the payload unique per accessory; only an owner-recognisable
    //    value of "6 bytes minimum" is required (§3.8, RPA case). So the
    //    payload is a fragment only when it is >= 6 octets; shorter (or
    //    absent) payloads fall back to the address.
    TrackerRule::new(TrackerFormat::DultAccessory, SEL_DULT, Confidence::High)
        .with_body_len(2, 24)
        .with_state(StateRule::Field {
            offset: 1,
            shift: 0,
            mask: 0x01,
            separated: ValueSet::of(&[0]),
            near_owner: ValueSet::of(&[1]),
        })
        .with_fragment(FragmentRule::RestAtLeast {
            offset: 2,
            min_len: DULT_MIN_FRAGMENT_LEN,
        })
        .with_network_id_at(0),
    // 1. Apple Find My, separated (full key). Heinrich et al. PoPETs 2021
    //    Table 2 / AirGuard 2022 Table 1: [0] 0x12, [1] 0x19 (25), [2] status,
    //    [3..=24] public key bytes p[6..27], [25] key bits p[0] >> 6,
    //    [26] hint. Address and key rotate together (15 min / 24 h), so the
    //    key bytes are stable within a rotation period.
    TrackerRule::new(TrackerFormat::AppleFindMy, SEL_APPLE, Confidence::High)
        .with_prefix(Prefix::exact2(0x12, 0x19), 1)
        .with_body_len(27, 27)
        .with_state(StateRule::Fixed(SeparationState::Separated))
        .with_fragment(FragmentRule::Range { offset: 3, len: 23 }),
    // 2. Apple Find My, nearby / short form: only `12 02 xx xx` (body 4).
    //    AirGuard 2022 §2.2.2: the nearby state does not advertise the second
    //    key part; the octet after 0x12 is the data length (S4 Table 1, S6
    //    Table 2), so `12 02` carries exactly 2 more octets. The value 0x02
    //    itself is not printed in S4 or S6 (S9 only tests "not 0x19"), hence
    //    Low confidence. Other type-0x12 bodies (including a truncated full
    //    frame, whose body[1] is 0x19) are not documented and fall to
    //    UnknownRegistered (no state). Layout of the 2 data octets is not
    //    documented: no fragment.
    TrackerRule::new(TrackerFormat::AppleFindMy, SEL_APPLE, Confidence::Low)
        .with_prefix(Prefix::exact2(0x12, 0x02), 1)
        .with_body_len(4, 4)
        .with_state(StateRule::Fixed(SeparationState::NearOwner)),
    // 3. Samsung SmartTag (Yu et al. §4.5.1, Fig. 6, Table 12). Body is 20
    //    octets: [0] version (high nibble, 1) | adv type (bit 3, 0) | tag
    //    state (low 3 bits), [1..=3] aging counter, [4..=11] privacy ID,
    //    [12] region/flags/battery, [13..=15] reserved, [16..=19] signature.
    //    State 1/2/3 = premature offline / offline / overmature offline;
    //    4 = paired, 5/6 = connected. The privacy ID is constant for 15 min
    //    (24 h in overmature offline).
    TrackerRule::new(TrackerFormat::SamsungSmartTag, SEL_SAMSUNG, Confidence::Medium)
        .with_prefix(Prefix::masked1(0x10, 0xF8), 0)
        .with_body_len(20, 20)
        .with_state(StateRule::Field {
            offset: 0,
            shift: 0,
            mask: 0x07,
            separated: ValueSet::of(&[1, 2, 3]),
            near_owner: ValueSet::of(&[4, 5, 6]),
        })
        .with_fragment(FragmentRule::Range { offset: 4, len: 8 }),
    // 4. Tile: Service Data 0xFEED (SIG member UUID, Tile, Inc.). No
    //    documented state; payload changes every 15 min while the address is
    //    static (Heinrich et al. PoPETs 2024 §2.1.3): per-address correlation.
    TrackerRule::new(TrackerFormat::Tile, SEL_TILE, Confidence::Medium),
    // 5. Tile: Service Data 0xFEEC, also assigned to "Tile, Inc." in the SIG
    //    member UUID list (member_uuids.yaml, checked 2026-12-23). No source
    //    describes its use or layout: same "no state", per-address semantics
    //    as 0xFEED, but Low confidence (registration only).
    TrackerRule::new(TrackerFormat::Tile, SEL_TILE_FEEC, Confidence::Low),
    // 6./7. Google FMDN in unwanted tracking protection (UTP) mode: frame
    //    type 0x41, EID 20 or 32 octets, optional hashed flags octet. UTP maps
    //    to the DULT separated state. In UTP the EID keeps rotating while the
    //    address is fixed (or rotates once per 24 h): per-address correlation.
    TrackerRule::new(TrackerFormat::GoogleFmdn, SEL_FMDN, Confidence::High)
        .with_prefix(Prefix::exact1(0x41), 1)
        .with_body_len(21, 22)
        .with_state(StateRule::Fixed(SeparationState::Separated)),
    TrackerRule::new(TrackerFormat::GoogleFmdn, SEL_FMDN, Confidence::High)
        .with_prefix(Prefix::exact1(0x41), 1)
        .with_body_len(33, 34)
        .with_state(StateRule::Fixed(SeparationState::Separated)),
    // 8./9. Google FMDN frames without UTP (0x40). The FHN spec defines the
    //    frame type as a UTP indication (0x41 on activation, "set back to
    //    0x40" on deactivation) and maps only UTP to a DULT state
    //    (separated). UTP starts on a relayed request, not on separation, so
    //    0x40 says nothing about owner proximity: NotIndicated with Low
    //    confidence (counted by the default follow policy). The FHN
    //    advertisement and the BLE address "should rotate at the same time"
    //    (~1024 s): the EID is a stable fragment within a rotation period.
    TrackerRule::new(TrackerFormat::GoogleFmdn, SEL_FMDN, Confidence::Low)
        .with_prefix(Prefix::exact1(0x40), 1)
        .with_body_len(21, 22)
        .with_state(StateRule::Fixed(SeparationState::NotIndicated))
        .with_fragment(FragmentRule::Range { offset: 1, len: 20 }),
    TrackerRule::new(TrackerFormat::GoogleFmdn, SEL_FMDN, Confidence::Low)
        .with_prefix(Prefix::exact1(0x40), 1)
        .with_body_len(33, 34)
        .with_state(StateRule::Fixed(SeparationState::NotIndicated))
        .with_fragment(FragmentRule::Range { offset: 1, len: 32 }),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_set_membership() {
        let s = ValueSet::of(&[0, 3, 15, 16, 200]);
        assert!(s.contains(0));
        assert!(s.contains(3));
        assert!(s.contains(15));
        assert!(!s.contains(1));
        assert!(!s.contains(16));
        assert!(!s.contains(200));
        assert!(!ValueSet::EMPTY.contains(0));
        assert_eq!(ValueSet::default(), ValueSet::EMPTY);
    }

    #[test]
    fn prefix_exact_and_masked() {
        let p = Prefix::exact2(0x12, 0x19);
        assert_eq!(p.len(), 2);
        assert!(p.matches(&[0x12, 0x19, 0x00]));
        assert!(!p.matches(&[0x12, 0x02]));
        assert!(!p.matches(&[0x12])); // too short never matches
        assert!(p.matches_first(&[0x12], 1));
        assert!(p.matches_first(&[0x12, 0x02], 1));
        let m = Prefix::masked1(0x10, 0xF8);
        assert!(m.matches(&[0x12]));
        assert!(m.matches(&[0x17]));
        assert!(!m.matches(&[0x22]));
        assert!(Prefix::ANY.matches(&[]));
        assert!(Prefix::ANY.is_empty());
    }

    #[test]
    fn prefix_len_is_clamped() {
        let p = Prefix::new(200, [1, 2, 3, 4], [0xFF; 4]);
        assert_eq!(p.len(), MAX_PREFIX_LEN);
        assert!(p.matches(&[1, 2, 3, 4, 5]));
        assert!(!p.matches(&[1, 2, 3]));
    }

    #[test]
    fn selector_body_extraction() {
        let s = Selector::ServiceData16 { uuid: 0xFCB2 };
        // UUID little-endian on the wire.
        assert_eq!(s.body(0x16, &[0xB2, 0xFC, 0x01]), Some(&[0x01][..]));
        assert_eq!(s.body(0x16, &[0xFC, 0xB2, 0x01]), None);
        assert_eq!(s.body(0xFF, &[0xB2, 0xFC, 0x01]), None);
        assert_eq!(s.body(0x16, &[0xB2]), None);
        assert_eq!(s.body(0x16, &[0xB2, 0xFC]), Some(&[][..]));
        let m = Selector::ManufacturerData { company_id: 0x004C };
        assert_eq!(m.body(0xFF, &[0x4C, 0x00, 0x12]), Some(&[0x12][..]));
        assert_eq!(m.body(0x16, &[0x4C, 0x00, 0x12]), None);
    }

    #[test]
    fn state_field_evaluation() {
        let r = StateRule::Field {
            offset: 0,
            shift: 0,
            mask: 0x07,
            separated: ValueSet::of(&[1, 2, 3]),
            near_owner: ValueSet::of(&[4, 5, 6]),
        };
        assert_eq!(r.evaluate(&[0x12]), SeparationState::Separated);
        assert_eq!(r.evaluate(&[0x15]), SeparationState::NearOwner);
        assert_eq!(r.evaluate(&[0x10]), SeparationState::NotIndicated);
        assert_eq!(r.evaluate(&[0x17]), SeparationState::NotIndicated);
        assert_eq!(r.evaluate(&[]), SeparationState::NotIndicated);
        let shifted = StateRule::Field {
            offset: 0,
            shift: 8,
            mask: 0xFF,
            separated: ValueSet::of(&[0]),
            near_owner: ValueSet::EMPTY,
        };
        // Shift >= 8 yields 0 instead of panicking.
        assert_eq!(shifted.evaluate(&[0xFF]), SeparationState::Separated);
    }

    #[test]
    fn fragment_extraction() {
        let body = [0u8, 1, 2, 3, 4];
        assert_eq!(FragmentRule::None.extract(&body), None);
        assert_eq!(
            FragmentRule::Range { offset: 1, len: 3 }.extract(&body),
            Some(&[1, 2, 3][..])
        );
        assert_eq!(FragmentRule::Range { offset: 3, len: 3 }.extract(&body), None);
        assert_eq!(FragmentRule::Range { offset: 0, len: 0 }.extract(&body), None);
        assert_eq!(
            FragmentRule::Rest { offset: 4 }.extract(&body),
            Some(&[4][..])
        );
        assert_eq!(FragmentRule::Rest { offset: 5 }.extract(&body), None);
        assert_eq!(FragmentRule::Rest { offset: 6 }.extract(&body), None);
        assert_eq!(
            FragmentRule::Range { offset: 255, len: 255 }.extract(&body),
            None
        );
        // RestAtLeast: remainder must reach min_len (boundary min-1 / min).
        assert_eq!(
            FragmentRule::RestAtLeast { offset: 1, min_len: 4 }.extract(&body),
            Some(&[1, 2, 3, 4][..])
        );
        assert_eq!(
            FragmentRule::RestAtLeast { offset: 2, min_len: 4 }.extract(&body),
            None
        );
        assert_eq!(
            FragmentRule::RestAtLeast { offset: 2, min_len: 3 }.extract(&body),
            Some(&[2, 3, 4][..])
        );
        // min_len 0 behaves like Rest (still never empty).
        assert_eq!(
            FragmentRule::RestAtLeast { offset: 5, min_len: 0 }.extract(&body),
            None
        );
        assert_eq!(
            FragmentRule::RestAtLeast { offset: 6, min_len: 0 }.extract(&body),
            None
        );
        assert_eq!(
            FragmentRule::RestAtLeast { offset: 0, min_len: 255 }.extract(&body),
            None
        );
    }

    #[test]
    fn dult_fragment_needs_six_octets() {
        let dult = &BUILTIN_RULES[0];
        assert_eq!(dult.format(), TrackerFormat::DultAccessory);
        // Body = Network ID, near-owner octet, payload.
        let five = [0x01, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA];
        let six = [0x01, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA];
        assert!(dult.full_match(&five) && dult.full_match(&six));
        assert_eq!(dult.fragment_of(&five), None);
        assert_eq!(dult.fragment_of(&six), Some(&six[2..]));
        assert_eq!(usize::from(DULT_MIN_FRAGMENT_LEN), 6);
    }

    #[test]
    fn format_tags_are_distinct() {
        let all = [
            TrackerFormat::DultAccessory,
            TrackerFormat::AppleFindMy,
            TrackerFormat::SamsungSmartTag,
            TrackerFormat::Tile,
            TrackerFormat::GoogleFmdn,
            TrackerFormat::UnknownRegistered(Selector::ServiceData16 { uuid: 0xFCB2 }),
            TrackerFormat::UnknownRegistered(Selector::ManufacturerData { company_id: 0xFCB2 }),
            TrackerFormat::Custom(0),
            TrackerFormat::Custom(1),
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(i == j, a.tag() == b.tag(), "{a:?} vs {b:?}");
            }
        }
    }

    #[test]
    fn builtin_rules_are_well_formed() {
        assert_eq!(BUILTIN_RULES.len(), 10);
        for r in BUILTIN_RULES {
            assert!(r.min_len <= r.max_len);
            assert!(usize::from(r.marker_len) <= r.prefix.len());
            assert!(!matches!(r.format, TrackerFormat::UnknownRegistered(_)));
        }
    }

    #[test]
    fn display_strings() {
        assert_eq!(std::format!("{}", TrackerFormat::Tile), "Tile");
        assert_eq!(
            std::format!(
                "{}",
                TrackerFormat::UnknownRegistered(Selector::ServiceData16 { uuid: 0xFD5A })
            ),
            "unknown registered format (service data 0xfd5a)"
        );
        assert_eq!(std::format!("{}", SeparationState::Separated), "separated");
        assert_eq!(std::format!("{}", Confidence::Medium), "medium");
        assert_eq!(
            std::format!("{}", TrackerFormat::Custom(0x2A)),
            "custom format 0x002a"
        );
    }
}
