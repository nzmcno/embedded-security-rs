//! Whole-payload validation and summary.

use core::fmt;

use crate::beacon::{classify, Beacon, Classification, NearMiss, EDDYSTONE_SERVICE_UUID};
use crate::{iter_ad, AdData, AdEnd, AdType, DecodeError, Flags, ParseError, Uuid};

/// Maximum legacy advertising / scan response data length in octets (Core
/// Spec Vol 6 Part B §2.3.1: AdvData is 0 to 31 octets).
pub const LEGACY_MAX_LEN: usize = 31;
/// Maximum extended advertising data length in octets (upper bound of the
/// HCI LE Read Maximum Advertising Data Length range, Core Spec Vol 4 Part E).
pub const EXTENDED_MAX_LEN: usize = 1650;

/// Which advertising data limit applies to a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadKind {
    /// Legacy advertising or scan response data (≤ 31 octets).
    Legacy,
    /// Extended advertising data (≤ 1650 octets).
    Extended,
}

impl PayloadKind {
    /// Maximum payload length for this kind.
    #[must_use]
    pub const fn max_len(self) -> usize {
        match self {
            Self::Legacy => LEGACY_MAX_LEN,
            Self::Extended => EXTENDED_MAX_LEN,
        }
    }
}

/// Finding severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Minor deviation.
    Low,
    /// Specification violation or structural damage.
    Medium,
    /// Likely exposure of sensitive data.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What a finding reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// Payload longer than allowed for its [`PayloadKind`]. Analysis still
    /// covers up to [`EXTENDED_MAX_LEN`] octets.
    PayloadTooLong {
        /// Observed length.
        len: usize,
        /// Limit for the payload kind.
        max: usize,
    },
    /// Structural error; analysis stopped at this point.
    Malformed(ParseError),
    /// Octets after a zero Length octet (the non-significant part) are not
    /// all zero.
    NonZeroPadding,
    /// More than one Flags structure (CSS Part A §1.3 defines one Flags value
    /// per advertisement); only the first is used in the summary.
    DuplicateFlags,
    /// Reserved Flags bits (5..=7) are set; value is the set reserved bits.
    ReservedFlagBits(u8),
    /// A structure could not be decoded as its type requires (wrong length,
    /// UUID list remainder, invalid UTF-8 text, ...).
    InvalidField(DecodeError),
    /// A data type normally exchanged only out of band (pairing values,
    /// Broadcast_Code) appears in over-the-air advertising data.
    OobSecretType(AdType),
    /// Starts like a supported beacon format but does not match exactly; not
    /// classified.
    BeaconNearMiss(NearMiss),
    /// Eddystone service data is present but 0xFEAA is not in any 16-bit
    /// service UUID list of the same payload.
    EddystoneUuidNotListed,
}

impl FindingKind {
    /// Default severity for this kind.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::OobSecretType(_) => Severity::High,
            Self::PayloadTooLong { .. } | Self::Malformed(_) => Severity::Medium,
            Self::NonZeroPadding | Self::DuplicateFlags | Self::InvalidField(_) => Severity::Low,
            Self::ReservedFlagBits(_) | Self::BeaconNearMiss(_) | Self::EddystoneUuidNotListed => {
                Severity::Info
            }
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLong { len, max } => {
                write!(f, "payload length {len} exceeds limit {max}")
            }
            Self::Malformed(e) => write!(f, "malformed: {e}"),
            Self::NonZeroPadding => f.write_str("non-zero octets after zero-length terminator"),
            Self::DuplicateFlags => f.write_str("Flags appears more than once"),
            Self::ReservedFlagBits(b) => write!(f, "reserved Flags bits set: 0x{b:02X}"),
            Self::InvalidField(e) => write!(f, "invalid field: {e}"),
            Self::OobSecretType(t) => {
                write!(f, "out-of-band pairing data type in advertising data: {t}")
            }
            Self::BeaconNearMiss(n) => write!(f, "beacon layout near miss: {n:?}"),
            Self::EddystoneUuidNotListed => {
                f.write_str("Eddystone service data without 0xFEAA in a service UUID list")
            }
        }
    }
}

/// One validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// Payload offset the finding refers to.
    pub offset: usize,
    /// Severity.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    const PLACEHOLDER: Self = Self {
        offset: 0,
        severity: Severity::Info,
        kind: FindingKind::NonZeroPadding,
    };

    fn new(offset: usize, kind: FindingKind) -> Self {
        Self {
            offset,
            severity: kind.severity(),
            kind,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] offset {}: {}", self.severity, self.offset, self.kind)
    }
}

/// Fixed-capacity findings buffer. Findings beyond `N` are counted in
/// [`Findings::dropped`].
#[derive(Clone)]
pub struct Findings<const N: usize> {
    items: [Finding; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Creates an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [Finding::PLACEHOLDER; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Recorded findings in order of discovery.
    #[must_use]
    pub fn as_slice(&self) -> &[Finding] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Number of recorded findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if no findings are recorded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Highest severity among recorded findings.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.as_slice().iter().map(|f| f.severity).max()
    }

    /// `true` if any recorded finding has this kind.
    #[must_use]
    pub fn contains(&self, kind: &FindingKind) -> bool {
        self.as_slice().iter().any(|f| f.kind == *kind)
    }

    /// Removes all findings and resets the dropped counter.
    pub fn clear(&mut self) {
        self.len = 0;
        self.dropped = 0;
    }

    fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = finding;
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for Findings<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Findings")
            .field("items", &self.as_slice())
            .field("dropped", &self.dropped)
            .finish()
    }
}

/// Summary of an analysed payload.
///
/// `Debug` prints the local name's length, not its text (device names can be
/// personal data).
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary<'a> {
    /// Payload kind used for limit checks.
    pub kind: PayloadKind,
    /// Octets analysed (input length capped at [`EXTENDED_MAX_LEN`]).
    pub analyzed_len: usize,
    /// Length of the significant part: offset of the zero Length octet, of
    /// the structural error, or `analyzed_len`.
    pub significant_len: usize,
    /// Number of structurally complete AD structures.
    pub structures: usize,
    /// `false` if a structural error stopped analysis.
    pub well_formed: bool,
    /// First Flags value.
    pub flags: Option<Flags>,
    /// Local name (Complete preferred over Shortened; first of each kind).
    pub local_name: Option<&'a str>,
    /// `true` if `local_name` came from a Complete Local Name.
    pub local_name_complete: bool,
    /// First TX Power Level.
    pub tx_power: Option<i8>,
    /// First Appearance value.
    pub appearance: Option<u16>,
    /// First classified beacon.
    pub beacon: Option<Beacon<'a>>,
    /// Number of classified beacon structures.
    pub beacon_count: usize,
}

impl Summary<'_> {
    const fn empty(kind: PayloadKind, analyzed_len: usize) -> Self {
        Self {
            kind,
            analyzed_len,
            significant_len: analyzed_len,
            structures: 0,
            well_formed: true,
            flags: None,
            local_name: None,
            local_name_complete: false,
            tx_power: None,
            appearance: None,
            beacon: None,
            beacon_count: 0,
        }
    }
}

impl fmt::Debug for Summary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Summary")
            .field("kind", &self.kind)
            .field("analyzed_len", &self.analyzed_len)
            .field("significant_len", &self.significant_len)
            .field("structures", &self.structures)
            .field("well_formed", &self.well_formed)
            .field("flags", &self.flags)
            .field("local_name_len", &self.local_name.map(str::len))
            .field("local_name_complete", &self.local_name_complete)
            .field("tx_power", &self.tx_power)
            .field("appearance", &self.appearance)
            .field("beacon", &self.beacon)
            .field("beacon_count", &self.beacon_count)
            .finish()
    }
}

/// Parses, validates and classifies a complete advertising payload.
///
/// Findings are appended to `findings` (existing content is kept). Work is
/// bounded by `min(payload.len(), EXTENDED_MAX_LEN)`. Never panics.
pub fn analyze<'a, const N: usize>(
    payload: &'a [u8],
    kind: PayloadKind,
    findings: &mut Findings<N>,
) -> Summary<'a> {
    let max = kind.max_len();
    if payload.len() > max {
        findings.push(Finding::new(
            max,
            FindingKind::PayloadTooLong {
                len: payload.len(),
                max,
            },
        ));
    }
    let analyzed = payload.get(..EXTENDED_MAX_LEN).unwrap_or(payload);
    let mut summary = Summary::empty(kind, analyzed.len());
    let mut feaa_listed = false;
    let mut eddystone_offset: Option<usize> = None;

    let mut iter = iter_ad(analyzed);
    for item in iter.by_ref() {
        let s = match item {
            Ok(s) => s,
            Err(e) => {
                findings.push(Finding::new(e.offset(), FindingKind::Malformed(e)));
                break;
            }
        };
        summary.structures = summary.structures.saturating_add(1);
        let offset = s.offset();
        if s.ad_type().is_oob_secret() {
            findings.push(Finding::new(offset, FindingKind::OobSecretType(s.ad_type())));
        }
        match s.decode() {
            Ok(AdData::Flags(fl)) => {
                if summary.flags.is_some() {
                    findings.push(Finding::new(offset, FindingKind::DuplicateFlags));
                } else {
                    summary.flags = Some(fl);
                }
                if fl.reserved_bits() != 0 {
                    findings.push(Finding::new(
                        offset,
                        FindingKind::ReservedFlagBits(fl.reserved_bits()),
                    ));
                }
            }
            Ok(AdData::ServiceUuids { list, .. }) => {
                if list.contains(Uuid::Uuid16(EDDYSTONE_SERVICE_UUID)) {
                    feaa_listed = true;
                }
            }
            Ok(AdData::LocalName { complete, name }) => {
                let replace = match summary.local_name {
                    None => true,
                    Some(_) => complete && !summary.local_name_complete,
                };
                if replace {
                    summary.local_name = Some(name);
                    summary.local_name_complete = complete;
                }
            }
            Ok(AdData::TxPowerLevel(p)) => {
                if summary.tx_power.is_none() {
                    summary.tx_power = Some(p);
                }
            }
            Ok(AdData::Appearance(a)) => {
                if summary.appearance.is_none() {
                    summary.appearance = Some(a);
                }
            }
            Ok(_) => {}
            Err(e) => findings.push(Finding::new(offset, FindingKind::InvalidField(e))),
        }
        match classify(&s) {
            Classification::Beacon(b) => {
                if matches!(b, Beacon::Eddystone(_)) && eddystone_offset.is_none() {
                    eddystone_offset = Some(offset);
                }
                summary.beacon_count = summary.beacon_count.saturating_add(1);
                if summary.beacon.is_none() {
                    summary.beacon = Some(b);
                }
            }
            Classification::NearMiss(n) => {
                if matches!(
                    n,
                    NearMiss::EddystoneEmpty
                        | NearMiss::EddystoneUnknownFrame(_)
                        | NearMiss::EddystoneLength { .. }
                        | NearMiss::EddystoneTlmVersion(_)
                        | NearMiss::EddystoneUidReservedNonZero
                ) && eddystone_offset.is_none()
                {
                    eddystone_offset = Some(offset);
                }
                findings.push(Finding::new(offset, FindingKind::BeaconNearMiss(n)));
            }
            Classification::NotApplicable => {}
        }
    }

    match iter.end() {
        Some(AdEnd::ZeroLength {
            offset,
            nonzero_padding,
        }) => {
            summary.significant_len = offset;
            if nonzero_padding {
                findings.push(Finding::new(offset, FindingKind::NonZeroPadding));
            }
        }
        Some(AdEnd::Error(e)) => {
            summary.significant_len = e.offset();
            summary.well_formed = false;
        }
        _ => {}
    }

    if let Some(offset) = eddystone_offset {
        if !feaa_listed {
            findings.push(Finding::new(offset, FindingKind::EddystoneUuidNotListed));
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_payload_is_clean() {
        let mut f = Findings::<4>::new();
        let s = analyze(&[], PayloadKind::Legacy, &mut f);
        assert!(f.is_empty());
        assert_eq!(s.structures, 0);
        assert!(s.well_formed);
        assert_eq!(s.significant_len, 0);
    }

    #[test]
    fn legacy_boundary_31_and_32() {
        // 31 octets: 0x1E 0xFF + 29 octets of manufacturer data.
        let mut p = [0u8; 32];
        p[0] = 0x1E;
        p[1] = 0xFF;
        let mut f = Findings::<4>::new();
        let s = analyze(&p[..31], PayloadKind::Legacy, &mut f);
        assert!(f.is_empty(), "{f:?}");
        assert_eq!(s.structures, 1);

        // 32 octets: same structure plus one zero padding octet.
        let mut f = Findings::<4>::new();
        let _ = analyze(&p, PayloadKind::Legacy, &mut f);
        assert!(f.contains(&FindingKind::PayloadTooLong { len: 32, max: 31 }));
        assert_eq!(f.max_severity(), Some(Severity::Medium));

        let mut f = Findings::<4>::new();
        let _ = analyze(&p, PayloadKind::Extended, &mut f);
        assert!(f.is_empty());
    }

    #[test]
    fn duplicate_flags_and_reserved_bits() {
        let p = [0x02, 0x01, 0x06, 0x02, 0x01, 0x26];
        let mut f = Findings::<8>::new();
        let s = analyze(&p, PayloadKind::Legacy, &mut f);
        assert_eq!(s.flags, Some(Flags::from_bits(0x06)));
        assert!(f.contains(&FindingKind::DuplicateFlags));
        assert!(f.contains(&FindingKind::ReservedFlagBits(0x20)));
    }

    #[test]
    fn findings_capacity_exhaustion() {
        let p = [0x02, 0x01, 0x06, 0x02, 0x01, 0x06, 0x02, 0x01, 0x06];
        let mut f = Findings::<1>::new();
        let _ = analyze(&p, PayloadKind::Legacy, &mut f);
        assert_eq!(f.len(), 1);
        assert_eq!(f.dropped(), 1);
        let mut z = Findings::<0>::new();
        let _ = analyze(&p, PayloadKind::Legacy, &mut z);
        assert_eq!(z.len(), 0);
        assert_eq!(z.dropped(), 2);
    }

    #[test]
    fn oob_secret_flagged_high() {
        let p = [0x03, 0x10, 0x00, 0x00];
        let mut f = Findings::<4>::new();
        let _ = analyze(&p, PayloadKind::Legacy, &mut f);
        assert_eq!(f.max_severity(), Some(Severity::High));
        assert!(f.contains(&FindingKind::OobSecretType(AdType::SecurityManagerTkValue)));
    }

    #[test]
    fn local_name_preference() {
        // Shortened "ab" then Complete "abcd".
        let p = [0x03, 0x08, b'a', b'b', 0x05, 0x09, b'a', b'b', b'c', b'd'];
        let mut f = Findings::<4>::new();
        let s = analyze(&p, PayloadKind::Legacy, &mut f);
        assert_eq!(s.local_name, Some("abcd"));
        assert!(s.local_name_complete);
        let text = std::format!("{s:?}");
        assert!(!text.contains("abcd"));
    }

    #[test]
    fn malformed_stops_analysis() {
        let p = [0x02, 0x01, 0x06, 0x09, 0x09, b'x'];
        let mut f = Findings::<4>::new();
        let s = analyze(&p, PayloadKind::Legacy, &mut f);
        assert!(!s.well_formed);
        assert_eq!(s.significant_len, 3);
        assert_eq!(s.structures, 1);
        assert!(f.contains(&FindingKind::Malformed(ParseError::LengthOverrun {
            offset: 3,
            declared: 9,
            available: 2
        })));
    }

    #[test]
    fn eddystone_without_uuid_list() {
        let p = [0x0D, 0x16, 0xAA, 0xFE, 0x30, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut f = Findings::<4>::new();
        let s = analyze(&p, PayloadKind::Legacy, &mut f);
        assert!(matches!(s.beacon, Some(Beacon::Eddystone(_))));
        assert!(f.contains(&FindingKind::EddystoneUuidNotListed));
    }

    #[test]
    fn extended_cap() {
        let p = [0u8; EXTENDED_MAX_LEN + 1];
        let mut f = Findings::<4>::new();
        let s = analyze(&p, PayloadKind::Extended, &mut f);
        assert_eq!(s.analyzed_len, EXTENDED_MAX_LEN);
        assert!(f.contains(&FindingKind::PayloadTooLong {
            len: EXTENDED_MAX_LEN + 1,
            max: EXTENDED_MAX_LEN
        }));
        // First octet is a zero Length: significant part is empty.
        assert_eq!(s.significant_len, 0);
    }

    #[test]
    fn finding_display() {
        let f = Finding::new(3, FindingKind::DuplicateFlags);
        assert_eq!(std::format!("{f}"), "[low] offset 3: Flags appears more than once");
    }
}
