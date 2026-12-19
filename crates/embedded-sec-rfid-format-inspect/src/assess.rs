//! Consistency and advisory findings over one Type A activation record.

use core::fmt;

use crate::ats::{parse_ats, Ats, FSCI_BASE_MAX};
use crate::atqa_sak::{Atqa, Sak, UidSize};
use crate::error::Error;
use crate::family::{family_hint, FamilyHint};
use crate::uid::{uid_from_cascade_levels, CascadeLevel, Uid, UidKind, CASCADE_TAG};

/// Activation metadata supplied by the caller (all fields optional).
///
/// `Debug` is redacting (UID bytes are never printed; ATS shown by length).
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TypeAObservation<'a> {
    /// ATQA as reported by the reader.
    pub atqa: Option<Atqa>,
    /// Final SAK (the one that completes the UID).
    pub sak: Option<Sak>,
    /// Complete UID, if the reader reports it directly.
    pub uid: Option<Uid>,
    /// Raw anti-collision cascade levels (UID CLn + BCC), if available.
    pub cascade_levels: &'a [CascadeLevel],
    /// ATS bytes without CRC_A, if the card was activated at ISO/IEC 14443-4.
    pub ats: Option<&'a [u8]>,
}

impl<'a> TypeAObservation<'a> {
    /// An observation with every field empty.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            atqa: None,
            sak: None,
            uid: None,
            cascade_levels: &[],
            ats: None,
        }
    }
}

impl Default for TypeAObservation<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for TypeAObservation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypeAObservation")
            .field("atqa", &self.atqa)
            .field("sak", &self.sak)
            .field("uid", &self.uid)
            .field("cascade_levels", &self.cascade_levels.len())
            .field("ats_len", &self.ats.map(<[u8]>::len))
            .finish()
    }
}

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// What kind of statement a finding makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingClass {
    /// A value violates the standard's coding rules.
    Malformed,
    /// Two supplied values contradict each other.
    Inconsistent,
    /// Security posture information for the asset owner.
    Advisory,
    /// Context only (includes heuristic family hints).
    Informational,
}

/// Finding kinds. None of them carries UID bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// ATQA UID-size bits use the reserved value `11`.
    AtqaUidSizeRfu,
    /// ATQA anti-collision bits b5..b1 do not have exactly one bit set.
    AtqaAnticollisionBitsInvalid {
        /// The b5..b1 value.
        bits: u8,
    },
    /// ATQA RFU bits (b6, b16..b13) are set.
    AtqaRfuBitsSet,
    /// UID length differs from the size announced by ATQA.
    UidLengthMismatch {
        /// Length implied by ATQA.
        expected: u8,
        /// Supplied UID length.
        actual: u8,
    },
    /// Single-size UID starting with 0x08: random ID, changes per activation.
    UidRandomId,
    /// Single-size UID whose first byte is a reserved value.
    UidRfuPrefix,
    /// Final cascade level begins with the cascade-tag value 0x88, which is
    /// ambiguous with a cascade tag.
    CascadeTagInFinalLevel,
    /// Number of supplied cascade levels is not 1..=3.
    CascadeLevelCountInvalid {
        /// Supplied count (saturating).
        count: u8,
    },
    /// A non-final cascade level does not start with the cascade tag.
    CascadeTagMissing {
        /// Cascade level (1-based).
        level: u8,
    },
    /// BCC of a cascade level is not the XOR of its four UID CLn bytes.
    BccMismatch {
        /// Cascade level (1-based).
        level: u8,
    },
    /// The UID assembled from cascade levels differs from the supplied UID.
    CascadeLevelsUidMismatch,
    /// Cascade levels imply a UID size different from ATQA.
    CascadeLevelsAtqaMismatch,
    /// Final SAK still has the cascade bit set (UID not complete).
    SakCascadeBitInFinalSak,
    /// An ATS was supplied although SAK does not announce ISO/IEC 14443-4.
    AtsWithoutPart4Sak,
    /// The ATS could not be parsed.
    AtsMalformed {
        /// Parse error.
        error: Error,
    },
    /// ATS T0 b8 (RFU) set.
    AtsT0RfuBitSet,
    /// ATS FSCI is reserved (13..=15).
    AtsFsciRfu,
    /// ATS FSCI is 9..=12, defined only by a later edition of the standard.
    AtsFsciExtended,
    /// ATS TA1 b4 (RFU) set.
    AtsTa1RfuBitSet,
    /// ATS TB1 FWI = 15 (RFU).
    AtsFwiRfu,
    /// ATS TB1 SFGI = 15 (RFU).
    AtsSfgiRfu,
    /// ATS TC1 RFU bits set.
    AtsTc1RfuBitsSet,
    /// Bytes after the TL-delimited ATS (CRC_A passed by mistake?).
    AtsTrailingBytes {
        /// Number of trailing bytes (saturating).
        count: u8,
    },
    /// Heuristic family hint (AN10833-style); not an identification.
    FamilyIdentified {
        /// The hint.
        hint: FamilyHint,
    },
    /// The hinted family relies on deprecated proprietary cryptography;
    /// do not base security decisions on it and plan migration.
    LegacyProprietaryCrypto {
        /// The hint that triggered the advisory.
        hint: FamilyHint,
    },
}

impl FindingKind {
    /// Default severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::AtqaUidSizeRfu
            | Self::UidLengthMismatch { .. }
            | Self::CascadeLevelCountInvalid { .. }
            | Self::CascadeTagMissing { .. }
            | Self::BccMismatch { .. }
            | Self::CascadeLevelsUidMismatch
            | Self::CascadeLevelsAtqaMismatch
            | Self::SakCascadeBitInFinalSak
            | Self::AtsMalformed { .. }
            | Self::LegacyProprietaryCrypto { .. } => Severity::Medium,
            Self::AtqaAnticollisionBitsInvalid { .. }
            | Self::AtqaRfuBitsSet
            | Self::UidRfuPrefix
            | Self::CascadeTagInFinalLevel
            | Self::AtsWithoutPart4Sak
            | Self::AtsT0RfuBitSet
            | Self::AtsFsciRfu
            | Self::AtsTa1RfuBitSet
            | Self::AtsFwiRfu
            | Self::AtsSfgiRfu
            | Self::AtsTc1RfuBitsSet
            | Self::AtsTrailingBytes { .. } => Severity::Low,
            Self::UidRandomId | Self::AtsFsciExtended | Self::FamilyIdentified { .. } => {
                Severity::Info
            }
        }
    }

    /// Classification.
    #[must_use]
    pub const fn class(&self) -> FindingClass {
        match self {
            Self::AtqaUidSizeRfu
            | Self::AtqaAnticollisionBitsInvalid { .. }
            | Self::AtqaRfuBitsSet
            | Self::UidRfuPrefix
            | Self::CascadeLevelCountInvalid { .. }
            | Self::CascadeTagMissing { .. }
            | Self::BccMismatch { .. }
            | Self::SakCascadeBitInFinalSak
            | Self::AtsMalformed { .. }
            | Self::AtsT0RfuBitSet
            | Self::AtsFsciRfu
            | Self::AtsTa1RfuBitSet
            | Self::AtsFwiRfu
            | Self::AtsSfgiRfu
            | Self::AtsTc1RfuBitsSet
            | Self::AtsTrailingBytes { .. } => FindingClass::Malformed,
            Self::UidLengthMismatch { .. }
            | Self::CascadeLevelsUidMismatch
            | Self::CascadeLevelsAtqaMismatch
            | Self::AtsWithoutPart4Sak
            | Self::CascadeTagInFinalLevel => FindingClass::Inconsistent,
            Self::LegacyProprietaryCrypto { .. } => FindingClass::Advisory,
            Self::UidRandomId | Self::AtsFsciExtended | Self::FamilyIdentified { .. } => {
                FindingClass::Informational
            }
        }
    }

    /// `true` for findings derived from heuristics rather than coding rules.
    #[must_use]
    pub const fn is_heuristic(&self) -> bool {
        matches!(
            self,
            Self::FamilyIdentified { .. } | Self::LegacyProprietaryCrypto { .. }
        )
    }

    /// Stable short code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::AtqaUidSizeRfu => "14443A-ATQA-UIDSIZE-RFU",
            Self::AtqaAnticollisionBitsInvalid { .. } => "14443A-ATQA-ANTICOLL",
            Self::AtqaRfuBitsSet => "14443A-ATQA-RFU",
            Self::UidLengthMismatch { .. } => "14443A-UID-LEN-MISMATCH",
            Self::UidRandomId => "14443A-UID-RANDOM",
            Self::UidRfuPrefix => "14443A-UID-RFU-PREFIX",
            Self::CascadeTagInFinalLevel => "14443A-CT-IN-FINAL-LEVEL",
            Self::CascadeLevelCountInvalid { .. } => "14443A-CL-COUNT",
            Self::CascadeTagMissing { .. } => "14443A-CT-MISSING",
            Self::BccMismatch { .. } => "14443A-BCC-MISMATCH",
            Self::CascadeLevelsUidMismatch => "14443A-CL-UID-MISMATCH",
            Self::CascadeLevelsAtqaMismatch => "14443A-CL-ATQA-MISMATCH",
            Self::SakCascadeBitInFinalSak => "14443A-SAK-CASCADE",
            Self::AtsWithoutPart4Sak => "14443A-ATS-WITHOUT-L4-SAK",
            Self::AtsMalformed { .. } => "14443A-ATS-MALFORMED",
            Self::AtsT0RfuBitSet => "14443A-ATS-T0-RFU",
            Self::AtsFsciRfu => "14443A-ATS-FSCI-RFU",
            Self::AtsFsciExtended => "14443A-ATS-FSCI-EXT",
            Self::AtsTa1RfuBitSet => "14443A-ATS-TA1-RFU",
            Self::AtsFwiRfu => "14443A-ATS-FWI-RFU",
            Self::AtsSfgiRfu => "14443A-ATS-SFGI-RFU",
            Self::AtsTc1RfuBitsSet => "14443A-ATS-TC1-RFU",
            Self::AtsTrailingBytes { .. } => "14443A-ATS-TRAILING",
            Self::FamilyIdentified { .. } => "14443A-FAMILY-HINT",
            Self::LegacyProprietaryCrypto { .. } => "14443A-LEGACY-CRYPTO",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Fixed-capacity finding sink; overflow is counted in [`Findings::dropped`].
///
/// RAM estimate: `N * size_of::<Option<FindingKind>>()` (a few bytes per
/// slot; the largest variant carries an `Error`) plus two counters.
#[derive(Debug, Clone)]
pub struct Findings<const N: usize> {
    items: [Option<FindingKind>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// An empty sink.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Appends a finding; returns `false` (and counts a drop) when full.
    pub fn push(&mut self, kind: FindingKind) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(kind);
                self.len = self.len.saturating_add(1);
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &FindingKind> + '_ {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// `true` when this exact finding is stored.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|k| *k == kind)
    }

    /// Highest stored severity.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(FindingKind::severity).max()
    }

    /// Removes all findings and resets the drop counter.
    pub fn clear(&mut self) {
        self.items = [None; N];
        self.len = 0;
        self.dropped = 0;
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary returned by [`assess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AssessSummary {
    /// UID size announced by ATQA.
    pub atqa_uid_size: Option<UidSize>,
    /// The UID used for checks (supplied, else assembled from cascade levels).
    pub uid: Option<Uid>,
    /// Heuristic family hint from SAK/ATQA.
    pub family_hint: Option<FamilyHint>,
    /// SAK announces ISO/IEC 14443-4.
    pub iso14443_4: Option<bool>,
}

fn saturating_u8(value: usize) -> u8 {
    u8::try_from(value).unwrap_or(u8::MAX)
}

/// Evaluates one activation record and appends findings.
///
/// Checks (paraphrased from ISO/IEC 14443-3/-4 and NXP AN10833):
/// ATQA coding; UID length vs. ATQA; UID first-byte class; cascade levels
/// (count, cascade tag, BCC, agreement with UID and ATQA); final-SAK cascade
/// bit; ATS presence vs. SAK; ATS coding; heuristic family hint and the
/// legacy-cryptography advisory.
pub fn assess<const N: usize>(obs: &TypeAObservation<'_>, findings: &mut Findings<N>) -> AssessSummary {
    if let Some(atqa) = obs.atqa {
        assess_atqa(atqa, findings);
    }

    let level_uid = if obs.cascade_levels.is_empty() {
        None
    } else {
        assess_cascade_levels(obs.cascade_levels, obs.atqa, findings)
    };
    if let (Some(supplied), Some(assembled)) = (obs.uid, level_uid) {
        if supplied != assembled {
            findings.push(FindingKind::CascadeLevelsUidMismatch);
        }
    }
    let uid = obs.uid.or(level_uid);
    if let Some(uid) = uid {
        assess_uid(&uid, obs.atqa, findings);
    }

    let mut hint = None;
    if let Some(sak) = obs.sak {
        if !sak.is_uid_complete() {
            findings.push(FindingKind::SakCascadeBitInFinalSak);
        }
        let h = family_hint(obs.atqa, sak);
        hint = Some(h);
        if h != FamilyHint::Unknown {
            findings.push(FindingKind::FamilyIdentified { hint: h });
        }
        if h.relies_on_legacy_proprietary_crypto() {
            findings.push(FindingKind::LegacyProprietaryCrypto { hint: h });
        }
    }

    if let Some(ats_bytes) = obs.ats {
        if let Some(sak) = obs.sak {
            if !sak.is_iso14443_4_compliant() {
                findings.push(FindingKind::AtsWithoutPart4Sak);
            }
        }
        match parse_ats(ats_bytes) {
            Ok(ats) => assess_ats(&ats, findings),
            Err(error) => {
                findings.push(FindingKind::AtsMalformed { error });
            }
        }
    }

    AssessSummary {
        atqa_uid_size: obs.atqa.map(Atqa::uid_size),
        uid,
        family_hint: hint,
        iso14443_4: obs.sak.map(Sak::is_iso14443_4_compliant),
    }
}

fn assess_atqa<const N: usize>(atqa: Atqa, findings: &mut Findings<N>) {
    if atqa.uid_size() == UidSize::Rfu {
        findings.push(FindingKind::AtqaUidSizeRfu);
    }
    if !atqa.has_single_anticollision_bit() {
        findings.push(FindingKind::AtqaAnticollisionBitsInvalid {
            bits: atqa.anticollision_bits(),
        });
    }
    if atqa.rfu_bits() != 0 {
        findings.push(FindingKind::AtqaRfuBitsSet);
    }
}

/// Checks levels and returns the assembled UID when the structure allows it.
fn assess_cascade_levels<const N: usize>(
    levels: &[CascadeLevel],
    atqa: Option<Atqa>,
    findings: &mut Findings<N>,
) -> Option<Uid> {
    let count = levels.len();
    if !(1..=3).contains(&count) {
        findings.push(FindingKind::CascadeLevelCountInvalid {
            count: saturating_u8(count),
        });
    }
    // Inspect at most three levels (the maximum the standard defines).
    for (i, level) in levels.iter().take(3).enumerate() {
        let number = saturating_u8(i.saturating_add(1));
        if !level.bcc_valid() {
            findings.push(FindingKind::BccMismatch { level: number });
        }
        let is_final = i.saturating_add(1) == count;
        if !is_final && !level.has_cascade_tag() {
            findings.push(FindingKind::CascadeTagMissing { level: number });
        }
    }
    if let Some(expected) = atqa.and_then(|a| a.uid_size().cascade_levels()) {
        if (1..=3).contains(&count) && usize::from(expected) != count {
            findings.push(FindingKind::CascadeLevelsAtqaMismatch);
        }
    }
    uid_from_cascade_levels(levels).ok()
}

fn assess_uid<const N: usize>(uid: &Uid, atqa: Option<Atqa>, findings: &mut Findings<N>) {
    if let Some(expected) = atqa.and_then(|a| a.uid_size().expected_len()) {
        if expected != uid.len() {
            findings.push(FindingKind::UidLengthMismatch {
                expected: saturating_u8(expected),
                actual: saturating_u8(uid.len()),
            });
        }
    }
    match uid.kind() {
        UidKind::RandomId => {
            findings.push(FindingKind::UidRandomId);
        }
        UidKind::Rfu => {
            findings.push(FindingKind::UidRfuPrefix);
        }
        UidKind::FixedNonUnique | UidKind::ProprietaryFixed | UidKind::ManufacturerCoded { .. } => {}
    }
    if uid.final_level_first_byte() == CASCADE_TAG {
        findings.push(FindingKind::CascadeTagInFinalLevel);
    }
}

fn assess_ats<const N: usize>(ats: &Ats<'_>, findings: &mut Findings<N>) {
    if ats.t0_rfu_bit_set() {
        findings.push(FindingKind::AtsT0RfuBitSet);
    }
    match ats.fsci() {
        0..=FSCI_BASE_MAX => {}
        9..=12 => {
            findings.push(FindingKind::AtsFsciExtended);
        }
        _ => {
            findings.push(FindingKind::AtsFsciRfu);
        }
    }
    if ats.ta1().rfu_bit_set() {
        findings.push(FindingKind::AtsTa1RfuBitSet);
    }
    if ats.tb1().fwi() == 15 {
        findings.push(FindingKind::AtsFwiRfu);
    }
    if ats.tb1().sfgi() == 15 {
        findings.push(FindingKind::AtsSfgiRfu);
    }
    if ats.tc1().rfu_bits() != 0 {
        findings.push(FindingKind::AtsTc1RfuBitsSet);
    }
    if ats.trailing_len() > 0 {
        findings.push(FindingKind::AtsTrailingBytes {
            count: saturating_u8(ats.trailing_len()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn sink_capacity() {
        let mut f: Findings<1> = Findings::new();
        assert!(f.push(FindingKind::UidRandomId));
        assert!(!f.push(FindingKind::AtqaRfuBitsSet));
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.max_severity(), Some(Severity::Info));
        f.clear();
        assert!(f.is_empty());
    }

    #[test]
    fn empty_observation_has_no_findings() {
        let mut f: Findings<4> = Findings::new();
        let s = assess(&TypeAObservation::new(), &mut f);
        assert!(f.is_empty());
        assert_eq!(s.family_hint, None);
        assert_eq!(s.uid, None);
    }

    #[test]
    fn observation_debug_redacts_uid() {
        let mut obs = TypeAObservation::new();
        obs.uid = Some(Uid::new(&[0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6]).unwrap());
        let s = format!("{obs:?}");
        assert!(!s.contains("161") && !s.contains("A1"));
    }

    #[test]
    fn heuristic_flags() {
        assert!(FindingKind::LegacyProprietaryCrypto {
            hint: FamilyHint::MifareClassic1k
        }
        .is_heuristic());
        assert!(!FindingKind::BccMismatch { level: 1 }.is_heuristic());
        assert_eq!(
            FindingKind::LegacyProprietaryCrypto {
                hint: FamilyHint::MifareClassic1k
            }
            .class(),
            FindingClass::Advisory
        );
    }
}
