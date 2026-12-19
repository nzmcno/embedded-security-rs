//! Advisory product-family hints from ATQA/SAK.
//!
//! **Heuristic.** The mapping paraphrases the SAK-based decision procedure in
//! NXP application note AN10833 "MIFARE type identification procedure"
//! (public document; cited, not reproduced). SAK values are not unique: other
//! vendors' products, emulators and multi-application cards may answer with
//! the same SAK. A hint is a starting point for an asset owner's inventory,
//! never an identification. This crate issues no commands to confirm it.

use crate::atqa_sak::{Atqa, Sak};

/// Advisory family hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FamilyHint {
    /// SAK 0x00 with ATQA 0x0044: NFC Forum Type 2 platform class
    /// (e.g. MIFARE Ultralight / NTAG families).
    Type2Platform,
    /// SAK 0x09: MIFARE Mini class.
    MifareMini,
    /// SAK 0x08 or 0x88: MIFARE Classic 1K class.
    MifareClassic1k,
    /// SAK 0x19: MIFARE Classic 2K class.
    MifareClassic2k,
    /// SAK 0x18: MIFARE Classic 4K class.
    MifareClassic4k,
    /// SAK 0x28: smart-card controller with MIFARE Classic 1K compatible area.
    SmartMxWithClassic1k,
    /// SAK 0x38: smart-card controller with MIFARE Classic 4K compatible area.
    SmartMxWithClassic4k,
    /// SAK 0x10 or 0x11: MIFARE Plus in security level 2 class.
    MifarePlusSl2,
    /// Any other complete SAK with b6 set: ISO/IEC 14443-4 card; family needs
    /// higher-layer information (ATS historical bytes, application data).
    Iso14443Part4,
    /// No hint.
    Unknown,
}

impl FamilyHint {
    /// `true` for hints whose family relies on a proprietary, publicly
    /// deprecated stream cipher for memory access protection. Asset owners
    /// should treat such cards as unsuitable for security decisions and plan
    /// migration; this is posture information, not an attack description.
    #[must_use]
    pub const fn relies_on_legacy_proprietary_crypto(self) -> bool {
        matches!(
            self,
            Self::MifareMini
                | Self::MifareClassic1k
                | Self::MifareClassic2k
                | Self::MifareClassic4k
                | Self::SmartMxWithClassic1k
                | Self::SmartMxWithClassic4k
        )
    }

    /// Short stable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Type2Platform => "type2-platform",
            Self::MifareMini => "mifare-mini-class",
            Self::MifareClassic1k => "mifare-classic-1k-class",
            Self::MifareClassic2k => "mifare-classic-2k-class",
            Self::MifareClassic4k => "mifare-classic-4k-class",
            Self::SmartMxWithClassic1k => "smartcard-with-classic-1k-area",
            Self::SmartMxWithClassic4k => "smartcard-with-classic-4k-area",
            Self::MifarePlusSl2 => "mifare-plus-sl2-class",
            Self::Iso14443Part4 => "iso14443-4",
            Self::Unknown => "unknown",
        }
    }
}

/// Heuristic family hint from the final SAK and, optionally, the ATQA.
#[must_use]
pub fn family_hint(atqa: Option<Atqa>, sak: Sak) -> FamilyHint {
    match sak.to_byte() {
        0x09 => FamilyHint::MifareMini,
        0x08 | 0x88 => FamilyHint::MifareClassic1k,
        0x19 => FamilyHint::MifareClassic2k,
        0x18 => FamilyHint::MifareClassic4k,
        0x28 => FamilyHint::SmartMxWithClassic1k,
        0x38 => FamilyHint::SmartMxWithClassic4k,
        0x10 | 0x11 => FamilyHint::MifarePlusSl2,
        0x00 => {
            if atqa.map(Atqa::to_u16) == Some(0x0044) {
                FamilyHint::Type2Platform
            } else {
                FamilyHint::Unknown
            }
        }
        _ if sak.is_iso14443_4_compliant() => FamilyHint::Iso14443Part4,
        _ => FamilyHint::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hints() {
        let none = None;
        assert_eq!(family_hint(none, Sak::from_byte(0x08)), FamilyHint::MifareClassic1k);
        assert_eq!(family_hint(none, Sak::from_byte(0x88)), FamilyHint::MifareClassic1k);
        assert_eq!(family_hint(none, Sak::from_byte(0x09)), FamilyHint::MifareMini);
        assert_eq!(family_hint(none, Sak::from_byte(0x18)), FamilyHint::MifareClassic4k);
        assert_eq!(family_hint(none, Sak::from_byte(0x19)), FamilyHint::MifareClassic2k);
        assert_eq!(family_hint(none, Sak::from_byte(0x28)), FamilyHint::SmartMxWithClassic1k);
        assert_eq!(family_hint(none, Sak::from_byte(0x38)), FamilyHint::SmartMxWithClassic4k);
        assert_eq!(family_hint(none, Sak::from_byte(0x11)), FamilyHint::MifarePlusSl2);
        assert_eq!(family_hint(none, Sak::from_byte(0x20)), FamilyHint::Iso14443Part4);
        assert_eq!(family_hint(none, Sak::from_byte(0x60)), FamilyHint::Iso14443Part4);
        assert_eq!(family_hint(none, Sak::from_byte(0x24)), FamilyHint::Unknown); // cascade bit
        assert_eq!(family_hint(none, Sak::from_byte(0x00)), FamilyHint::Unknown);
        assert_eq!(
            family_hint(Some(Atqa::from_u16(0x0044)), Sak::from_byte(0x00)),
            FamilyHint::Type2Platform
        );
        assert_eq!(family_hint(none, Sak::from_byte(0x01)), FamilyHint::Unknown);
    }

    #[test]
    fn legacy_crypto_flag() {
        assert!(FamilyHint::MifareClassic1k.relies_on_legacy_proprietary_crypto());
        assert!(FamilyHint::SmartMxWithClassic4k.relies_on_legacy_proprietary_crypto());
        assert!(!FamilyHint::Iso14443Part4.relies_on_legacy_proprietary_crypto());
        assert!(!FamilyHint::Type2Platform.relies_on_legacy_proprietary_crypto());
        assert!(!FamilyHint::MifarePlusSl2.relies_on_legacy_proprietary_crypto());
        assert!(!FamilyHint::Unknown.relies_on_legacy_proprietary_crypto());
    }
}
