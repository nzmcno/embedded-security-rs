//! Reason Code field of Deauthentication / Disassociation frames.
//!
//! IEEE Std 802.11-2020, clause 9.4.1.7 (Reason Code field, a 2-octet
//! little-endian value; paraphrased). Only commonly seen codes are named; the
//! numbering was cross-checked against public vendor references (Juniper Mist
//! and Cisco reason-code tables, see `docs/design.md`). Every other value,
//! including the reserved value 0, is preserved as [`ReasonCode::Other`].

use core::fmt;

/// A Reason Code value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ReasonCode {
    /// 1: unspecified reason.
    Unspecified,
    /// 2: previous authentication no longer valid.
    PreviousAuthNotValid,
    /// 3: deauthenticated because the sending STA is leaving (or has left).
    DeauthLeaving,
    /// 4: disassociated due to inactivity.
    Inactivity,
    /// 5: the AP is unable to handle all currently associated STAs.
    ApOverloaded,
    /// 6: Class 2 frame received from a non-authenticated STA.
    Class2FromNonAuthenticated,
    /// 7: Class 3 frame received from a non-associated STA.
    Class3FromNonAssociated,
    /// 8: disassociated because the sending STA is leaving the BSS.
    DisassocLeaving,
    /// 9: STA requesting (re)association is not authenticated.
    NotAuthenticated,
    /// 14: message integrity code (MIC) failure.
    MicFailure,
    /// 15: 4-way handshake timeout.
    FourWayHandshakeTimeout,
    /// 16: group key handshake timeout.
    GroupKeyHandshakeTimeout,
    /// Any other value (reserved or not named by this crate).
    Other(u16),
}

impl ReasonCode {
    /// Maps a wire value.
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        match value {
            1 => Self::Unspecified,
            2 => Self::PreviousAuthNotValid,
            3 => Self::DeauthLeaving,
            4 => Self::Inactivity,
            5 => Self::ApOverloaded,
            6 => Self::Class2FromNonAuthenticated,
            7 => Self::Class3FromNonAssociated,
            8 => Self::DisassocLeaving,
            9 => Self::NotAuthenticated,
            14 => Self::MicFailure,
            15 => Self::FourWayHandshakeTimeout,
            16 => Self::GroupKeyHandshakeTimeout,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Unspecified => 1,
            Self::PreviousAuthNotValid => 2,
            Self::DeauthLeaving => 3,
            Self::Inactivity => 4,
            Self::ApOverloaded => 5,
            Self::Class2FromNonAuthenticated => 6,
            Self::Class3FromNonAssociated => 7,
            Self::DisassocLeaving => 8,
            Self::NotAuthenticated => 9,
            Self::MicFailure => 14,
            Self::FourWayHandshakeTimeout => 15,
            Self::GroupKeyHandshakeTimeout => 16,
            Self::Other(v) => v,
        }
    }

    /// `true` for codes 6 and 7, which a peer legitimately sends when it has
    /// no state for the other side (for example after a reboot). Unprotected
    /// teardown frames carrying them toward a PMF BSS are a common benign case.
    #[must_use]
    pub const fn is_state_mismatch(self) -> bool {
        matches!(
            self,
            Self::Class2FromNonAuthenticated | Self::Class3FromNonAssociated
        )
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Unspecified => "unspecified",
            Self::PreviousAuthNotValid => "previous authentication no longer valid",
            Self::DeauthLeaving => "sender leaving",
            Self::Inactivity => "inactivity",
            Self::ApOverloaded => "ap cannot handle all stations",
            Self::Class2FromNonAuthenticated => "class 2 frame from non-authenticated station",
            Self::Class3FromNonAssociated => "class 3 frame from non-associated station",
            Self::DisassocLeaving => "sender leaving bss",
            Self::NotAuthenticated => "station not authenticated",
            Self::MicFailure => "mic failure",
            Self::FourWayHandshakeTimeout => "4-way handshake timeout",
            Self::GroupKeyHandshakeTimeout => "group key handshake timeout",
            Self::Other(v) => return write!(f, "reason {v}"),
        };
        write!(f, "{text} ({})", self.to_u16())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn round_trip_all_u16() {
        for v in 0..=u16::MAX {
            assert_eq!(ReasonCode::from_u16(v).to_u16(), v);
        }
    }

    #[test]
    fn named_values() {
        assert_eq!(ReasonCode::from_u16(1), ReasonCode::Unspecified);
        assert_eq!(ReasonCode::from_u16(7), ReasonCode::Class3FromNonAssociated);
        assert_eq!(ReasonCode::from_u16(16), ReasonCode::GroupKeyHandshakeTimeout);
        // 0 is reserved; 10..=13 exist in the standard but are not named here.
        assert_eq!(ReasonCode::from_u16(0), ReasonCode::Other(0));
        assert_eq!(ReasonCode::from_u16(12), ReasonCode::Other(12));
        assert_eq!(ReasonCode::from_u16(u16::MAX), ReasonCode::Other(u16::MAX));
    }

    #[test]
    fn state_mismatch_codes() {
        assert!(ReasonCode::from_u16(6).is_state_mismatch());
        assert!(ReasonCode::from_u16(7).is_state_mismatch());
        assert!(!ReasonCode::from_u16(1).is_state_mismatch());
        assert!(!ReasonCode::Other(6).is_state_mismatch());
    }

    #[test]
    fn display() {
        assert_eq!(format!("{}", ReasonCode::Inactivity), "inactivity (4)");
        assert_eq!(format!("{}", ReasonCode::Other(99)), "reason 99");
    }
}
