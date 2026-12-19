//! Pairing method, association model and security level derivation
//! (Core Vol 3 Part H §2.3.5.1, Tables 2.6–2.8; Vol 3 Part C §10.2.1).

use core::fmt;

use crate::pdu::{AuthReq, IoCapability, PairingFeatures};

/// Smallest valid encryption key size in octets (Core Vol 3 Part H §2.3.4).
pub const MIN_KEY_SIZE: u8 = 7;
/// Largest valid encryption key size in octets (Core Vol 3 Part H §2.3.4).
pub const MAX_KEY_SIZE: u8 = 16;

/// `true` if `octets` is a valid encryption key size (7..=16).
#[must_use]
pub const fn is_valid_key_size(octets: u8) -> bool {
    octets >= MIN_KEY_SIZE && octets <= MAX_KEY_SIZE
}

/// Pairing method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PairingMethod {
    /// LE legacy pairing (at least one side did not set the SC flag).
    LegacyPairing,
    /// LE Secure Connections pairing (both sides set the SC flag;
    /// Core Vol 3 Part H §3.5.1, SC field).
    SecureConnections,
}

impl PairingMethod {
    /// Negotiated method from the two AuthReq octets.
    #[must_use]
    pub const fn negotiate(initiator: AuthReq, responder: AuthReq) -> Self {
        if initiator.secure_connections() && responder.secure_connections() {
            Self::SecureConnections
        } else {
            Self::LegacyPairing
        }
    }
}

impl fmt::Display for PairingMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LegacyPairing => "LE legacy pairing",
            Self::SecureConnections => "LE Secure Connections",
        })
    }
}

/// Who displays and who inputs the passkey (Core Vol 3 Part H Table 2.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasskeyRoles {
    /// Initiator displays, responder inputs.
    InitiatorDisplaysResponderInputs,
    /// Responder displays, initiator inputs.
    ResponderDisplaysInitiatorInputs,
    /// Both devices input (both KeyboardOnly).
    BothInput,
}

/// Association model (key generation method) selected for Phase 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AssociationModel {
    /// Just Works: unauthenticated, no MITM protection.
    JustWorks,
    /// Passkey Entry: authenticated.
    PasskeyEntry(PasskeyRoles),
    /// Numeric Comparison (LE Secure Connections only): authenticated.
    NumericComparison,
    /// Out of Band: authenticated only if the OOB channel resists
    /// eavesdropping (Core Vol 3 Part H §2.3.5.1, text after Table 2.8).
    OutOfBand,
}

impl AssociationModel {
    /// Authentication property of the resulting key.
    #[must_use]
    pub const fn key_authentication(self) -> KeyAuthentication {
        match self {
            Self::JustWorks => KeyAuthentication::Unauthenticated,
            Self::PasskeyEntry(_) | Self::NumericComparison => KeyAuthentication::Authenticated,
            Self::OutOfBand => KeyAuthentication::DependsOnOobChannel,
        }
    }
}

impl fmt::Display for AssociationModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::JustWorks => "Just Works",
            Self::PasskeyEntry(PasskeyRoles::InitiatorDisplaysResponderInputs) => {
                "Passkey Entry (initiator displays, responder inputs)"
            }
            Self::PasskeyEntry(PasskeyRoles::ResponderDisplaysInitiatorInputs) => {
                "Passkey Entry (responder displays, initiator inputs)"
            }
            Self::PasskeyEntry(PasskeyRoles::BothInput) => {
                "Passkey Entry (initiator and responder input)"
            }
            Self::NumericComparison => "Numeric Comparison",
            Self::OutOfBand => "Out of Band",
        })
    }
}

/// Authentication property of the generated STK/LTK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAuthentication {
    /// No MITM protection.
    Unauthenticated,
    /// MITM protection (Passkey Entry, Numeric Comparison).
    Authenticated,
    /// Out of Band: authenticated only if the OOB mechanism is known to be
    /// secure from eavesdropping; otherwise the spec requires it be treated as
    /// unauthenticated. The caller decides via
    /// [`Policy::assume_oob_authenticated`](crate::Policy::assume_oob_authenticated).
    DependsOnOobChannel,
}

impl KeyAuthentication {
    /// Resolves to `true` (authenticated) or `false`, given the caller's
    /// assumption about the OOB channel.
    #[must_use]
    pub const fn is_authenticated(self, assume_oob_authenticated: bool) -> bool {
        match self {
            Self::Unauthenticated => false,
            Self::Authenticated => true,
            Self::DependsOnOobChannel => assume_oob_authenticated,
        }
    }
}

/// LE security mode 1 level (Core Vol 3 Part C §10.2.1). Ordered from weakest
/// to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecurityLevel {
    /// Level 1: no authentication and no encryption.
    Level1,
    /// Level 2: unauthenticated pairing with encryption.
    Level2,
    /// Level 3: authenticated pairing with encryption.
    Level3,
    /// Level 4: authenticated LE Secure Connections pairing with encryption
    /// using a 128-bit strength (16-octet) key.
    Level4,
}

impl SecurityLevel {
    /// Level number 1..=4.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Level1 => 1,
            Self::Level2 => 2,
            Self::Level3 => 3,
            Self::Level4 => 4,
        }
    }

    /// Level that a completed pairing with these properties provides, or
    /// `None` when `key_size` is outside 7..=16 (no valid encryption).
    #[must_use]
    pub const fn from_pairing(
        method: PairingMethod,
        authenticated: bool,
        key_size: u8,
    ) -> Option<Self> {
        if !is_valid_key_size(key_size) {
            return None;
        }
        Some(
            match (method, authenticated, key_size == MAX_KEY_SIZE) {
                (PairingMethod::SecureConnections, true, true) => Self::Level4,
                (_, true, _) => Self::Level3,
                (_, false, _) => Self::Level2,
            },
        )
    }
}

impl fmt::Display for SecurityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LE security mode 1 level {}", self.number())
    }
}

/// Core Vol 3 Part H Table 2.8: maps the two IO capabilities to an association
/// model, for the case where the IO capabilities are used (see
/// [`select_association_model`]).
///
/// Returns `None` if either capability is a reserved value (no mapping is
/// defined).
#[must_use]
pub fn map_io_capabilities(
    method: PairingMethod,
    initiator: IoCapability,
    responder: IoCapability,
) -> Option<AssociationModel> {
    use AssociationModel::{JustWorks, NumericComparison, PasskeyEntry};
    use IoCapability::{
        DisplayOnly, DisplayYesNo, KeyboardDisplay, KeyboardOnly, NoInputNoOutput, Reserved,
    };
    use PasskeyRoles::{
        BothInput, InitiatorDisplaysResponderInputs, ResponderDisplaysInitiatorInputs,
    };

    let sc = matches!(method, PairingMethod::SecureConnections);
    let responder_displays = PasskeyEntry(ResponderDisplaysInitiatorInputs);
    let initiator_displays = PasskeyEntry(InitiatorDisplaysResponderInputs);

    // Rows: responder; columns: initiator (as laid out in Table 2.8).
    let model = match (responder, initiator) {
        (Reserved(_), _) | (_, Reserved(_)) => return None,
        (NoInputNoOutput, _) | (_, NoInputNoOutput) => JustWorks,

        (DisplayOnly, DisplayOnly | DisplayYesNo) => JustWorks,
        (DisplayOnly, KeyboardOnly | KeyboardDisplay) => responder_displays,

        (DisplayYesNo, DisplayOnly) => JustWorks,
        (DisplayYesNo, DisplayYesNo) => {
            if sc {
                NumericComparison
            } else {
                JustWorks
            }
        }
        (DisplayYesNo, KeyboardOnly) => responder_displays,
        (DisplayYesNo, KeyboardDisplay) => {
            if sc {
                NumericComparison
            } else {
                responder_displays
            }
        }

        (KeyboardOnly, KeyboardOnly) => PasskeyEntry(BothInput),
        (KeyboardOnly, DisplayOnly | DisplayYesNo | KeyboardDisplay) => initiator_displays,

        (KeyboardDisplay, DisplayOnly) => initiator_displays,
        (KeyboardDisplay, DisplayYesNo | KeyboardDisplay) => {
            if sc {
                NumericComparison
            } else {
                initiator_displays
            }
        }
        (KeyboardDisplay, KeyboardOnly) => responder_displays,
    };
    Some(model)
}

/// Core Vol 3 Part H §2.3.5.1 with Tables 2.6 (legacy) and 2.7 (Secure
/// Connections): selects the association model from both Pairing Feature
/// Exchange PDUs.
///
/// 1. OOB: legacy requires both OOB flags present; Secure Connections
///    requires at least one.
/// 2. Otherwise, if neither side set MITM: Just Works.
/// 3. Otherwise: [`map_io_capabilities`] (Table 2.8).
///
/// Reserved OOB flag values are treated as "not present". Returns `None` only
/// when step 3 meets a reserved IO capability.
#[must_use]
pub fn select_association_model(
    method: PairingMethod,
    initiator: &PairingFeatures,
    responder: &PairingFeatures,
) -> Option<AssociationModel> {
    let i_oob = initiator.oob.is_present();
    let r_oob = responder.oob.is_present();
    let use_oob = match method {
        PairingMethod::LegacyPairing => i_oob && r_oob,
        PairingMethod::SecureConnections => i_oob || r_oob,
    };
    if use_oob {
        return Some(AssociationModel::OutOfBand);
    }
    if !initiator.auth_req.mitm() && !responder.auth_req.mitm() {
        return Some(AssociationModel::JustWorks);
    }
    map_io_capabilities(method, initiator.io_capability, responder.io_capability)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::{KeyDistribution, OobDataFlag};

    fn features(io: IoCapability, oob: bool, mitm: bool, sc: bool) -> PairingFeatures {
        let mut auth = 0x01;
        if mitm {
            auth |= AuthReq::MITM;
        }
        if sc {
            auth |= AuthReq::SC;
        }
        PairingFeatures {
            io_capability: io,
            oob: if oob {
                OobDataFlag::Present
            } else {
                OobDataFlag::NotPresent
            },
            auth_req: AuthReq::from_bits(auth),
            max_key_size: 16,
            initiator_keys: KeyDistribution::NONE,
            responder_keys: KeyDistribution::NONE,
        }
    }

    #[test]
    fn method_requires_both_sc() {
        let sc = AuthReq::from_bits(AuthReq::SC);
        let no = AuthReq::from_bits(0);
        assert_eq!(PairingMethod::negotiate(sc, sc), PairingMethod::SecureConnections);
        assert_eq!(PairingMethod::negotiate(sc, no), PairingMethod::LegacyPairing);
        assert_eq!(PairingMethod::negotiate(no, sc), PairingMethod::LegacyPairing);
        assert_eq!(PairingMethod::negotiate(no, no), PairingMethod::LegacyPairing);
    }

    #[test]
    fn key_size_validity_boundaries() {
        assert!(!is_valid_key_size(0));
        assert!(!is_valid_key_size(6));
        assert!(is_valid_key_size(7));
        assert!(is_valid_key_size(16));
        assert!(!is_valid_key_size(17));
        assert!(!is_valid_key_size(255));
    }

    #[test]
    fn levels() {
        use PairingMethod::*;
        assert_eq!(SecurityLevel::from_pairing(SecureConnections, true, 16), Some(SecurityLevel::Level4));
        assert_eq!(SecurityLevel::from_pairing(SecureConnections, true, 15), Some(SecurityLevel::Level3));
        assert_eq!(SecurityLevel::from_pairing(LegacyPairing, true, 16), Some(SecurityLevel::Level3));
        assert_eq!(SecurityLevel::from_pairing(SecureConnections, false, 16), Some(SecurityLevel::Level2));
        assert_eq!(SecurityLevel::from_pairing(LegacyPairing, false, 7), Some(SecurityLevel::Level2));
        assert_eq!(SecurityLevel::from_pairing(SecureConnections, true, 6), None);
        assert_eq!(SecurityLevel::from_pairing(SecureConnections, true, 17), None);
        assert!(SecurityLevel::Level1 < SecurityLevel::Level4);
    }

    #[test]
    fn reserved_io_capability_unmapped() {
        assert_eq!(
            map_io_capabilities(
                PairingMethod::SecureConnections,
                IoCapability::Reserved(5),
                IoCapability::DisplayOnly
            ),
            None
        );
        // Not consulted when neither side sets MITM: Just Works.
        let i = features(IoCapability::Reserved(9), false, false, true);
        let r = features(IoCapability::DisplayOnly, false, false, true);
        assert_eq!(
            select_association_model(PairingMethod::SecureConnections, &i, &r),
            Some(AssociationModel::JustWorks)
        );
    }

    /// Table 2.6 (legacy): OOB only if both have OOB data; then MITM rule.
    #[test]
    fn table_2_6_legacy_oob_mitm_rules() {
        use AssociationModel::*;
        let m = PairingMethod::LegacyPairing;
        // DisplayYesNo/KeyboardDisplay would give Passkey Entry via IO caps,
        // so "Use IO Capabilities" is distinguishable from Just Works.
        let io_i = IoCapability::KeyboardDisplay;
        let io_r = IoCapability::DisplayOnly;
        let io = PasskeyEntry(PasskeyRoles::ResponderDisplaysInitiatorInputs);
        // (initiator oob, initiator mitm, responder oob, responder mitm) -> expected
        let cases = [
            ((true, true), (true, true), OutOfBand),
            ((true, false), (true, true), OutOfBand),
            ((false, true), (true, true), io),
            ((false, false), (true, true), io),
            ((true, true), (true, false), OutOfBand),
            ((true, false), (true, false), OutOfBand),
            ((false, true), (true, false), io),
            ((false, false), (true, false), JustWorks),
            ((true, true), (false, true), io),
            ((true, false), (false, true), io),
            ((false, true), (false, true), io),
            ((false, false), (false, true), io),
            ((true, true), (false, false), io),
            ((true, false), (false, false), JustWorks),
            ((false, true), (false, false), io),
            ((false, false), (false, false), JustWorks),
        ];
        for ((i_oob, i_mitm), (r_oob, r_mitm), expected) in cases {
            let i = features(io_i, i_oob, i_mitm, false);
            let r = features(io_r, r_oob, r_mitm, false);
            assert_eq!(select_association_model(m, &i, &r), Some(expected));
        }
    }

    /// Table 2.7 (Secure Connections): OOB if either has OOB data.
    #[test]
    fn table_2_7_sc_oob_mitm_rules() {
        use AssociationModel::*;
        let m = PairingMethod::SecureConnections;
        let io_i = IoCapability::KeyboardDisplay;
        let io_r = IoCapability::DisplayOnly;
        let io = PasskeyEntry(PasskeyRoles::ResponderDisplaysInitiatorInputs);
        let cases = [
            ((true, true), (true, true), OutOfBand),
            ((true, false), (true, true), OutOfBand),
            ((false, true), (true, true), OutOfBand),
            ((false, false), (true, true), OutOfBand),
            ((true, true), (true, false), OutOfBand),
            ((true, false), (true, false), OutOfBand),
            ((false, true), (true, false), OutOfBand),
            ((false, false), (true, false), OutOfBand),
            ((true, true), (false, true), OutOfBand),
            ((true, false), (false, true), OutOfBand),
            ((false, true), (false, true), io),
            ((false, false), (false, true), io),
            ((true, true), (false, false), OutOfBand),
            ((true, false), (false, false), OutOfBand),
            ((false, true), (false, false), io),
            ((false, false), (false, false), JustWorks),
        ];
        for ((i_oob, i_mitm), (r_oob, r_mitm), expected) in cases {
            let i = features(io_i, i_oob, i_mitm, true);
            let r = features(io_r, r_oob, r_mitm, true);
            assert_eq!(select_association_model(m, &i, &r), Some(expected));
        }
    }

    #[test]
    fn reserved_oob_flag_is_not_present() {
        let mut i = features(IoCapability::NoInputNoOutput, false, false, true);
        i.oob = OobDataFlag::Reserved(2);
        let r = features(IoCapability::NoInputNoOutput, false, false, true);
        assert_eq!(
            select_association_model(PairingMethod::SecureConnections, &i, &r),
            Some(AssociationModel::JustWorks)
        );
    }

    #[test]
    fn key_authentication_resolution() {
        assert!(!KeyAuthentication::Unauthenticated.is_authenticated(true));
        assert!(KeyAuthentication::Authenticated.is_authenticated(false));
        assert!(KeyAuthentication::DependsOnOobChannel.is_authenticated(true));
        assert!(!KeyAuthentication::DependsOnOobChannel.is_authenticated(false));
        assert_eq!(
            AssociationModel::OutOfBand.key_authentication(),
            KeyAuthentication::DependsOnOobChannel
        );
    }
}
