//! SMP PDU decoding (Bluetooth Core Specification Vol 3 Part H §3).
//!
//! Only the Pairing Feature Exchange (0x01/0x02), Pairing Failed (0x05),
//! Security Request (0x0B) and Pairing Keypress Notification (0x0E) are
//! decoded. Every PDU that carries key material, confirm/random values,
//! public keys, DHKey check values or identity information is reduced to
//! [`SmpPdu::Withheld`] (command kind + length); its data octets are never
//! read into any value.

use core::fmt;

use crate::Error;

/// SMP command code (Core Vol 3 Part H §3.3, Table 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Command {
    /// 0x01 Pairing Request.
    PairingRequest,
    /// 0x02 Pairing Response.
    PairingResponse,
    /// 0x03 Pairing Confirm (withheld).
    PairingConfirm,
    /// 0x04 Pairing Random (withheld).
    PairingRandom,
    /// 0x05 Pairing Failed.
    PairingFailed,
    /// 0x06 Encryption Information (withheld; carries the LTK).
    EncryptionInformation,
    /// 0x07 Central Identification (withheld; carries EDIV and Rand).
    CentralIdentification,
    /// 0x08 Identity Information (withheld; carries the IRK).
    IdentityInformation,
    /// 0x09 Identity Address Information (withheld; carries an identity
    /// address, treated as personal data).
    IdentityAddressInformation,
    /// 0x0A Signing Information (withheld; carries the CSRK).
    SigningInformation,
    /// 0x0B Security Request.
    SecurityRequest,
    /// 0x0C Pairing Public Key (withheld).
    PairingPublicKey,
    /// 0x0D Pairing DHKey Check (withheld).
    PairingDhKeyCheck,
    /// 0x0E Pairing Keypress Notification.
    KeypressNotification,
    /// Any code Table 3.3 marks reserved for future use (0x00, 0x0F..=0xFF).
    Reserved(u8),
}

impl Command {
    /// Maps a code octet.
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0x01 => Self::PairingRequest,
            0x02 => Self::PairingResponse,
            0x03 => Self::PairingConfirm,
            0x04 => Self::PairingRandom,
            0x05 => Self::PairingFailed,
            0x06 => Self::EncryptionInformation,
            0x07 => Self::CentralIdentification,
            0x08 => Self::IdentityInformation,
            0x09 => Self::IdentityAddressInformation,
            0x0A => Self::SigningInformation,
            0x0B => Self::SecurityRequest,
            0x0C => Self::PairingPublicKey,
            0x0D => Self::PairingDhKeyCheck,
            0x0E => Self::KeypressNotification,
            other => Self::Reserved(other),
        }
    }

    /// Code octet (inverse of [`Command::from_u8`]).
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::PairingRequest => 0x01,
            Self::PairingResponse => 0x02,
            Self::PairingConfirm => 0x03,
            Self::PairingRandom => 0x04,
            Self::PairingFailed => 0x05,
            Self::EncryptionInformation => 0x06,
            Self::CentralIdentification => 0x07,
            Self::IdentityInformation => 0x08,
            Self::IdentityAddressInformation => 0x09,
            Self::SigningInformation => 0x0A,
            Self::SecurityRequest => 0x0B,
            Self::PairingPublicKey => 0x0C,
            Self::PairingDhKeyCheck => 0x0D,
            Self::KeypressNotification => 0x0E,
            Self::Reserved(other) => other,
        }
    }

    /// Fixed total PDU length in octets including the code octet, from the
    /// field sizes in Core Vol 3 Part H §3.5 and §3.6. `None` for reserved
    /// codes (no defined format).
    #[must_use]
    pub const fn pdu_len(self) -> Option<usize> {
        match self {
            // Code + IO cap + OOB + AuthReq + max key size + 2 key dist.
            Self::PairingRequest | Self::PairingResponse => Some(7),
            // Code + 128-bit value.
            Self::PairingConfirm
            | Self::PairingRandom
            | Self::EncryptionInformation
            | Self::IdentityInformation
            | Self::SigningInformation
            | Self::PairingDhKeyCheck => Some(17),
            // Code + one octet (reason, AuthReq, notification type).
            Self::PairingFailed | Self::SecurityRequest | Self::KeypressNotification => Some(2),
            // Code + EDIV (2) + Rand (8).
            Self::CentralIdentification => Some(11),
            // Code + address type (1) + address (6).
            Self::IdentityAddressInformation => Some(8),
            // Code + X (32) + Y (32).
            Self::PairingPublicKey => Some(65),
            Self::Reserved(_) => None,
        }
    }

    /// `true` for commands whose data this crate deliberately never decodes
    /// (key material, confirm/random/DHKey check values, public keys,
    /// identity information).
    #[must_use]
    pub const fn is_withheld(self) -> bool {
        matches!(
            self,
            Self::PairingConfirm
                | Self::PairingRandom
                | Self::EncryptionInformation
                | Self::CentralIdentification
                | Self::IdentityInformation
                | Self::IdentityAddressInformation
                | Self::SigningInformation
                | Self::PairingPublicKey
                | Self::PairingDhKeyCheck
        )
    }

    /// Specification name of the command.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PairingRequest => "Pairing Request",
            Self::PairingResponse => "Pairing Response",
            Self::PairingConfirm => "Pairing Confirm",
            Self::PairingRandom => "Pairing Random",
            Self::PairingFailed => "Pairing Failed",
            Self::EncryptionInformation => "Encryption Information",
            Self::CentralIdentification => "Central Identification",
            Self::IdentityInformation => "Identity Information",
            Self::IdentityAddressInformation => "Identity Address Information",
            Self::SigningInformation => "Signing Information",
            Self::SecurityRequest => "Security Request",
            Self::PairingPublicKey => "Pairing Public Key",
            Self::PairingDhKeyCheck => "Pairing DHKey Check",
            Self::KeypressNotification => "Pairing Keypress Notification",
            Self::Reserved(_) => "Reserved",
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved(code) => write!(f, "Reserved (0x{code:02X})"),
            other => f.write_str(other.name()),
        }
    }
}

/// IO capability (Core Vol 3 Part H §2.3.2, Table 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoCapability {
    /// 0x00 DisplayOnly.
    DisplayOnly,
    /// 0x01 DisplayYesNo.
    DisplayYesNo,
    /// 0x02 KeyboardOnly.
    KeyboardOnly,
    /// 0x03 NoInputNoOutput.
    NoInputNoOutput,
    /// 0x04 KeyboardDisplay.
    KeyboardDisplay,
    /// 0x05..=0xFF reserved for future use.
    Reserved(u8),
}

impl IoCapability {
    /// Maps a field octet.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0x00 => Self::DisplayOnly,
            0x01 => Self::DisplayYesNo,
            0x02 => Self::KeyboardOnly,
            0x03 => Self::NoInputNoOutput,
            0x04 => Self::KeyboardDisplay,
            other => Self::Reserved(other),
        }
    }

    /// Field octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::DisplayOnly => 0x00,
            Self::DisplayYesNo => 0x01,
            Self::KeyboardOnly => 0x02,
            Self::NoInputNoOutput => 0x03,
            Self::KeyboardDisplay => 0x04,
            Self::Reserved(other) => other,
        }
    }
}

impl fmt::Display for IoCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisplayOnly => f.write_str("DisplayOnly"),
            Self::DisplayYesNo => f.write_str("DisplayYesNo"),
            Self::KeyboardOnly => f.write_str("KeyboardOnly"),
            Self::NoInputNoOutput => f.write_str("NoInputNoOutput"),
            Self::KeyboardDisplay => f.write_str("KeyboardDisplay"),
            Self::Reserved(v) => write!(f, "Reserved (0x{v:02X})"),
        }
    }
}

/// OOB data flag (Core Vol 3 Part H §2.3.3, Table 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OobDataFlag {
    /// 0x00 OOB authentication data not present.
    NotPresent,
    /// 0x01 OOB authentication data from the remote device present.
    Present,
    /// 0x02..=0xFF reserved; treated as not present for method selection.
    Reserved(u8),
}

impl OobDataFlag {
    /// Maps a field octet.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0x00 => Self::NotPresent,
            0x01 => Self::Present,
            other => Self::Reserved(other),
        }
    }

    /// Field octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::NotPresent => 0x00,
            Self::Present => 0x01,
            Self::Reserved(other) => other,
        }
    }

    /// `true` only for [`OobDataFlag::Present`].
    #[must_use]
    pub const fn is_present(self) -> bool {
        matches!(self, Self::Present)
    }
}

/// Bonding_Flags (AuthReq bits 1..0; Core Vol 3 Part H Table 3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BondingFlags {
    /// 0b00 No Bonding.
    NoBonding,
    /// 0b01 Bonding.
    Bonding,
    /// 0b10 or 0b11, reserved for future use.
    Reserved(u8),
}

/// Authentication requirements octet (Core Vol 3 Part H §3.5.1, Figure 3.3).
///
/// Bits: 1..0 Bonding_Flags, 2 MITM, 3 SC, 4 Keypress, 5 CT2, 7..6 reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AuthReq(u8);

impl AuthReq {
    /// Bonding_Flags mask.
    pub const BONDING_FLAGS_MASK: u8 = 0x03;
    /// Bonding_Flags value "Bonding".
    pub const BONDING: u8 = 0x01;
    /// MITM protection requested.
    pub const MITM: u8 = 0x04;
    /// LE Secure Connections supported.
    pub const SC: u8 = 0x08;
    /// Keypress notifications supported.
    pub const KEYPRESS: u8 = 0x10;
    /// h7 function supported (CTKD).
    pub const CT2: u8 = 0x20;
    /// Reserved-for-future-use bits.
    pub const RESERVED_MASK: u8 = 0xC0;

    /// Wraps a raw octet; reserved bits are preserved and reportable.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw octet.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Decoded Bonding_Flags.
    #[must_use]
    pub const fn bonding_flags(self) -> BondingFlags {
        match self.0 & Self::BONDING_FLAGS_MASK {
            0b00 => BondingFlags::NoBonding,
            0b01 => BondingFlags::Bonding,
            other => BondingFlags::Reserved(other),
        }
    }

    /// `true` if Bonding_Flags is exactly "Bonding" (0b01).
    #[must_use]
    pub const fn bonding(self) -> bool {
        matches!(self.bonding_flags(), BondingFlags::Bonding)
    }

    /// MITM flag.
    #[must_use]
    pub const fn mitm(self) -> bool {
        self.0 & Self::MITM != 0
    }

    /// SC flag (LE Secure Connections supported).
    #[must_use]
    pub const fn secure_connections(self) -> bool {
        self.0 & Self::SC != 0
    }

    /// Keypress flag.
    #[must_use]
    pub const fn keypress(self) -> bool {
        self.0 & Self::KEYPRESS != 0
    }

    /// CT2 flag.
    #[must_use]
    pub const fn ct2(self) -> bool {
        self.0 & Self::CT2 != 0
    }

    /// Set reserved bits (bits 7..6), zero when compliant.
    #[must_use]
    pub const fn reserved_bits(self) -> u8 {
        self.0 & Self::RESERVED_MASK
    }
}

/// Initiator/Responder Key Distribution / Generation octet (Core Vol 3
/// Part H §3.6.1, Figure 3.11). Only key *kinds* are represented.
///
/// Bits: 0 EncKey, 1 IdKey, 2 SignKey, 3 LinkKey, 7..4 reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyDistribution(u8);

impl KeyDistribution {
    /// LTK (+ EDIV/Rand) distribution in LE legacy pairing.
    pub const ENC_KEY: u8 = 0x01;
    /// IRK + identity address distribution.
    pub const ID_KEY: u8 = 0x02;
    /// CSRK distribution.
    pub const SIGN_KEY: u8 = 0x04;
    /// Derive the BR/EDR link key from the LTK (CTKD).
    pub const LINK_KEY: u8 = 0x08;
    /// Defined bits.
    pub const DEFINED_MASK: u8 = 0x0F;
    /// Reserved-for-future-use bits.
    pub const RESERVED_MASK: u8 = 0xF0;
    /// No keys.
    pub const NONE: Self = Self(0);

    /// Wraps a raw octet; reserved bits are preserved and reportable.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw octet.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// EncKey flag.
    #[must_use]
    pub const fn enc_key(self) -> bool {
        self.0 & Self::ENC_KEY != 0
    }

    /// IdKey flag.
    #[must_use]
    pub const fn id_key(self) -> bool {
        self.0 & Self::ID_KEY != 0
    }

    /// SignKey flag.
    #[must_use]
    pub const fn sign_key(self) -> bool {
        self.0 & Self::SIGN_KEY != 0
    }

    /// LinkKey flag.
    #[must_use]
    pub const fn link_key(self) -> bool {
        self.0 & Self::LINK_KEY != 0
    }

    /// Set reserved bits (bits 7..4), zero when compliant.
    #[must_use]
    pub const fn reserved_bits(self) -> u8 {
        self.0 & Self::RESERVED_MASK
    }

    /// `true` if no defined bit is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 & Self::DEFINED_MASK == 0
    }

    /// Bitwise union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Defined bits set in `self` but not in `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0 & Self::DEFINED_MASK)
    }
}

impl fmt::Display for KeyDistribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [(u8, &str); 4] = [
            (KeyDistribution::ENC_KEY, "EncKey"),
            (KeyDistribution::ID_KEY, "IdKey"),
            (KeyDistribution::SIGN_KEY, "SignKey"),
            (KeyDistribution::LINK_KEY, "LinkKey"),
        ];
        let mut first = true;
        for (bit, name) in NAMES {
            if self.0 & bit != 0 {
                if !first {
                    f.write_str("|")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        if self.reserved_bits() != 0 {
            if !first {
                f.write_str("|")?;
            }
            write!(f, "reserved(0x{:02X})", self.reserved_bits())?;
            first = false;
        }
        if first {
            f.write_str("none")?;
        }
        Ok(())
    }
}

/// Pairing Request / Pairing Response parameters (Core Vol 3 Part H §3.5.1,
/// §3.5.2). The wire layout is fixed, so the struct is exhaustive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PairingFeatures {
    /// IO Capability.
    pub io_capability: IoCapability,
    /// OOB data flag.
    pub oob: OobDataFlag,
    /// Authentication requirements.
    pub auth_req: AuthReq,
    /// Maximum Encryption Key Size in octets (valid range 7..=16, §2.3.4);
    /// out-of-range values are kept as supplied and reported by the audit.
    pub max_key_size: u8,
    /// Initiator Key Distribution / Generation.
    pub initiator_keys: KeyDistribution,
    /// Responder Key Distribution / Generation.
    pub responder_keys: KeyDistribution,
}

impl PairingFeatures {
    /// Decodes the six parameter octets that follow the code octet.
    #[must_use]
    pub const fn from_payload(payload: &[u8; 6]) -> Self {
        Self {
            io_capability: IoCapability::from_u8(payload[0]),
            oob: OobDataFlag::from_u8(payload[1]),
            auth_req: AuthReq::from_bits(payload[2]),
            max_key_size: payload[3],
            initiator_keys: KeyDistribution::from_bits(payload[4]),
            responder_keys: KeyDistribution::from_bits(payload[5]),
        }
    }

    /// Encodes the six parameter octets (inverse of
    /// [`PairingFeatures::from_payload`]); useful for building synthetic test
    /// PDUs.
    #[must_use]
    pub const fn to_payload(&self) -> [u8; 6] {
        [
            self.io_capability.to_u8(),
            self.oob.to_u8(),
            self.auth_req.bits(),
            self.max_key_size,
            self.initiator_keys.bits(),
            self.responder_keys.bits(),
        ]
    }
}

/// Pairing Failed reason (Core Vol 3 Part H §3.5.5, Table 3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailureReason {
    /// 0x01 Passkey Entry Failed.
    PasskeyEntryFailed,
    /// 0x02 OOB Not Available.
    OobNotAvailable,
    /// 0x03 Authentication Requirements.
    AuthenticationRequirements,
    /// 0x04 Confirm Value Failed.
    ConfirmValueFailed,
    /// 0x05 Pairing Not Supported.
    PairingNotSupported,
    /// 0x06 Encryption Key Size.
    EncryptionKeySize,
    /// 0x07 Command Not Supported.
    CommandNotSupported,
    /// 0x08 Unspecified Reason.
    UnspecifiedReason,
    /// 0x09 Repeated Attempts.
    RepeatedAttempts,
    /// 0x0A Invalid Parameters.
    InvalidParameters,
    /// 0x0B DHKey Check Failed.
    DhKeyCheckFailed,
    /// 0x0C Numeric Comparison Failed.
    NumericComparisonFailed,
    /// 0x0D BR/EDR pairing in progress.
    BrEdrPairingInProgress,
    /// 0x0E Cross-transport Key Derivation/Generation not allowed.
    CrossTransportKeyDerivationNotAllowed,
    /// 0x0F Key Rejected.
    KeyRejected,
    /// 0x00 or 0x10..=0xFF, reserved for future use.
    Reserved(u8),
}

impl FailureReason {
    /// Maps a reason octet.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0x01 => Self::PasskeyEntryFailed,
            0x02 => Self::OobNotAvailable,
            0x03 => Self::AuthenticationRequirements,
            0x04 => Self::ConfirmValueFailed,
            0x05 => Self::PairingNotSupported,
            0x06 => Self::EncryptionKeySize,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::UnspecifiedReason,
            0x09 => Self::RepeatedAttempts,
            0x0A => Self::InvalidParameters,
            0x0B => Self::DhKeyCheckFailed,
            0x0C => Self::NumericComparisonFailed,
            0x0D => Self::BrEdrPairingInProgress,
            0x0E => Self::CrossTransportKeyDerivationNotAllowed,
            0x0F => Self::KeyRejected,
            other => Self::Reserved(other),
        }
    }

    /// Reason octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::PasskeyEntryFailed => 0x01,
            Self::OobNotAvailable => 0x02,
            Self::AuthenticationRequirements => 0x03,
            Self::ConfirmValueFailed => 0x04,
            Self::PairingNotSupported => 0x05,
            Self::EncryptionKeySize => 0x06,
            Self::CommandNotSupported => 0x07,
            Self::UnspecifiedReason => 0x08,
            Self::RepeatedAttempts => 0x09,
            Self::InvalidParameters => 0x0A,
            Self::DhKeyCheckFailed => 0x0B,
            Self::NumericComparisonFailed => 0x0C,
            Self::BrEdrPairingInProgress => 0x0D,
            Self::CrossTransportKeyDerivationNotAllowed => 0x0E,
            Self::KeyRejected => 0x0F,
            Self::Reserved(other) => other,
        }
    }
}

impl fmt::Display for FailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::PasskeyEntryFailed => "Passkey Entry Failed",
            Self::OobNotAvailable => "OOB Not Available",
            Self::AuthenticationRequirements => "Authentication Requirements",
            Self::ConfirmValueFailed => "Confirm Value Failed",
            Self::PairingNotSupported => "Pairing Not Supported",
            Self::EncryptionKeySize => "Encryption Key Size",
            Self::CommandNotSupported => "Command Not Supported",
            Self::UnspecifiedReason => "Unspecified Reason",
            Self::RepeatedAttempts => "Repeated Attempts",
            Self::InvalidParameters => "Invalid Parameters",
            Self::DhKeyCheckFailed => "DHKey Check Failed",
            Self::NumericComparisonFailed => "Numeric Comparison Failed",
            Self::BrEdrPairingInProgress => "BR/EDR pairing in progress",
            Self::CrossTransportKeyDerivationNotAllowed => {
                "Cross-transport Key Derivation/Generation not allowed"
            }
            Self::KeyRejected => "Key Rejected",
            Self::Reserved(v) => return write!(f, "Reserved (0x{v:02X})"),
        };
        f.write_str(name)
    }
}

/// Keypress notification type (Core Vol 3 Part H §3.5.8, Table 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeypressType {
    /// 0 Passkey entry started.
    EntryStarted,
    /// 1 Passkey digit entered.
    DigitEntered,
    /// 2 Passkey digit erased.
    DigitErased,
    /// 3 Passkey cleared.
    Cleared,
    /// 4 Passkey entry completed.
    EntryCompleted,
    /// 5..=255 reserved for future use.
    Reserved(u8),
}

impl KeypressType {
    /// Maps a notification type octet.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::EntryStarted,
            1 => Self::DigitEntered,
            2 => Self::DigitErased,
            3 => Self::Cleared,
            4 => Self::EntryCompleted,
            other => Self::Reserved(other),
        }
    }

    /// Notification type octet.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::EntryStarted => 0,
            Self::DigitEntered => 1,
            Self::DigitErased => 2,
            Self::Cleared => 3,
            Self::EntryCompleted => 4,
            Self::Reserved(other) => other,
        }
    }
}

/// A decoded SMP PDU.
///
/// There is intentionally no variant, field or accessor that exposes the data
/// octets of key-bearing commands: [`SmpPdu::Withheld`] keeps only the
/// command kind and the total length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SmpPdu {
    /// 0x01 Pairing Request parameters.
    PairingRequest(PairingFeatures),
    /// 0x02 Pairing Response parameters.
    PairingResponse(PairingFeatures),
    /// 0x05 Pairing Failed reason.
    PairingFailed(FailureReason),
    /// 0x0B Security Request AuthReq.
    SecurityRequest(AuthReq),
    /// 0x0E Pairing Keypress Notification type.
    KeypressNotification(KeypressType),
    /// A command whose data is deliberately not decoded (see
    /// [`Command::is_withheld`]). Length was validated.
    Withheld {
        /// Command kind.
        command: Command,
        /// Total PDU length in octets (including the code octet).
        len: usize,
    },
    /// A reserved command code (Core Vol 3 Part H §3.3: shall be ignored).
    /// Its data is not decoded.
    Reserved {
        /// Code octet.
        code: u8,
        /// Total PDU length in octets (including the code octet).
        len: usize,
    },
}

impl SmpPdu {
    /// Command kind of this PDU.
    #[must_use]
    pub const fn command(&self) -> Command {
        match self {
            Self::PairingRequest(_) => Command::PairingRequest,
            Self::PairingResponse(_) => Command::PairingResponse,
            Self::PairingFailed(_) => Command::PairingFailed,
            Self::SecurityRequest(_) => Command::SecurityRequest,
            Self::KeypressNotification(_) => Command::KeypressNotification,
            Self::Withheld { command, .. } => *command,
            Self::Reserved { code, .. } => Command::Reserved(*code),
        }
    }

    /// Total encoded length in octets, including the code octet.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::PairingRequest(_) | Self::PairingResponse(_) => 7,
            Self::PairingFailed(_) | Self::SecurityRequest(_) | Self::KeypressNotification(_) => 2,
            Self::Withheld { len, .. } | Self::Reserved { len, .. } => *len,
        }
    }
}

/// Decodes one SMP PDU (code octet followed by the command data), as carried
/// in the L2CAP payload of the LE Security Manager channel.
///
/// Defined commands must have exactly their fixed length; shorter input is
/// [`Error::Truncated`], longer input is [`Error::TrailingData`]. Reserved
/// codes are returned as [`SmpPdu::Reserved`] without decoding. Key-bearing
/// commands are returned as [`SmpPdu::Withheld`] after the length check; their
/// data octets are never read.
///
/// # Errors
///
/// [`Error::Empty`], [`Error::Truncated`] or [`Error::TrailingData`].
pub fn parse_pdu(pdu: &[u8]) -> Result<SmpPdu, Error> {
    let Some((&code, data)) = pdu.split_first() else {
        return Err(Error::Empty);
    };
    let command = Command::from_u8(code);
    let actual = pdu.len();
    let Some(expected) = command.pdu_len() else {
        return Ok(SmpPdu::Reserved { code, len: actual });
    };
    if actual < expected {
        return Err(Error::Truncated {
            code,
            expected,
            actual,
        });
    }
    if actual > expected {
        return Err(Error::TrailingData {
            code,
            expected,
            actual,
        });
    }
    let truncated = Error::Truncated {
        code,
        expected,
        actual,
    };
    let pdu = match command {
        Command::PairingRequest | Command::PairingResponse => {
            let Some(fields) = data.first_chunk::<6>() else {
                return Err(truncated);
            };
            let features = PairingFeatures::from_payload(fields);
            if matches!(command, Command::PairingRequest) {
                SmpPdu::PairingRequest(features)
            } else {
                SmpPdu::PairingResponse(features)
            }
        }
        Command::PairingFailed => {
            let Some(&reason) = data.first() else {
                return Err(truncated);
            };
            SmpPdu::PairingFailed(FailureReason::from_u8(reason))
        }
        Command::SecurityRequest => {
            let Some(&auth) = data.first() else {
                return Err(truncated);
            };
            SmpPdu::SecurityRequest(AuthReq::from_bits(auth))
        }
        Command::KeypressNotification => {
            let Some(&kind) = data.first() else {
                return Err(truncated);
            };
            SmpPdu::KeypressNotification(KeypressType::from_u8(kind))
        }
        // Key-bearing commands: only the kind and the validated length leave
        // this function. `data` is not inspected.
        other => SmpPdu::Withheld {
            command: other,
            len: actual,
        },
    };
    Ok(pdu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn command_round_trip_all_codes() {
        for code in 0..=u8::MAX {
            assert_eq!(Command::from_u8(code).to_u8(), code);
        }
        assert_eq!(Command::from_u8(0x00), Command::Reserved(0x00));
        assert_eq!(Command::from_u8(0x0F), Command::Reserved(0x0F));
    }

    #[test]
    fn withheld_set_matches_brief() {
        for code in [0x03u8, 0x04, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0C, 0x0D] {
            assert!(Command::from_u8(code).is_withheld(), "0x{code:02X}");
        }
        for code in [0x01u8, 0x02, 0x05, 0x0B, 0x0E, 0x00, 0x0F, 0xFF] {
            assert!(!Command::from_u8(code).is_withheld(), "0x{code:02X}");
        }
    }

    #[test]
    fn field_enums_round_trip() {
        for v in 0..=u8::MAX {
            assert_eq!(IoCapability::from_u8(v).to_u8(), v);
            assert_eq!(OobDataFlag::from_u8(v).to_u8(), v);
            assert_eq!(FailureReason::from_u8(v).to_u8(), v);
            assert_eq!(KeypressType::from_u8(v).to_u8(), v);
        }
        assert_eq!(IoCapability::from_u8(5), IoCapability::Reserved(5));
        assert_eq!(OobDataFlag::from_u8(2), OobDataFlag::Reserved(2));
        assert_eq!(FailureReason::from_u8(0), FailureReason::Reserved(0));
        assert_eq!(FailureReason::from_u8(0x10), FailureReason::Reserved(0x10));
        assert_eq!(KeypressType::from_u8(5), KeypressType::Reserved(5));
    }

    #[test]
    fn auth_req_bits() {
        let a = AuthReq::from_bits(0b0011_1101);
        assert!(a.bonding());
        assert!(a.mitm());
        assert!(a.secure_connections());
        assert!(a.keypress());
        assert!(a.ct2());
        assert_eq!(a.reserved_bits(), 0);
        let r = AuthReq::from_bits(0xC2);
        assert_eq!(r.bonding_flags(), BondingFlags::Reserved(2));
        assert!(!r.bonding());
        assert_eq!(r.reserved_bits(), 0xC0);
        assert_eq!(AuthReq::from_bits(0x03).bonding_flags(), BondingFlags::Reserved(3));
        assert_eq!(AuthReq::from_bits(0).bonding_flags(), BondingFlags::NoBonding);
    }

    #[test]
    fn key_distribution_bits_and_display() {
        let k = KeyDistribution::from_bits(0x0F);
        assert!(k.enc_key() && k.id_key() && k.sign_key() && k.link_key());
        assert_eq!(format!("{k}"), "EncKey|IdKey|SignKey|LinkKey");
        assert_eq!(format!("{}", KeyDistribution::NONE), "none");
        assert_eq!(format!("{}", KeyDistribution::from_bits(0x12)), "IdKey|reserved(0x10)");
        assert_eq!(KeyDistribution::from_bits(0xF0).reserved_bits(), 0xF0);
        assert!(KeyDistribution::from_bits(0xF0).is_empty());
        assert_eq!(
            KeyDistribution::from_bits(0x07)
                .difference(KeyDistribution::from_bits(0x01))
                .bits(),
            0x06
        );
    }

    #[test]
    fn pairing_request_decodes() {
        // Synthetic: KeyboardDisplay, no OOB, Bonding|MITM|SC, 16, Enc|Id, Enc|Id|Sign.
        let pdu = [0x01, 0x04, 0x00, 0x0D, 0x10, 0x03, 0x07];
        let Ok(SmpPdu::PairingRequest(f)) = parse_pdu(&pdu) else {
            panic!("expected Pairing Request");
        };
        assert_eq!(f.io_capability, IoCapability::KeyboardDisplay);
        assert_eq!(f.oob, OobDataFlag::NotPresent);
        assert!(f.auth_req.bonding() && f.auth_req.mitm() && f.auth_req.secure_connections());
        assert_eq!(f.max_key_size, 16);
        assert_eq!(f.initiator_keys.bits(), 0x03);
        assert_eq!(f.responder_keys.bits(), 0x07);
        assert_eq!(f.to_payload(), [0x04, 0x00, 0x0D, 0x10, 0x03, 0x07]);
    }

    #[test]
    fn short_pdus_decode() {
        assert_eq!(
            parse_pdu(&[0x05, 0x03]),
            Ok(SmpPdu::PairingFailed(FailureReason::AuthenticationRequirements))
        );
        assert_eq!(
            parse_pdu(&[0x0B, 0x05]),
            Ok(SmpPdu::SecurityRequest(AuthReq::from_bits(0x05)))
        );
        assert_eq!(
            parse_pdu(&[0x0E, 0x01]),
            Ok(SmpPdu::KeypressNotification(KeypressType::DigitEntered))
        );
    }

    #[test]
    fn errors() {
        assert_eq!(parse_pdu(&[]), Err(Error::Empty));
        assert_eq!(
            parse_pdu(&[0x01, 0, 0]),
            Err(Error::Truncated {
                code: 1,
                expected: 7,
                actual: 3
            })
        );
        assert_eq!(
            parse_pdu(&[0x05, 0x01, 0x00]),
            Err(Error::TrailingData {
                code: 5,
                expected: 2,
                actual: 3
            })
        );
    }

    #[test]
    fn withheld_and_reserved() {
        let confirm = [0x03u8; 17];
        let pdu = parse_pdu(&confirm);
        assert_eq!(
            pdu,
            Ok(SmpPdu::Withheld {
                command: Command::PairingConfirm,
                len: 17
            })
        );
        assert_eq!(
            parse_pdu(&[0x0F, 1, 2, 3]),
            Ok(SmpPdu::Reserved { code: 0x0F, len: 4 })
        );
        assert_eq!(parse_pdu(&[0x00]), Ok(SmpPdu::Reserved { code: 0, len: 1 }));
    }

    #[test]
    fn command_and_len_accessors() {
        for code in 0..=u8::MAX {
            let cmd = Command::from_u8(code);
            let len = cmd.pdu_len().unwrap_or(1);
            let mut buf = [0u8; 65];
            buf[0] = code;
            let Some(input) = buf.get(..len) else {
                panic!("length table exceeds buffer");
            };
            let pdu = parse_pdu(input);
            let Ok(pdu) = pdu else {
                panic!("exact-length PDU must parse: 0x{code:02X}");
            };
            assert_eq!(pdu.command(), cmd);
            assert_eq!(pdu.encoded_len(), len);
        }
    }

    #[test]
    fn display_names() {
        assert_eq!(format!("{}", Command::PairingDhKeyCheck), "Pairing DHKey Check");
        assert_eq!(format!("{}", Command::Reserved(0x20)), "Reserved (0x20)");
        assert_eq!(format!("{}", FailureReason::Reserved(0x00)), "Reserved (0x00)");
        assert_eq!(format!("{}", IoCapability::Reserved(0x09)), "Reserved (0x09)");
        assert_eq!(format!("{}", FailureReason::KeyRejected), "Key Rejected");
    }
}
