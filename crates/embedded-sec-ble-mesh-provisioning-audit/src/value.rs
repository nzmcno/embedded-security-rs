//! Field values of the provisioning PDUs and the entropy estimate.
//!
//! Section and table numbers refer to Mesh Protocol v1.1.

use core::fmt;

/// `true` if bit `index` is set; bits above 15 do not exist.
const fn bit_set(bits: u16, index: u8) -> bool {
    index < 16 && (bits >> index) & 1 == 1
}

/// Algorithm in the Start PDU (Table 5.29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// `BTM_ECDH_P256_CMAC_AES128_AES_CCM`, the only one of Mesh Profile 1.0
    /// and 1.0.1.
    CmacAes128,
    /// `BTM_ECDH_P256_HMAC_SHA256_AES_CCM`, new in v1.1.
    HmacSha256,
    /// Reserved value.
    Reserved(u8),
}

impl Algorithm {
    /// Decodes the field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::CmacAes128,
            1 => Self::HmacSha256,
            other => Self::Reserved(other),
        }
    }

    /// Field value. It is also the bit number in [`Algorithms`].
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::CmacAes128 => 0,
            Self::HmacSha256 => 1,
            Self::Reserved(raw) => raw,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CmacAes128 => f.write_str("P-256 with CMAC-AES128"),
            Self::HmacSha256 => f.write_str("P-256 with HMAC-SHA256"),
            Self::Reserved(raw) => write!(f, "reserved algorithm 0x{raw:02X}"),
        }
    }
}

/// Algorithms the device offers (Table 5.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Algorithms(u16);

impl Algorithms {
    /// Wraps the field value.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// `true` if the device sets the bit of this algorithm.
    #[must_use]
    pub const fn offers(self, algorithm: Algorithm) -> bool {
        bit_set(self.0, algorithm.raw())
    }

    /// Reserved bits that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u16 {
        self.0 & !0x0003
    }
}

/// Public Key field of the Start PDU (Table 5.30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyChoice {
    /// Both sides send their key over the provisioning bearer.
    InBand,
    /// The provisioner says it has the device's key from another source.
    OutOfBand,
    /// Reserved value.
    Reserved(u8),
}

impl PublicKeyChoice {
    /// Decodes the field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::InBand,
            1 => Self::OutOfBand,
            other => Self::Reserved(other),
        }
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::InBand => 0,
            Self::OutOfBand => 1,
            Self::Reserved(raw) => raw,
        }
    }
}

impl fmt::Display for PublicKeyChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InBand => f.write_str("in band"),
            Self::OutOfBand => f.write_str("out of band"),
            Self::Reserved(raw) => write!(f, "reserved public key type 0x{raw:02X}"),
        }
    }
}

/// Public Key Type field of the Capabilities PDU (Table 5.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKeyTypes(u8);

impl PublicKeyTypes {
    /// Wraps the field value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// `true` if the device says its public key is available out of band.
    #[must_use]
    pub const fn oob_available(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// Reserved bits that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u8 {
        self.0 & !0x01
    }
}

/// OOB Type field of the Capabilities PDU (Table 5.23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OobTypes(u8);

impl OobTypes {
    /// Wraps the field value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// `true` if the device says a static OOB value is available.
    #[must_use]
    pub const fn static_available(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// `true` if the device accepts only OOB authenticated provisioning.
    #[must_use]
    pub const fn only_authenticated(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Reserved bits that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u8 {
        self.0 & !0x03
    }
}

/// Authentication Method field of the Start PDU (Table 5.31).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthMethod {
    /// No OOB authentication; the AuthValue is zero.
    NoOob,
    /// A value fixed in the device.
    StaticOob,
    /// The device outputs a value, the user enters it at the provisioner.
    OutputOob,
    /// The provisioner shows a value, the user enters it at the device.
    InputOob,
    /// Prohibited value (4 to 255).
    Prohibited(u8),
}

impl AuthMethod {
    /// Decodes the field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::NoOob,
            1 => Self::StaticOob,
            2 => Self::OutputOob,
            3 => Self::InputOob,
            other => Self::Prohibited(other),
        }
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::NoOob => 0,
            Self::StaticOob => 1,
            Self::OutputOob => 2,
            Self::InputOob => 3,
            Self::Prohibited(raw) => raw,
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOob => f.write_str("no OOB"),
            Self::StaticOob => f.write_str("static OOB"),
            Self::OutputOob => f.write_str("output OOB"),
            Self::InputOob => f.write_str("input OOB"),
            Self::Prohibited(raw) => write!(f, "prohibited method 0x{raw:02X}"),
        }
    }
}

/// How the device outputs a value (Tables 5.25 and 5.32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OutputAction {
    /// Blinks a number of times.
    Blink,
    /// Beeps a number of times.
    Beep,
    /// Vibrates a number of times.
    Vibrate,
    /// Shows digits.
    Numeric,
    /// Shows digits and uppercase letters.
    Alphanumeric,
    /// Reserved value.
    Reserved(u8),
}

impl OutputAction {
    /// The defined actions.
    pub const DEFINED: [Self; 5] = [
        Self::Blink,
        Self::Beep,
        Self::Vibrate,
        Self::Numeric,
        Self::Alphanumeric,
    ];

    /// Decodes the Authentication Action field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Blink,
            1 => Self::Beep,
            2 => Self::Vibrate,
            3 => Self::Numeric,
            4 => Self::Alphanumeric,
            other => Self::Reserved(other),
        }
    }

    /// Field value. It is also the bit number in [`OutputActions`].
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Blink => 0,
            Self::Beep => 1,
            Self::Vibrate => 2,
            Self::Numeric => 3,
            Self::Alphanumeric => 4,
            Self::Reserved(raw) => raw,
        }
    }

    /// Upper bound for a value of `size`. `None` for reserved actions, size 0
    /// and sizes above 8, which v1.1 does not define.
    #[must_use]
    pub const fn estimate(self, size: u8) -> Option<EntropyEstimate> {
        match self {
            Self::Blink | Self::Beep | Self::Vibrate => EntropyEstimate::new(10, size, true),
            Self::Numeric => EntropyEstimate::new(10, size, false),
            Self::Alphanumeric => EntropyEstimate::new(36, size, false),
            Self::Reserved(_) => None,
        }
    }
}

impl fmt::Display for OutputAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blink => f.write_str("blink"),
            Self::Beep => f.write_str("beep"),
            Self::Vibrate => f.write_str("vibrate"),
            Self::Numeric => f.write_str("output numeric"),
            Self::Alphanumeric => f.write_str("output alphanumeric"),
            Self::Reserved(raw) => write!(f, "reserved output action 0x{raw:02X}"),
        }
    }
}

/// How the user enters a value at the device (Tables 5.27 and 5.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InputAction {
    /// Pushes a button a number of times.
    Push,
    /// Twists a control a number of times.
    Twist,
    /// Enters digits.
    Numeric,
    /// Enters digits and uppercase letters.
    Alphanumeric,
    /// Reserved value.
    Reserved(u8),
}

impl InputAction {
    /// The defined actions.
    pub const DEFINED: [Self; 4] = [Self::Push, Self::Twist, Self::Numeric, Self::Alphanumeric];

    /// Decodes the Authentication Action field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Push,
            1 => Self::Twist,
            2 => Self::Numeric,
            3 => Self::Alphanumeric,
            other => Self::Reserved(other),
        }
    }

    /// Field value. It is also the bit number in [`InputActions`].
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Push => 0,
            Self::Twist => 1,
            Self::Numeric => 2,
            Self::Alphanumeric => 3,
            Self::Reserved(raw) => raw,
        }
    }

    /// Upper bound for a value of `size`; see [`OutputAction::estimate`].
    #[must_use]
    pub const fn estimate(self, size: u8) -> Option<EntropyEstimate> {
        match self {
            Self::Push | Self::Twist => EntropyEstimate::new(10, size, true),
            Self::Numeric => EntropyEstimate::new(10, size, false),
            Self::Alphanumeric => EntropyEstimate::new(36, size, false),
            Self::Reserved(_) => None,
        }
    }
}

impl fmt::Display for InputAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Push => f.write_str("push"),
            Self::Twist => f.write_str("twist"),
            Self::Numeric => f.write_str("input numeric"),
            Self::Alphanumeric => f.write_str("input alphanumeric"),
            Self::Reserved(raw) => write!(f, "reserved input action 0x{raw:02X}"),
        }
    }
}

/// Output OOB Action field of the Capabilities PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutputActions(u16);

impl OutputActions {
    /// Wraps the field value.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// `true` if the device sets the bit of this action.
    #[must_use]
    pub const fn offers(self, action: OutputAction) -> bool {
        bit_set(self.0, action.raw())
    }

    /// Reserved bits that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u16 {
        self.0 & !0x001F
    }
}

/// Input OOB Action field of the Capabilities PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InputActions(u16);

impl InputActions {
    /// Wraps the field value.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// `true` if the device sets the bit of this action.
    #[must_use]
    pub const fn offers(self, action: InputAction) -> bool {
        bit_set(self.0, action.raw())
    }

    /// Reserved bits that are set.
    #[must_use]
    pub const fn reserved_bits(self) -> u16 {
        self.0 & !0x000F
    }
}

/// Upper bound for the entropy of an input or output OOB value.
///
/// It counts the possible values and assumes that each is equally likely. A
/// poor random number generator gives less. [`Display`](fmt::Display) shows
/// the derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntropyEstimate {
    base: u8,
    size: u8,
    without_zero: bool,
}

impl EntropyEstimate {
    const fn new(base: u8, size: u8, without_zero: bool) -> Option<Self> {
        if matches!(size, 1..=8) {
            Some(Self {
                base,
                size,
                without_zero,
            })
        } else {
            None
        }
    }

    /// Number of possible values.
    #[must_use]
    pub const fn values(self) -> u64 {
        // At most 36^8 = 2_821_109_907_456, far below u64::MAX.
        let all = (self.base as u64).saturating_pow(self.size as u32);
        if self.without_zero {
            all.saturating_sub(1)
        } else {
            all
        }
    }

    /// log2 of the number of values, rounded down.
    #[must_use]
    pub const fn whole_bits(self) -> u32 {
        match self.values().checked_ilog2() {
            Some(bits) => bits,
            None => 0,
        }
    }
}

impl fmt::Display for EntropyEstimate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "at most {} bits ({}^{}{} = {} values)",
            self.whole_bits(),
            self.base,
            self.size,
            if self.without_zero { " - 1" } else { "" },
            self.values()
        )
    }
}

/// Error Code of the Failed PDU (Table 5.41).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailureReason {
    /// 0x00, prohibited.
    Prohibited,
    /// 0x01: PDU type not recognized.
    InvalidPdu,
    /// 0x02: wrong length or field value.
    InvalidFormat,
    /// 0x03: PDU not expected at this point.
    UnexpectedPdu,
    /// 0x04: confirmation value did not match.
    ConfirmationFailed,
    /// 0x05: out of resources.
    OutOfResources,
    /// 0x06: Data PDU could not be decrypted.
    DecryptionFailed,
    /// 0x07: unexpected error.
    UnexpectedError,
    /// 0x08: consecutive unicast addresses not available.
    CannotAssignAddresses,
    /// 0x09: Data PDU contains invalid values.
    InvalidData,
    /// Reserved value.
    Reserved(u8),
}

impl FailureReason {
    /// Decodes the field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Prohibited,
            1 => Self::InvalidPdu,
            2 => Self::InvalidFormat,
            3 => Self::UnexpectedPdu,
            4 => Self::ConfirmationFailed,
            5 => Self::OutOfResources,
            6 => Self::DecryptionFailed,
            7 => Self::UnexpectedError,
            8 => Self::CannotAssignAddresses,
            9 => Self::InvalidData,
            other => Self::Reserved(other),
        }
    }

    /// Field value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Prohibited => 0,
            Self::InvalidPdu => 1,
            Self::InvalidFormat => 2,
            Self::UnexpectedPdu => 3,
            Self::ConfirmationFailed => 4,
            Self::OutOfResources => 5,
            Self::DecryptionFailed => 6,
            Self::UnexpectedError => 7,
            Self::CannotAssignAddresses => 8,
            Self::InvalidData => 9,
            Self::Reserved(raw) => raw,
        }
    }
}

impl fmt::Display for FailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prohibited => "prohibited code 0x00",
            Self::InvalidPdu => "invalid PDU",
            Self::InvalidFormat => "invalid format",
            Self::UnexpectedPdu => "unexpected PDU",
            Self::ConfirmationFailed => "confirmation failed",
            Self::OutOfResources => "out of resources",
            Self::DecryptionFailed => "decryption failed",
            Self::UnexpectedError => "unexpected error",
            Self::CannotAssignAddresses => "cannot assign addresses",
            Self::InvalidData => "invalid data",
            Self::Reserved(raw) => return write!(f, "reserved code 0x{raw:02X}"),
        })
    }
}

/// Provisioning record (Table 5.52).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordId {
    /// 0x0000: base URI for certificates.
    CertificateBaseUri,
    /// 0x0001: Device Certificate.
    DeviceCertificate,
    /// 0x0002 to 0x0010: Intermediate Certificate 1 to 15.
    IntermediateCertificate(u8),
    /// 0x0011: Complete Local Name.
    CompleteLocalName,
    /// 0x0012: Appearance.
    Appearance,
    /// Not defined in v1.1.
    Unknown(u16),
}

impl RecordId {
    /// Decodes a record ID.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            0x0000 => Self::CertificateBaseUri,
            0x0001 => Self::DeviceCertificate,
            // 1..=15, so the cast keeps the value.
            0x0002..=0x0010 => Self::IntermediateCertificate((raw - 1) as u8),
            0x0011 => Self::CompleteLocalName,
            0x0012 => Self::Appearance,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CertificateBaseUri => f.write_str("certificate base URI"),
            Self::DeviceCertificate => f.write_str("device certificate"),
            Self::IntermediateCertificate(n) => write!(f, "intermediate certificate {n}"),
            Self::CompleteLocalName => f.write_str("complete local name"),
            Self::Appearance => f.write_str("appearance"),
            Self::Unknown(raw) => write!(f, "unknown record 0x{raw:04X}"),
        }
    }
}

/// Status of a Record Response (Table 5.44).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordStatus {
    /// 0x00: success.
    Success,
    /// 0x01: the record is not present.
    NotPresent,
    /// 0x02: the requested offset is out of bounds.
    OffsetOutOfBounds,
    /// Reserved value.
    Reserved(u8),
}

impl RecordStatus {
    /// Decodes the field.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Success,
            1 => Self::NotPresent,
            2 => Self::OffsetOutOfBounds,
            other => Self::Reserved(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn single_octet_fields_round_trip() {
        for raw in 0..=u8::MAX {
            assert_eq!(Algorithm::from_raw(raw).raw(), raw);
            assert_eq!(PublicKeyChoice::from_raw(raw).raw(), raw);
            assert_eq!(AuthMethod::from_raw(raw).raw(), raw);
            assert_eq!(OutputAction::from_raw(raw).raw(), raw);
            assert_eq!(InputAction::from_raw(raw).raw(), raw);
            assert_eq!(FailureReason::from_raw(raw).raw(), raw);
        }
    }

    #[test]
    fn bit_fields() {
        let algorithms = Algorithms::from_raw(0x8002);
        assert!(algorithms.offers(Algorithm::HmacSha256));
        assert!(!algorithms.offers(Algorithm::CmacAes128));
        assert!(algorithms.offers(Algorithm::Reserved(15)));
        assert!(!algorithms.offers(Algorithm::Reserved(16)));
        assert!(!algorithms.offers(Algorithm::Reserved(255)));
        assert_eq!(algorithms.reserved_bits(), 0x8000);

        assert!(PublicKeyTypes::from_raw(0x81).oob_available());
        assert_eq!(PublicKeyTypes::from_raw(0x81).reserved_bits(), 0x80);

        let oob = OobTypes::from_raw(0x07);
        assert!(oob.static_available() && oob.only_authenticated());
        assert_eq!(oob.reserved_bits(), 0x04);

        assert!(OutputActions::from_raw(0x0010).offers(OutputAction::Alphanumeric));
        assert_eq!(OutputActions::from_raw(0x003F).reserved_bits(), 0x0020);
        assert!(InputActions::from_raw(0x0008).offers(InputAction::Alphanumeric));
        assert_eq!(InputActions::from_raw(0x001F).reserved_bits(), 0x0010);
    }

    #[test]
    fn estimates_match_hand_derivation() {
        // floor(n * log2(10)), log2(10) = 3.3219:
        // 3.32 6.64 9.97 13.29 16.61 19.93 23.25 26.58
        let numeric = [3, 6, 9, 13, 16, 19, 23, 26];
        // floor(n * log2(36)), log2(36) = 5.1699:
        // 5.17 10.34 15.51 20.68 25.85 31.02 36.19 41.36
        let alphanumeric = [5, 10, 15, 20, 25, 31, 36, 41];
        for (size, (digits, characters)) in (1u8..).zip(numeric.into_iter().zip(alphanumeric)) {
            let bits = |estimate: Option<EntropyEstimate>| estimate.map(EntropyEstimate::whole_bits);
            assert_eq!(bits(OutputAction::Numeric.estimate(size)), Some(digits));
            assert_eq!(bits(InputAction::Numeric.estimate(size)), Some(digits));
            // 10^n - 1 never drops below the power of two under 10^n.
            assert_eq!(bits(OutputAction::Blink.estimate(size)), Some(digits));
            assert_eq!(bits(InputAction::Twist.estimate(size)), Some(digits));
            assert_eq!(
                bits(OutputAction::Alphanumeric.estimate(size)),
                Some(characters)
            );
            assert_eq!(
                bits(InputAction::Alphanumeric.estimate(size)),
                Some(characters)
            );
        }
    }

    #[test]
    fn estimate_values_and_text() {
        let count = OutputAction::Beep.estimate(1);
        assert_eq!(count.map(EntropyEstimate::values), Some(9));
        assert_eq!(
            count.map(|e| e.to_string()).as_deref(),
            Some("at most 3 bits (10^1 - 1 = 9 values)")
        );
        let text = InputAction::Alphanumeric.estimate(8);
        assert_eq!(
            text.map(|e| e.to_string()).as_deref(),
            Some("at most 41 bits (36^8 = 2821109907456 values)")
        );
    }

    #[test]
    fn no_estimate_outside_the_defined_range() {
        for size in [0, 9, 32, 255] {
            for action in OutputAction::DEFINED {
                assert_eq!(action.estimate(size), None);
            }
            for action in InputAction::DEFINED {
                assert_eq!(action.estimate(size), None);
            }
        }
        assert_eq!(OutputAction::Reserved(5).estimate(4), None);
        assert_eq!(InputAction::Reserved(4).estimate(4), None);
    }

    #[test]
    fn record_ids() {
        assert_eq!(RecordId::from_raw(0), RecordId::CertificateBaseUri);
        assert_eq!(RecordId::from_raw(1), RecordId::DeviceCertificate);
        assert_eq!(RecordId::from_raw(2), RecordId::IntermediateCertificate(1));
        assert_eq!(
            RecordId::from_raw(0x0010),
            RecordId::IntermediateCertificate(15)
        );
        assert_eq!(RecordId::from_raw(0x0011), RecordId::CompleteLocalName);
        assert_eq!(RecordId::from_raw(0x0012), RecordId::Appearance);
        assert_eq!(RecordId::from_raw(0x0013), RecordId::Unknown(0x0013));
    }

    #[test]
    fn record_status() {
        assert_eq!(RecordStatus::from_raw(0), RecordStatus::Success);
        assert_eq!(RecordStatus::from_raw(1), RecordStatus::NotPresent);
        assert_eq!(RecordStatus::from_raw(2), RecordStatus::OffsetOutOfBounds);
        assert_eq!(RecordStatus::from_raw(3), RecordStatus::Reserved(3));
    }
}
