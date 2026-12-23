//! Follows one device through its provisioning attempts.

use core::fmt;

use crate::pdu::{parse_pdu, Capabilities, Pdu, PduType, Start};
use crate::protection::{judge, Protection};
use crate::value::{Algorithm, AuthMethod, FailureReason, PublicKeyChoice, RecordStatus};
use crate::{Error, OobInformation, UnprovisionedBeacon};

/// Side of the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// The device that adds others to the network.
    Provisioner,
    /// The device that is being added ("Provisionee" in v1.1).
    Device,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Provisioner => "provisioner",
            Self::Device => "device",
        })
    }
}

/// Direction of a PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Sent by the provisioner.
    ProvisionerToDevice,
    /// Sent by the device.
    DeviceToProvisioner,
}

impl Direction {
    /// Sending side.
    #[must_use]
    pub const fn sender(self) -> Role {
        match self {
            Self::ProvisionerToDevice => Role::Provisioner,
            Self::DeviceToProvisioner => Role::Device,
        }
    }
}

/// Defines a set over a fieldless enum with discriminants below 16.
macro_rules! bit_set {
    ($(#[$meta:meta])* $set:ident of $item:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $set(u16);

        impl $set {
            /// `true` if the item is in the set.
            #[must_use]
            pub const fn contains(self, item: $item) -> bool {
                self.0 & (1 << item as u16) != 0
            }

            /// `true` if the set has no items.
            #[must_use]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            /// Items in the order of their definition.
            pub fn iter(self) -> impl Iterator<Item = $item> {
                $item::ALL.into_iter().filter(move |item| self.contains(*item))
            }

            fn insert(&mut self, item: $item) {
                self.0 |= 1 << item as u16;
            }
        }

        impl fmt::Debug for $set {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_set().entries(self.iter()).finish()
            }
        }
    };
}

/// Step of a provisioning attempt, in the order of section 5.4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// Invite.
    Invite = 0,
    /// Capabilities.
    Capabilities = 1,
    /// Start.
    Start = 2,
    /// Public key of the provisioner.
    ProvisionerPublicKey = 3,
    /// Public key of the device; only if it is sent in band.
    DevicePublicKey = 4,
    /// Input Complete; only with input OOB.
    InputComplete = 5,
    /// Confirmation of the provisioner.
    ProvisionerConfirmation = 6,
    /// Confirmation of the device.
    DeviceConfirmation = 7,
    /// Random of the provisioner.
    ProvisionerRandom = 8,
    /// Random of the device.
    DeviceRandom = 9,
    /// Data.
    Data = 10,
    /// Complete.
    Complete = 11,
}

impl Step {
    /// All steps in order.
    pub const ALL: [Self; 12] = [
        Self::Invite,
        Self::Capabilities,
        Self::Start,
        Self::ProvisionerPublicKey,
        Self::DevicePublicKey,
        Self::InputComplete,
        Self::ProvisionerConfirmation,
        Self::DeviceConfirmation,
        Self::ProvisionerRandom,
        Self::DeviceRandom,
        Self::Data,
        Self::Complete,
    ];

    const fn of(pdu_type: PduType, sender: Role) -> Option<Self> {
        Some(match (pdu_type, sender) {
            (PduType::Invite, _) => Self::Invite,
            (PduType::Capabilities, _) => Self::Capabilities,
            (PduType::Start, _) => Self::Start,
            (PduType::PublicKey, Role::Provisioner) => Self::ProvisionerPublicKey,
            (PduType::PublicKey, Role::Device) => Self::DevicePublicKey,
            (PduType::InputComplete, _) => Self::InputComplete,
            (PduType::Confirmation, Role::Provisioner) => Self::ProvisionerConfirmation,
            (PduType::Confirmation, Role::Device) => Self::DeviceConfirmation,
            (PduType::Random, Role::Provisioner) => Self::ProvisionerRandom,
            (PduType::Random, Role::Device) => Self::DeviceRandom,
            (PduType::Data, _) => Self::Data,
            (PduType::Complete, _) => Self::Complete,
            (
                PduType::Failed
                | PduType::RecordRequest
                | PduType::RecordResponse
                | PduType::RecordsGet
                | PduType::RecordsList
                | PduType::Unknown(_),
                _,
            ) => return None,
        })
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invite => "Invite",
            Self::Capabilities => "Capabilities",
            Self::Start => "Start",
            Self::ProvisionerPublicKey => "Public Key of the provisioner",
            Self::DevicePublicKey => "Public Key of the device",
            Self::InputComplete => "Input Complete",
            Self::ProvisionerConfirmation => "Confirmation of the provisioner",
            Self::DeviceConfirmation => "Confirmation of the device",
            Self::ProvisionerRandom => "Random of the provisioner",
            Self::DeviceRandom => "Random of the device",
            Self::Data => "Data",
            Self::Complete => "Complete",
        })
    }
}

bit_set! {
    /// Set of [`Step`]s.
    Steps of Step
}

impl Steps {
    fn has_later_than(self, step: Step) -> bool {
        // The largest step is 11, so the shift stays below 16.
        self.0 >> (step as u16 + 1) != 0
    }

    /// Steps before the last one in this set.
    fn before_last(self) -> Self {
        match self.0.checked_ilog2() {
            // At most 15, so the shift cannot overflow.
            Some(last) => Self((1 << last) - 1),
            None => Self(0),
        }
    }
}

/// Something in the recording that a correct and complete exchange does not
/// show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Anomaly {
    /// A PDU could not be parsed.
    MalformedPdu = 0,
    /// A PDU type that v1.1 does not define.
    UnknownPduType = 1,
    /// A PDU type that this side never sends.
    WrongDirection = 2,
    /// A step came twice in one attempt. Capabilities and Start keep the
    /// first value.
    RepeatedPdu = 3,
    /// A step came after a later one.
    OutOfOrder = 4,
    /// A PDU after Complete, Failed or a closed link, without a new Invite.
    PduAfterEnd = 5,
    /// A record PDU between Invite and the end of the attempt (section
    /// 5.4.2.6 allows them only before Invite).
    RecordDuringAttempt = 6,
    /// The device sent a public key although Start says it is known already.
    UnexpectedDevicePublicKey = 7,
    /// Input Complete although the method is not input OOB.
    UnexpectedInputComplete = 8,
    /// A Confirmation or Random has not the length of the chosen algorithm,
    /// or, without a known algorithm, both lengths occurred.
    ValueLength = 9,
    /// A record PDU contradicts itself or has a prohibited or reserved
    /// field value.
    InconsistentRecord = 10,
}

impl Anomaly {
    /// All anomalies.
    pub const ALL: [Self; 11] = [
        Self::MalformedPdu,
        Self::UnknownPduType,
        Self::WrongDirection,
        Self::RepeatedPdu,
        Self::OutOfOrder,
        Self::PduAfterEnd,
        Self::RecordDuringAttempt,
        Self::UnexpectedDevicePublicKey,
        Self::UnexpectedInputComplete,
        Self::ValueLength,
        Self::InconsistentRecord,
    ];
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MalformedPdu => "malformed PDU",
            Self::UnknownPduType => "unknown PDU type",
            Self::WrongDirection => "PDU sent by the wrong side",
            Self::RepeatedPdu => "repeated PDU",
            Self::OutOfOrder => "PDU out of order",
            Self::PduAfterEnd => "PDU after the end of the attempt",
            Self::RecordDuringAttempt => "record PDU after Invite",
            Self::UnexpectedDevicePublicKey => {
                "public key of the device in band although an OOB key was chosen"
            }
            Self::UnexpectedInputComplete => "Input Complete without input OOB",
            Self::ValueLength => "Confirmation or Random length does not fit the algorithm",
            Self::InconsistentRecord => "inconsistent record PDU",
        })
    }
}

bit_set! {
    /// Set of [`Anomaly`] values.
    Anomalies of Anomaly
}

impl Anomalies {
    fn insert_all(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// Values that both sides send and that must differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExchangedValue {
    /// Public Key.
    PublicKey = 0,
    /// Confirmation.
    Confirmation = 1,
    /// Random.
    Random = 2,
}

impl ExchangedValue {
    /// All values.
    pub const ALL: [Self; 3] = [Self::PublicKey, Self::Confirmation, Self::Random];
}

impl fmt::Display for ExchangedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey => "public key",
            Self::Confirmation => "confirmation",
            Self::Random => "random",
        })
    }
}

bit_set! {
    /// Set of [`ExchangedValue`]s.
    ExchangedValues of ExchangedValue
}

/// Result of comparing two withheld values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Comparison {
    /// At least one of the values is not in the recording.
    #[default]
    NotCompared,
    /// The values differ.
    Different,
    /// The values are equal.
    Identical,
}

impl Comparison {
    /// Keeps the more serious result.
    const fn merge(self, newer: Self) -> Self {
        match (self, newer) {
            (Self::Identical, _) | (_, Self::Identical) => Self::Identical,
            (Self::Different, _) | (_, Self::Different) => Self::Different,
            (Self::NotCompared, Self::NotCompared) => Self::NotCompared,
        }
    }
}

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// No provisioning attempt in the recording.
    NoAttempt,
    /// The recording ends before the attempt does.
    Unfinished,
    /// The caller reported a closed link before Complete or Failed.
    LinkClosed,
    /// The device sent Complete.
    Completed,
    /// One side sent Failed.
    Failed {
        /// Error code.
        reason: FailureReason,
        /// Side that sent it.
        sender: Role,
    },
}

/// What a session has seen. Contains no withheld values.
///
/// Fields describe the latest attempt unless they say otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    /// PDUs fed in the whole session, malformed ones included.
    pub pdus: u32,
    /// Attempts in the whole session.
    pub attempts: u32,
    /// Attempts with Complete in the whole session.
    pub completed_attempts: u32,
    /// Attempts with Failed in the whole session.
    pub failed_attempts: u32,
    /// Earlier attempts that ended without Complete or Failed. Provisioners
    /// close the link on errors and send no PDU.
    pub abandoned_attempts: u32,
    /// Failed PDUs with "confirmation failed" in the whole session.
    pub confirmation_failures: u32,
    /// Earlier attempts that stopped right after the Random of the device.
    /// That is where a provisioner stops if the device's confirmation is
    /// wrong, but the reason is not visible.
    pub stopped_after_device_random: u32,
    /// Earlier attempts with the verdict [`Protection::NotProtected`].
    pub unprotected_attempts: u32,
    /// Those of them with Complete.
    pub unprotected_completed_attempts: u32,
    /// How the attempt ended.
    pub outcome: Outcome,
    /// Capabilities; the first ones if they were repeated.
    pub capabilities: Option<Capabilities>,
    /// Start; the first one if it was repeated.
    pub start: Option<Start>,
    /// Steps in the recording.
    pub seen: Steps,
    /// Steps that should have come before the last one but are not in the
    /// recording. If Start is missing, the two conditional steps (public key
    /// of the device, Input Complete) are not counted.
    pub missing: Steps,
    /// Anomalies of the attempt.
    pub anomalies: Anomalies,
    /// Anomalies of the whole session.
    pub session_anomalies: Anomalies,
    /// Public keys of both sides.
    pub public_keys: Comparison,
    /// Confirmations of both sides.
    pub confirmations: Comparison,
    /// Randoms of both sides.
    pub randoms: Comparison,
    /// Values that were identical in any attempt of the session.
    pub identical_in_session: ExchangedValues,
    /// The provisioner's public key against the one of its attempt before,
    /// over the whole session.
    pub provisioner_key_repeated: Comparison,
    /// The same for the public key that the device sends in band.
    pub device_key_repeated: Comparison,
    /// OOB information of the last beacon, if one was fed.
    pub oob_information: Option<OobInformation>,
    /// A Records List named a certificate or its base URI.
    pub certificate_listed: bool,
}

impl Summary {
    /// Judges how well the latest attempt was protected. Never says
    /// "secure"; see [`Protection`].
    #[must_use]
    pub fn protection(&self) -> Protection {
        judge(self)
    }
}

/// Withheld value, kept only for comparisons. Has no accessor, no `Debug` and
/// no equality operator.
struct Held<const L: usize> {
    len: usize,
    bytes: [u8; L],
}

impl<const L: usize> Held<L> {
    const EMPTY: Self = Self {
        len: 0,
        bytes: [0; L],
    };

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn store(&mut self, value: &[u8]) {
        *self = Self::EMPTY;
        for (slot, octet) in self.bytes.iter_mut().zip(value) {
            *slot = *octet;
        }
        self.len = value.len().min(L);
    }

    fn compare(&self, value: &[u8]) -> Comparison {
        if self.is_empty() {
            Comparison::NotCompared
        } else if self.bytes.get(..self.len) == Some(value) {
            Comparison::Identical
        } else {
            Comparison::Different
        }
    }
}

/// One value for each side.
struct Sides<const L: usize> {
    provisioner: Held<L>,
    device: Held<L>,
}

impl<const L: usize> Sides<L> {
    const EMPTY: Self = Self {
        provisioner: Held::EMPTY,
        device: Held::EMPTY,
    };

    /// The value of `role` and the value of the other side.
    fn own_and_other(&mut self, role: Role) -> (&mut Held<L>, &mut Held<L>) {
        match role {
            Role::Provisioner => (&mut self.provisioner, &mut self.device),
            Role::Device => (&mut self.device, &mut self.provisioner),
        }
    }

    /// Compares `value` with the other side's value. Afterwards neither is
    /// needed and both are cleared; otherwise `value` waits for its partner.
    fn exchange(&mut self, role: Role, value: &[u8]) -> Comparison {
        let (own, other) = self.own_and_other(role);
        let result = other.compare(value);
        if result == Comparison::NotCompared {
            own.store(value);
        } else {
            *self = Self::EMPTY;
        }
        result
    }
}

struct Attempt {
    outcome: Outcome,
    seen: Steps,
    anomalies: Anomalies,
    capabilities: Option<Capabilities>,
    start: Option<Start>,
    /// A 16-octet or a 32-octet Confirmation or Random was seen.
    short_value: bool,
    long_value: bool,
    public_keys: Comparison,
    confirmations: Comparison,
    randoms: Comparison,
    held_keys: Sides<64>,
    held_confirmations: Sides<32>,
    held_randoms: Sides<32>,
}

impl Attempt {
    const NONE: Self = Self {
        outcome: Outcome::NoAttempt,
        seen: Steps(0),
        anomalies: Anomalies(0),
        capabilities: None,
        start: None,
        short_value: false,
        long_value: false,
        public_keys: Comparison::NotCompared,
        confirmations: Comparison::NotCompared,
        randoms: Comparison::NotCompared,
        held_keys: Sides::EMPTY,
        held_confirmations: Sides::EMPTY,
        held_randoms: Sides::EMPTY,
    };

    /// Ends the attempt and drops the values that found no partner.
    fn end(&mut self, outcome: Outcome) {
        self.outcome = outcome;
        self.held_confirmations = Sides::EMPTY;
        self.held_randoms = Sides::EMPTY;
    }

    /// Stored anomalies and those that need the whole attempt.
    fn all_anomalies(&self) -> Anomalies {
        let mut all = self.anomalies;
        if let Some(start) = self.start {
            if start.public_key == PublicKeyChoice::OutOfBand
                && self.seen.contains(Step::DevicePublicKey)
            {
                all.insert(Anomaly::UnexpectedDevicePublicKey);
            }
            if start.method != AuthMethod::InputOob && self.seen.contains(Step::InputComplete) {
                all.insert(Anomaly::UnexpectedInputComplete);
            }
        }
        let wrong_length = match self.start.map(|start| start.algorithm) {
            Some(Algorithm::CmacAes128) => self.long_value,
            Some(Algorithm::HmacSha256) => self.short_value,
            Some(Algorithm::Reserved(_)) | None => self.short_value && self.long_value,
        };
        if wrong_length {
            all.insert(Anomaly::ValueLength);
        }
        all
    }

    fn missing(&self) -> Steps {
        let expected = self.seen.before_last();
        let mut missing = Steps(0);
        for step in expected.iter() {
            let required = match step {
                Step::DevicePublicKey => self
                    .start
                    .is_some_and(|start| start.public_key == PublicKeyChoice::InBand),
                Step::InputComplete => self
                    .start
                    .is_some_and(|start| start.method == AuthMethod::InputOob),
                _ => true,
            };
            if required && !self.seen.contains(step) {
                missing.insert(step);
            }
        }
        missing
    }
}

/// Follows the provisioning of one device from supplied PDUs.
///
/// Feed the PDUs in the order in which they were sent, reassembled and
/// without retransmissions. A new Invite begins a new attempt. Use one session
/// per device.
///
/// To compare them, the session keeps public keys, confirmations and randoms
/// in private memory. Confirmations and randoms are overwritten as soon as
/// both sides are known or the attempt ends. The compiler may optimize the
/// overwriting away, and dropping the session does not clear its memory.
pub struct ProvisioningSession {
    attempt: Attempt,
    /// Last public key of each side in earlier attempts.
    earlier_keys: Sides<64>,
    pdus: u32,
    attempts: u32,
    completed_attempts: u32,
    failed_attempts: u32,
    abandoned_attempts: u32,
    confirmation_failures: u32,
    stopped_after_device_random: u32,
    unprotected_attempts: u32,
    unprotected_completed_attempts: u32,
    anomalies: Anomalies,
    identical: ExchangedValues,
    provisioner_key_repeated: Comparison,
    device_key_repeated: Comparison,
    oob_information: Option<OobInformation>,
    certificate_listed: bool,
}

impl ProvisioningSession {
    /// Empty session.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            attempt: Attempt::NONE,
            earlier_keys: Sides::EMPTY,
            pdus: 0,
            attempts: 0,
            completed_attempts: 0,
            failed_attempts: 0,
            abandoned_attempts: 0,
            confirmation_failures: 0,
            stopped_after_device_random: 0,
            unprotected_attempts: 0,
            unprotected_completed_attempts: 0,
            anomalies: Anomalies(0),
            identical: ExchangedValues(0),
            provisioner_key_repeated: Comparison::NotCompared,
            device_key_repeated: Comparison::NotCompared,
            oob_information: None,
            certificate_listed: false,
        }
    }

    /// Parses an unprovisioned device beacon and remembers its OOB
    /// information. The session does not check that beacon and PDUs belong to
    /// the same device.
    ///
    /// # Errors
    ///
    /// See [`UnprovisionedBeacon::parse`].
    pub fn feed_beacon(&mut self, bytes: &[u8]) -> Result<UnprovisionedBeacon, Error> {
        let beacon = UnprovisionedBeacon::parse(bytes)?;
        self.oob_information = Some(beacon.oob_information());
        Ok(beacon)
    }

    /// Parses one provisioning PDU and takes it into account.
    ///
    /// # Errors
    ///
    /// See [`parse_pdu`]. A malformed PDU also becomes
    /// [`Anomaly::MalformedPdu`], so ignoring the error does not hide it.
    pub fn feed_bytes(&mut self, direction: Direction, bytes: &[u8]) -> Result<Pdu, Error> {
        self.pdus = self.pdus.saturating_add(1);
        let result = parse_pdu(bytes);
        match &result {
            Ok(pdu) => self.accept(
                direction.sender(),
                pdu,
                bytes.get(1..).unwrap_or_default(),
            ),
            Err(_) => self.flag(Anomaly::MalformedPdu),
        }
        result
    }

    /// Tells the session that the provisioning link was closed. PDUs do not
    /// show that. Without this call, record PDUs of the next link count as
    /// [`Anomaly::RecordDuringAttempt`] if the attempt was still open.
    pub fn link_closed(&mut self) {
        if self.attempt.outcome == Outcome::Unfinished {
            self.attempt.end(Outcome::LinkClosed);
        }
    }

    /// What the session has seen so far.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let attempt = &self.attempt;
        let anomalies = attempt.all_anomalies();
        let mut session_anomalies = self.anomalies;
        session_anomalies.insert_all(anomalies);
        Summary {
            pdus: self.pdus,
            attempts: self.attempts,
            completed_attempts: self.completed_attempts,
            failed_attempts: self.failed_attempts,
            abandoned_attempts: self.abandoned_attempts,
            confirmation_failures: self.confirmation_failures,
            stopped_after_device_random: self.stopped_after_device_random,
            unprotected_attempts: self.unprotected_attempts,
            unprotected_completed_attempts: self.unprotected_completed_attempts,
            outcome: attempt.outcome,
            capabilities: attempt.capabilities,
            start: attempt.start,
            seen: attempt.seen,
            missing: attempt.missing(),
            anomalies,
            session_anomalies,
            public_keys: attempt.public_keys,
            confirmations: attempt.confirmations,
            randoms: attempt.randoms,
            identical_in_session: self.identical,
            provisioner_key_repeated: self.provisioner_key_repeated,
            device_key_repeated: self.device_key_repeated,
            oob_information: self.oob_information,
            certificate_listed: self.certificate_listed,
        }
    }

    fn flag(&mut self, anomaly: Anomaly) {
        self.attempt.anomalies.insert(anomaly);
        self.anomalies.insert(anomaly);
    }

    fn accept(&mut self, sender: Role, pdu: &Pdu, contents: &[u8]) {
        let pdu_type = pdu.pdu_type();
        if let PduType::Unknown(_) = pdu_type {
            self.flag(Anomaly::UnknownPduType);
            return;
        }
        if pdu_type.only_sender().is_some_and(|only| only != sender) {
            self.flag(Anomaly::WrongDirection);
            return;
        }
        if let Pdu::Invite { .. } = pdu {
            self.leave_attempt();
        } else if is_record(pdu_type) {
            self.accept_record(pdu);
            return;
        }
        match self.attempt.outcome {
            Outcome::NoAttempt => {
                self.attempt.outcome = Outcome::Unfinished;
                self.attempts = self.attempts.saturating_add(1);
            }
            Outcome::Unfinished => {}
            Outcome::LinkClosed | Outcome::Completed | Outcome::Failed { .. } => {
                self.flag(Anomaly::PduAfterEnd);
                return;
            }
        }
        if let Some(step) = Step::of(pdu_type, sender) {
            self.take_step(step);
        }
        match *pdu {
            Pdu::Capabilities(capabilities) => {
                self.attempt.capabilities.get_or_insert(capabilities);
            }
            Pdu::Start(start) => {
                self.attempt.start.get_or_insert(start);
            }
            Pdu::Withheld { pdu_type, .. } => self.compare(pdu_type, sender, contents),
            Pdu::Complete => {
                self.completed_attempts = self.completed_attempts.saturating_add(1);
                self.attempt.end(Outcome::Completed);
            }
            Pdu::Failed { reason } => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                if reason == FailureReason::ConfirmationFailed {
                    self.confirmation_failures = self.confirmation_failures.saturating_add(1);
                }
                self.attempt.end(Outcome::Failed { reason, sender });
            }
            // Nothing beyond the step itself; records were handled above.
            Pdu::Invite { .. }
            | Pdu::InputComplete
            | Pdu::RecordRequest { .. }
            | Pdu::RecordResponse { .. }
            | Pdu::RecordsGet
            | Pdu::RecordsList { .. }
            | Pdu::Unknown { .. } => {}
        }
    }

    fn take_step(&mut self, step: Step) {
        if self.attempt.seen.contains(step) {
            self.flag(Anomaly::RepeatedPdu);
        } else if self.attempt.seen.has_later_than(step) {
            self.flag(Anomaly::OutOfOrder);
        }
        self.attempt.seen.insert(step);
    }

    /// Replaces the current attempt and keeps what later ones need.
    fn leave_attempt(&mut self) {
        if matches!(self.summary().protection(), Protection::NotProtected(_)) {
            self.unprotected_attempts = self.unprotected_attempts.saturating_add(1);
            if self.attempt.outcome == Outcome::Completed {
                self.unprotected_completed_attempts =
                    self.unprotected_completed_attempts.saturating_add(1);
            }
        }
        let left = core::mem::replace(&mut self.attempt, Attempt::NONE);
        self.anomalies.insert_all(left.all_anomalies());
        if matches!(left.outcome, Outcome::Unfinished | Outcome::LinkClosed) {
            self.abandoned_attempts = self.abandoned_attempts.saturating_add(1);
            if left.seen.contains(Step::DeviceRandom) && !left.seen.contains(Step::Data) {
                self.stopped_after_device_random =
                    self.stopped_after_device_random.saturating_add(1);
            }
        }
        if !left.held_keys.provisioner.is_empty() {
            self.earlier_keys.provisioner = left.held_keys.provisioner;
        }
        if !left.held_keys.device.is_empty() {
            self.earlier_keys.device = left.held_keys.device;
        }
    }

    fn accept_record(&mut self, pdu: &Pdu) {
        if self.attempt.outcome == Outcome::Unfinished {
            self.flag(Anomaly::RecordDuringAttempt);
        }
        let consistent = match *pdu {
            Pdu::RecordRequest { max_size, .. } => max_size != 0,
            Pdu::RecordResponse {
                status,
                offset,
                total_len,
                data_len,
                ..
            } => match status {
                RecordStatus::Success => {
                    usize::from(offset).saturating_add(data_len) <= usize::from(total_len)
                }
                RecordStatus::NotPresent => data_len == 0 && total_len == 0,
                RecordStatus::OffsetOutOfBounds => data_len == 0,
                RecordStatus::Reserved(_) => false,
            },
            Pdu::RecordsList {
                extensions,
                names_certificate,
                ..
            } => {
                self.certificate_listed |= names_certificate;
                extensions == 0
            }
            _ => true,
        };
        if !consistent {
            // Records come before the attempt they belong to, so this one is
            // not charged to the attempt that is still stored.
            self.anomalies.insert(Anomaly::InconsistentRecord);
        }
    }

    fn compare(&mut self, pdu_type: PduType, sender: Role, contents: &[u8]) {
        let attempt = &mut self.attempt;
        let (value, result) = match pdu_type {
            PduType::PublicKey => {
                let (own, other) = attempt.held_keys.own_and_other(sender);
                let result = other.compare(contents);
                own.store(contents);
                attempt.public_keys = attempt.public_keys.merge(result);
                let (earlier, _) = self.earlier_keys.own_and_other(sender);
                let repeated = match sender {
                    Role::Provisioner => &mut self.provisioner_key_repeated,
                    Role::Device => &mut self.device_key_repeated,
                };
                *repeated = repeated.merge(earlier.compare(contents));
                (ExchangedValue::PublicKey, result)
            }
            PduType::Confirmation => {
                let result = attempt.held_confirmations.exchange(sender, contents);
                attempt.confirmations = attempt.confirmations.merge(result);
                (ExchangedValue::Confirmation, result)
            }
            PduType::Random => {
                let result = attempt.held_randoms.exchange(sender, contents);
                attempt.randoms = attempt.randoms.merge(result);
                (ExchangedValue::Random, result)
            }
            _ => return,
        };
        if value != ExchangedValue::PublicKey {
            match contents.len() {
                16 => attempt.short_value = true,
                _ => attempt.long_value = true,
            }
        }
        if result == Comparison::Identical {
            self.identical.insert(value);
        }
    }
}

impl Default for ProvisioningSession {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ProvisioningSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisioningSession")
            .field("summary", &self.summary())
            .field("held_values", &"<redacted>")
            .finish()
    }
}

const fn is_record(pdu_type: PduType) -> bool {
    matches!(
        pdu_type,
        PduType::RecordRequest
            | PduType::RecordResponse
            | PduType::RecordsGet
            | PduType::RecordsList
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discriminants_follow_the_order_of_all() {
        for (index, step) in Step::ALL.into_iter().enumerate() {
            assert_eq!(step as usize, index);
        }
        for (index, anomaly) in Anomaly::ALL.into_iter().enumerate() {
            assert_eq!(anomaly as usize, index);
        }
        for (index, value) in ExchangedValue::ALL.into_iter().enumerate() {
            assert_eq!(value as usize, index);
        }
    }

    #[test]
    fn step_sets() {
        let mut steps = Steps::default();
        assert!(steps.is_empty());
        assert!(steps.before_last().is_empty());
        steps.insert(Step::Start);
        assert!(steps.has_later_than(Step::Capabilities));
        assert!(!steps.has_later_than(Step::Start));
        assert!(!steps.has_later_than(Step::Complete));
        assert!(steps
            .before_last()
            .iter()
            .eq([Step::Invite, Step::Capabilities]));
        steps.insert(Step::Complete);
        assert_eq!(steps.before_last().iter().count(), 11);
    }

    #[test]
    fn held_values_compare_by_length_and_contents() {
        let mut held = Held::<32>::EMPTY;
        assert_eq!(held.compare(&[1; 16]), Comparison::NotCompared);
        held.store(&[1; 16]);
        assert_eq!(held.compare(&[1; 16]), Comparison::Identical);
        assert_eq!(held.compare(&[1; 15]), Comparison::Different);
        assert_eq!(held.compare(&[1; 32]), Comparison::Different);
        // A shorter value leaves nothing of a longer one behind.
        held.store(&[2; 32]);
        held.store(&[1; 16]);
        assert_eq!(held.bytes[16..], [0; 16]);
    }

    #[test]
    fn exchanged_values_are_cleared() {
        let mut sides = Sides::<32>::EMPTY;
        assert_eq!(
            sides.exchange(Role::Provisioner, &[1; 32]),
            Comparison::NotCompared
        );
        assert_eq!(
            sides.exchange(Role::Device, &[2; 32]),
            Comparison::Different
        );
        assert_eq!(sides.provisioner.bytes, [0; 32]);
        assert_eq!(sides.device.bytes, [0; 32]);
    }

    #[test]
    fn unmatched_values_are_cleared_at_the_end() {
        let mut session = ProvisioningSession::new();
        let mut confirmation = [0x55; 33];
        confirmation[0] = 0x05;
        session
            .feed_bytes(Direction::ProvisionerToDevice, &confirmation)
            .unwrap();
        assert!(!session.attempt.held_confirmations.provisioner.is_empty());
        session
            .feed_bytes(Direction::DeviceToProvisioner, &[0x09, 0x04])
            .unwrap();
        assert_eq!(
            session.attempt.held_confirmations.provisioner.bytes,
            [0; 32]
        );
    }

    #[test]
    fn merge_keeps_the_more_serious_result() {
        use Comparison::{Different, Identical, NotCompared};
        assert_eq!(NotCompared.merge(Different), Different);
        assert_eq!(Different.merge(NotCompared), Different);
        assert_eq!(Different.merge(Identical), Identical);
        assert_eq!(Identical.merge(Different), Identical);
        assert_eq!(NotCompared.merge(NotCompared), NotCompared);
    }
}
