//! Two-sided pairing session reconstruction from directional PDUs.

use core::fmt;

use crate::model::{
    is_valid_key_size, select_association_model, AssociationModel, KeyAuthentication,
    PairingMethod, SecurityLevel,
};
use crate::pdu::{
    parse_pdu, AuthReq, Command, FailureReason, KeyDistribution, KeypressType, PairingFeatures,
    SmpPdu,
};
use crate::Error;

/// Device role in the pairing procedure. On the LE transport the initiator is
/// the Central and the responder the Peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Initiator (Central).
    Initiator,
    /// Responder (Peripheral).
    Responder,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Initiator => "initiator",
            Self::Responder => "responder",
        })
    }
}

/// Direction of a captured PDU, supplied by the caller (from the capture's
/// Central/Peripheral or sent/received metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Sent by the initiator (Central) to the responder (Peripheral).
    InitiatorToResponder,
    /// Sent by the responder (Peripheral) to the initiator (Central).
    ResponderToInitiator,
}

impl Direction {
    /// Role of the sender.
    #[must_use]
    pub const fn sender(self) -> Role {
        match self {
            Self::InitiatorToResponder => Role::Initiator,
            Self::ResponderToInitiator => Role::Responder,
        }
    }
}

/// Protocol sequencing oddities observed while feeding PDUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Anomaly {
    /// Pairing Request sent by the responder (ignored).
    RequestFromResponder = 0,
    /// Pairing Response sent by the initiator (ignored).
    ResponseFromInitiator = 1,
    /// Security Request sent by the initiator; only the Peripheral sends it
    /// (Core Vol 3 Part H §2.4.6). Ignored.
    SecurityRequestFromInitiator = 2,
    /// Pairing Response without a preceding Pairing Request (ignored).
    ResponseWithoutRequest = 3,
    /// Second Pairing Response in one attempt (ignored).
    DuplicateResponse = 4,
    /// New Pairing Request while the previous attempt had not failed.
    RestartWithoutFailure = 5,
    /// Phase 2/3 or keypress PDU before the Pairing Feature Exchange completed.
    PduBeforeFeatureExchange = 6,
    /// PDU after Pairing Failed in the same attempt (§3.5.5: no further
    /// communication for the procedure).
    PduAfterFailure = 7,
    /// Pairing Public Key or DHKey Check during LE legacy pairing (§3.5.6,
    /// §3.5.7: Secure Connections only).
    SecureConnectionsPduInLegacy = 8,
    /// Keypress Notification although both sides did not set the Keypress
    /// flag or the model is not Passkey Entry (§3.5.1 keypress field).
    UnnegotiatedKeypress = 9,
    /// Reserved command code (§3.3).
    ReservedCommand = 10,
    /// PDU that failed to parse (wrong length or empty).
    MalformedPdu = 11,
}

impl Anomaly {
    /// Every anomaly, in bit order.
    pub const ALL: [Self; 12] = [
        Self::RequestFromResponder,
        Self::ResponseFromInitiator,
        Self::SecurityRequestFromInitiator,
        Self::ResponseWithoutRequest,
        Self::DuplicateResponse,
        Self::RestartWithoutFailure,
        Self::PduBeforeFeatureExchange,
        Self::PduAfterFailure,
        Self::SecureConnectionsPduInLegacy,
        Self::UnnegotiatedKeypress,
        Self::ReservedCommand,
        Self::MalformedPdu,
    ];

    const fn bit(self) -> u16 {
        1u16 << (self as u16)
    }
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RequestFromResponder => "Pairing Request sent by responder",
            Self::ResponseFromInitiator => "Pairing Response sent by initiator",
            Self::SecurityRequestFromInitiator => "Security Request sent by initiator",
            Self::ResponseWithoutRequest => "Pairing Response without Pairing Request",
            Self::DuplicateResponse => "duplicate Pairing Response",
            Self::RestartWithoutFailure => "pairing restarted without Pairing Failed",
            Self::PduBeforeFeatureExchange => "PDU before Pairing Feature Exchange completed",
            Self::PduAfterFailure => "PDU after Pairing Failed",
            Self::SecureConnectionsPduInLegacy => {
                "Secure Connections PDU during LE legacy pairing"
            }
            Self::UnnegotiatedKeypress => "Keypress Notification not negotiated",
            Self::ReservedCommand => "reserved SMP command code",
            Self::MalformedPdu => "malformed SMP PDU",
        })
    }
}

/// Set of [`Anomaly`] values (bit set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Anomalies(u16);

impl Anomalies {
    /// Empty set.
    pub const NONE: Self = Self(0);

    /// `true` if `anomaly` is in the set.
    #[must_use]
    pub const fn contains(self, anomaly: Anomaly) -> bool {
        self.0 & anomaly.bit() != 0
    }

    /// `true` if the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Members in [`Anomaly::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = Anomaly> {
        Anomaly::ALL.into_iter().filter(move |a| self.contains(*a))
    }

    fn insert(&mut self, anomaly: Anomaly) {
        self.0 |= anomaly.bit();
    }
}

/// A Pairing Failed observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Failure {
    /// Reason code.
    pub reason: FailureReason,
    /// Who sent Pairing Failed.
    pub sent_by: Role,
}

/// Cross-transport key derivation negotiated on the LE transport (Core Vol 3
/// Part H §2.4.2.4, §3.6.1 LinkKey).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ctkd {
    /// Both sides set CT2, so the h7-based derivation is used; otherwise the
    /// h6-only derivation applies.
    pub h7: bool,
}

/// Overall state of the latest pairing attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// No Pairing Request (or failure) was observed.
    NoPairingObserved,
    /// Pairing Request seen, Pairing Response not (yet) seen.
    FeatureExchangeIncomplete,
    /// Feature exchange completed and no Pairing Failed seen. Whether Phase 2
    /// and link encryption then succeeded is not visible in SMP alone.
    Negotiated,
    /// Pairing Failed observed in the latest attempt.
    Failed(Failure),
}

/// Reconstructs one connection's pairing from PDUs fed in capture order.
///
/// Holds only negotiated metadata (≈ 40–48 octets, estimate). A new Pairing
/// Request from the initiator starts a new attempt (Core Vol 3 Part H §3.5.5:
/// a subsequent procedure restarts at the feature exchange); per-attempt
/// state is reset, session-wide counters are kept.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PairingSession {
    request: Option<PairingFeatures>,
    response: Option<PairingFeatures>,
    failure: Option<Failure>,
    observed_initiator_keys: KeyDistribution,
    observed_responder_keys: KeyDistribution,
    keypress_count: u16,
    security_request: Option<AuthReq>,
    security_request_pending: bool,
    security_request_unmet: bool,
    reserved_keypress: Option<u8>,
    attempts: u16,
    failed_attempts: u16,
    pdus: u32,
    anomalies: Anomalies,
}

impl Default for PairingSession {
    fn default() -> Self {
        Self::new()
    }
}

impl PairingSession {
    /// Empty session.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            request: None,
            response: None,
            failure: None,
            observed_initiator_keys: KeyDistribution::NONE,
            observed_responder_keys: KeyDistribution::NONE,
            keypress_count: 0,
            security_request: None,
            security_request_pending: false,
            security_request_unmet: false,
            reserved_keypress: None,
            attempts: 0,
            failed_attempts: 0,
            pdus: 0,
            anomalies: Anomalies::NONE,
        }
    }

    /// Parses `pdu` and feeds it. A parse error is recorded as
    /// [`Anomaly::MalformedPdu`] and returned.
    ///
    /// # Errors
    ///
    /// Any [`Error`] from [`parse_pdu`].
    pub fn feed_bytes(&mut self, direction: Direction, pdu: &[u8]) -> Result<SmpPdu, Error> {
        match parse_pdu(pdu) {
            Ok(parsed) => {
                self.feed(direction, &parsed);
                Ok(parsed)
            }
            Err(e) => {
                self.pdus = self.pdus.saturating_add(1);
                self.anomalies.insert(Anomaly::MalformedPdu);
                Err(e)
            }
        }
    }

    /// Feeds one decoded PDU with its direction. Infallible; sequencing
    /// problems are recorded as [`Anomaly`] values.
    pub fn feed(&mut self, direction: Direction, pdu: &SmpPdu) {
        self.pdus = self.pdus.saturating_add(1);
        match *pdu {
            SmpPdu::PairingRequest(features) => self.on_request(direction, features),
            SmpPdu::PairingResponse(features) => self.on_response(direction, features),
            SmpPdu::PairingFailed(reason) => self.on_failed(direction, reason),
            SmpPdu::SecurityRequest(auth) => {
                if direction == Direction::ResponderToInitiator {
                    self.security_request = Some(auth);
                    self.security_request_pending = true;
                } else {
                    self.anomalies.insert(Anomaly::SecurityRequestFromInitiator);
                }
            }
            SmpPdu::KeypressNotification(kind) => self.on_keypress(kind),
            SmpPdu::Withheld { command, .. } => self.on_withheld(direction, command),
            SmpPdu::Reserved { .. } => self.anomalies.insert(Anomaly::ReservedCommand),
        }
    }

    fn on_request(&mut self, direction: Direction, features: PairingFeatures) {
        if direction != Direction::InitiatorToResponder {
            self.anomalies.insert(Anomaly::RequestFromResponder);
            return;
        }
        if self.request.is_some() && self.failure.is_none() {
            self.anomalies.insert(Anomaly::RestartWithoutFailure);
        }
        if self.security_request_pending {
            if let Some(sr) = self.security_request {
                if !meets_security_request(sr, features.auth_req) {
                    self.security_request_unmet = true;
                }
            }
            self.security_request_pending = false;
        }
        self.request = Some(features);
        self.response = None;
        self.failure = None;
        self.observed_initiator_keys = KeyDistribution::NONE;
        self.observed_responder_keys = KeyDistribution::NONE;
        self.keypress_count = 0;
        self.attempts = self.attempts.saturating_add(1);
    }

    fn on_response(&mut self, direction: Direction, features: PairingFeatures) {
        if direction != Direction::ResponderToInitiator {
            self.anomalies.insert(Anomaly::ResponseFromInitiator);
        } else if self.request.is_none() {
            self.anomalies.insert(Anomaly::ResponseWithoutRequest);
        } else if self.failure.is_some() {
            self.anomalies.insert(Anomaly::PduAfterFailure);
        } else if self.response.is_some() {
            self.anomalies.insert(Anomaly::DuplicateResponse);
        } else {
            self.response = Some(features);
        }
    }

    fn on_failed(&mut self, direction: Direction, reason: FailureReason) {
        if self.failure.is_some() {
            self.anomalies.insert(Anomaly::PduAfterFailure);
            return;
        }
        if direction == Direction::InitiatorToResponder {
            // The Central answered (rejected) a pending Security Request.
            self.security_request_pending = false;
        }
        self.failure = Some(Failure {
            reason,
            sent_by: direction.sender(),
        });
        self.failed_attempts = self.failed_attempts.saturating_add(1);
    }

    fn on_keypress(&mut self, kind: KeypressType) {
        self.keypress_count = self.keypress_count.saturating_add(1);
        if let KeypressType::Reserved(v) = kind {
            if self.reserved_keypress.is_none() {
                self.reserved_keypress = Some(v);
            }
        }
        if self.failure.is_some() {
            self.anomalies.insert(Anomaly::PduAfterFailure);
            return;
        }
        let (Some(req), Some(rsp)) = (self.request, self.response) else {
            self.anomalies.insert(Anomaly::PduBeforeFeatureExchange);
            return;
        };
        if !keypress_negotiated(&req, &rsp) {
            self.anomalies.insert(Anomaly::UnnegotiatedKeypress);
        }
    }

    fn on_withheld(&mut self, direction: Direction, command: Command) {
        if self.failure.is_some() {
            self.anomalies.insert(Anomaly::PduAfterFailure);
            return;
        }
        let (Some(req), Some(rsp)) = (self.request, self.response) else {
            self.anomalies.insert(Anomaly::PduBeforeFeatureExchange);
            return;
        };
        let kind = match command {
            Command::PairingPublicKey | Command::PairingDhKeyCheck => {
                if PairingMethod::negotiate(req.auth_req, rsp.auth_req)
                    == PairingMethod::LegacyPairing
                {
                    self.anomalies.insert(Anomaly::SecureConnectionsPduInLegacy);
                }
                return;
            }
            Command::EncryptionInformation | Command::CentralIdentification => {
                KeyDistribution::ENC_KEY
            }
            Command::IdentityInformation | Command::IdentityAddressInformation => {
                KeyDistribution::ID_KEY
            }
            Command::SigningInformation => KeyDistribution::SIGN_KEY,
            _ => return,
        };
        let observed = match direction {
            Direction::InitiatorToResponder => &mut self.observed_initiator_keys,
            Direction::ResponderToInitiator => &mut self.observed_responder_keys,
        };
        *observed = observed.union(KeyDistribution::from_bits(kind));
    }

    /// Derived view of the latest attempt plus session-wide observations.
    #[must_use]
    pub fn summary(&self) -> PairingSummary {
        let outcome = match (self.failure, self.request, self.response) {
            (Some(f), _, _) => Outcome::Failed(f),
            (None, None, _) => Outcome::NoPairingObserved,
            (None, Some(_), None) => Outcome::FeatureExchangeIncomplete,
            (None, Some(_), Some(_)) => Outcome::Negotiated,
        };
        let mut s = PairingSummary {
            outcome,
            request: self.request,
            response: self.response,
            method: None,
            association: None,
            key_authentication: None,
            effective_key_size: None,
            bonding: false,
            mitm_requested: false,
            keypress_negotiated: false,
            ctkd: None,
            negotiated_initiator_keys: KeyDistribution::NONE,
            negotiated_responder_keys: KeyDistribution::NONE,
            observed_initiator_keys: self.observed_initiator_keys,
            observed_responder_keys: self.observed_responder_keys,
            keypress_notifications: self.keypress_count,
            reserved_keypress: self.reserved_keypress,
            security_request: self.security_request,
            security_request_ignored: self.security_request_pending,
            security_request_unmet: self.security_request_unmet,
            attempts: self.attempts,
            failed_attempts: self.failed_attempts,
            pdus: self.pdus,
            anomalies: self.anomalies,
        };
        if let (Some(req), Some(rsp)) = (self.request, self.response) {
            let method = PairingMethod::negotiate(req.auth_req, rsp.auth_req);
            let association = select_association_model(method, &req, &rsp);
            s.method = Some(method);
            s.association = association;
            s.key_authentication = association.map(AssociationModel::key_authentication);
            s.effective_key_size = Some(min_u8(req.max_key_size, rsp.max_key_size));
            s.bonding = req.auth_req.bonding() && rsp.auth_req.bonding();
            s.mitm_requested = req.auth_req.mitm() || rsp.auth_req.mitm();
            s.keypress_negotiated = keypress_negotiated(&req, &rsp);
            s.negotiated_initiator_keys = effective_keys(method, rsp.initiator_keys);
            s.negotiated_responder_keys = effective_keys(method, rsp.responder_keys);
            if s.negotiated_initiator_keys.link_key() && s.negotiated_responder_keys.link_key() {
                s.ctkd = Some(Ctkd {
                    h7: req.auth_req.ct2() && rsp.auth_req.ct2(),
                });
            }
        }
        s
    }
}

/// Derived facts about the latest pairing attempt. Produced by
/// [`PairingSession::summary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PairingSummary {
    /// Outcome of the latest attempt.
    pub outcome: Outcome,
    /// Pairing Request parameters of the latest attempt.
    pub request: Option<PairingFeatures>,
    /// Pairing Response parameters of the latest attempt.
    pub response: Option<PairingFeatures>,
    /// Pairing method (requires both feature PDUs).
    pub method: Option<PairingMethod>,
    /// Association model (`None` if the exchange is incomplete or a reserved
    /// IO capability prevents the Table 2.8 mapping).
    pub association: Option<AssociationModel>,
    /// Authentication property of the generated key.
    pub key_authentication: Option<KeyAuthentication>,
    /// min(request, response) Maximum Encryption Key Size (§2.3.4); may be
    /// outside 7..=16 if a side sent an invalid value.
    pub effective_key_size: Option<u8>,
    /// Both sides set Bonding_Flags = Bonding.
    pub bonding: bool,
    /// At least one side set MITM.
    pub mitm_requested: bool,
    /// Both sides set Keypress and the model is Passkey Entry.
    pub keypress_negotiated: bool,
    /// CTKD negotiated: LE Secure Connections and LinkKey set in both
    /// negotiated key distribution fields.
    pub ctkd: Option<Ctkd>,
    /// Key kinds the initiator shall distribute (Pairing Response field;
    /// EncKey cleared for Secure Connections and LinkKey cleared for legacy,
    /// per §3.6.1; reserved bits cleared).
    pub negotiated_initiator_keys: KeyDistribution,
    /// Key kinds the responder shall distribute (same rules).
    pub negotiated_responder_keys: KeyDistribution,
    /// Key kinds actually seen sent by the initiator (from withheld PDU kinds).
    pub observed_initiator_keys: KeyDistribution,
    /// Key kinds actually seen sent by the responder.
    pub observed_responder_keys: KeyDistribution,
    /// Keypress Notifications in the latest attempt (saturating).
    pub keypress_notifications: u16,
    /// First reserved keypress notification type seen, if any.
    pub reserved_keypress: Option<u8>,
    /// Last Security Request AuthReq seen.
    pub security_request: Option<AuthReq>,
    /// A Security Request was not followed by a Pairing Request or an
    /// initiator Pairing Failed. (The Central may instead have started link
    /// encryption with existing keys, which SMP does not show.)
    pub security_request_ignored: bool,
    /// A Pairing Request following a Security Request did not request the
    /// Bonding, MITM or SC properties the Security Request asked for (§2.4.6).
    pub security_request_unmet: bool,
    /// Pairing Requests accepted (saturating).
    pub attempts: u16,
    /// Pairing Failed PDUs accepted (saturating).
    pub failed_attempts: u16,
    /// PDUs fed, including malformed ones (saturating).
    pub pdus: u32,
    /// Sequencing anomalies across the session.
    pub anomalies: Anomalies,
}

impl PairingSummary {
    /// `true` if the negotiated association model yields an authenticated key
    /// (MITM protection), given the caller's OOB channel assumption.
    #[must_use]
    pub fn mitm_protection(&self, assume_oob_authenticated: bool) -> bool {
        self.key_authentication
            .is_some_and(|k| k.is_authenticated(assume_oob_authenticated))
    }

    /// LE security mode 1 level the negotiated pairing provides if it
    /// completes; `None` if the attempt failed, is incomplete, has no
    /// derivable association model or an invalid key size.
    #[must_use]
    pub fn security_level(&self, assume_oob_authenticated: bool) -> Option<SecurityLevel> {
        if self.outcome != Outcome::Negotiated {
            return None;
        }
        let method = self.method?;
        let auth = self.key_authentication?;
        let size = self.effective_key_size?;
        if !is_valid_key_size(size) {
            return None;
        }
        SecurityLevel::from_pairing(method, auth.is_authenticated(assume_oob_authenticated), size)
    }
}

fn min_u8(a: u8, b: u8) -> u8 {
    if a < b {
        a
    } else {
        b
    }
}

fn effective_keys(method: PairingMethod, field: KeyDistribution) -> KeyDistribution {
    let mut bits = field.bits() & KeyDistribution::DEFINED_MASK;
    match method {
        // §3.6.1: EncKey ignored for SC on the LE transport.
        PairingMethod::SecureConnections => bits &= !KeyDistribution::ENC_KEY,
        // §3.6.1: devices not supporting SC set LinkKey to zero and ignore it.
        PairingMethod::LegacyPairing => bits &= !KeyDistribution::LINK_KEY,
    }
    KeyDistribution::from_bits(bits)
}

fn keypress_negotiated(req: &PairingFeatures, rsp: &PairingFeatures) -> bool {
    if !(req.auth_req.keypress() && rsp.auth_req.keypress()) {
        return false;
    }
    let method = PairingMethod::negotiate(req.auth_req, rsp.auth_req);
    matches!(
        select_association_model(method, req, rsp),
        Some(AssociationModel::PasskeyEntry(_))
    )
}

/// A Pairing Request meets a Security Request if it requests every one of
/// Bonding, MITM and SC that the Security Request set.
fn meets_security_request(security_request: AuthReq, request: AuthReq) -> bool {
    (!security_request.bonding() || request.bonding())
        && (!security_request.mitm() || request.mitm())
        && (!security_request.secure_connections() || request.secure_connections())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::{IoCapability, OobDataFlag};

    const I2R: Direction = Direction::InitiatorToResponder;
    const R2I: Direction = Direction::ResponderToInitiator;

    fn f(io: IoCapability, auth: u8, key: u8, ikeys: u8, rkeys: u8) -> PairingFeatures {
        PairingFeatures {
            io_capability: io,
            oob: OobDataFlag::NotPresent,
            auth_req: AuthReq::from_bits(auth),
            max_key_size: key,
            initiator_keys: KeyDistribution::from_bits(ikeys),
            responder_keys: KeyDistribution::from_bits(rkeys),
        }
    }

    #[test]
    fn empty_session() {
        let s = PairingSession::new().summary();
        assert_eq!(s.outcome, Outcome::NoPairingObserved);
        assert_eq!(s.method, None);
        assert_eq!(s.security_level(false), None);
        assert!(s.anomalies.is_empty());
        assert_eq!(s.pdus, 0);
    }

    #[test]
    fn sc_numeric_comparison_level4() {
        let mut p = PairingSession::new();
        // Bonding|MITM|SC|CT2 = 0x01|0x04|0x08|0x20 = 0x2D.
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::DisplayYesNo, 0x2D, 16, 0x0F, 0x0F)));
        p.feed(R2I, &SmpPdu::PairingResponse(f(IoCapability::KeyboardDisplay, 0x2D, 16, 0x0A, 0x0A)));
        let s = p.summary();
        assert_eq!(s.outcome, Outcome::Negotiated);
        assert_eq!(s.method, Some(PairingMethod::SecureConnections));
        assert_eq!(s.association, Some(AssociationModel::NumericComparison));
        assert!(s.mitm_protection(false));
        assert!(s.bonding);
        assert_eq!(s.effective_key_size, Some(16));
        assert_eq!(s.security_level(false), Some(SecurityLevel::Level4));
        // Response 0x0A = IdKey|LinkKey in both fields -> CTKD with h7.
        assert_eq!(s.ctkd, Some(Ctkd { h7: true }));
        assert_eq!(s.negotiated_initiator_keys.bits(), 0x0A);
    }

    #[test]
    fn effective_key_size_is_minimum() {
        let mut p = PairingSession::new();
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::NoInputNoOutput, 0x09, 16, 0, 0)));
        p.feed(R2I, &SmpPdu::PairingResponse(f(IoCapability::NoInputNoOutput, 0x09, 10, 0, 0)));
        let s = p.summary();
        assert_eq!(s.effective_key_size, Some(10));
        assert_eq!(s.association, Some(AssociationModel::JustWorks));
        assert_eq!(s.security_level(false), Some(SecurityLevel::Level2));
    }

    #[test]
    fn failure_and_restart() {
        let mut p = PairingSession::new();
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::KeyboardOnly, 0x05, 16, 0, 0)));
        p.feed(R2I, &SmpPdu::PairingFailed(FailureReason::AuthenticationRequirements));
        let s = p.summary();
        assert_eq!(
            s.outcome,
            Outcome::Failed(Failure {
                reason: FailureReason::AuthenticationRequirements,
                sent_by: Role::Responder
            })
        );
        assert_eq!(s.security_level(false), None);
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::KeyboardOnly, 0x05, 16, 0, 0)));
        let s = p.summary();
        assert_eq!(s.outcome, Outcome::FeatureExchangeIncomplete);
        assert_eq!(s.attempts, 2);
        assert_eq!(s.failed_attempts, 1);
        assert!(!s.anomalies.contains(Anomaly::RestartWithoutFailure));
    }

    #[test]
    fn direction_anomalies() {
        let mut p = PairingSession::new();
        let feat = f(IoCapability::DisplayOnly, 0, 16, 0, 0);
        p.feed(R2I, &SmpPdu::PairingRequest(feat));
        p.feed(I2R, &SmpPdu::PairingResponse(feat));
        p.feed(R2I, &SmpPdu::PairingResponse(feat));
        p.feed(I2R, &SmpPdu::SecurityRequest(AuthReq::from_bits(0)));
        let s = p.summary();
        assert!(s.anomalies.contains(Anomaly::RequestFromResponder));
        assert!(s.anomalies.contains(Anomaly::ResponseFromInitiator));
        assert!(s.anomalies.contains(Anomaly::ResponseWithoutRequest));
        assert!(s.anomalies.contains(Anomaly::SecurityRequestFromInitiator));
        assert_eq!(s.outcome, Outcome::NoPairingObserved);
        assert_eq!(s.anomalies.iter().count(), 4);
    }

    #[test]
    fn withheld_key_kinds_are_tracked_by_kind_only() {
        let mut p = PairingSession::new();
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::NoInputNoOutput, 0x01, 16, 0x07, 0x07)));
        p.feed(R2I, &SmpPdu::PairingResponse(f(IoCapability::NoInputNoOutput, 0x01, 16, 0x02, 0x03)));
        p.feed(R2I, &SmpPdu::Withheld { command: Command::EncryptionInformation, len: 17 });
        p.feed(R2I, &SmpPdu::Withheld { command: Command::CentralIdentification, len: 11 });
        p.feed(I2R, &SmpPdu::Withheld { command: Command::IdentityInformation, len: 17 });
        p.feed(I2R, &SmpPdu::Withheld { command: Command::SigningInformation, len: 17 });
        let s = p.summary();
        assert_eq!(s.observed_responder_keys.bits(), KeyDistribution::ENC_KEY);
        assert_eq!(
            s.observed_initiator_keys.bits(),
            KeyDistribution::ID_KEY | KeyDistribution::SIGN_KEY
        );
        assert_eq!(s.negotiated_initiator_keys.bits(), 0x02);
        assert_eq!(s.negotiated_responder_keys.bits(), 0x03);
    }

    #[test]
    fn sc_pdu_in_legacy_and_before_exchange() {
        let mut p = PairingSession::new();
        p.feed(I2R, &SmpPdu::Withheld { command: Command::PairingConfirm, len: 17 });
        assert!(p.summary().anomalies.contains(Anomaly::PduBeforeFeatureExchange));
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::DisplayOnly, 0x01, 16, 0, 0)));
        p.feed(R2I, &SmpPdu::PairingResponse(f(IoCapability::DisplayOnly, 0x09, 16, 0, 0)));
        p.feed(I2R, &SmpPdu::Withheld { command: Command::PairingPublicKey, len: 65 });
        assert!(p.summary().anomalies.contains(Anomaly::SecureConnectionsPduInLegacy));
    }

    #[test]
    fn security_request_tracking() {
        let mut p = PairingSession::new();
        // Peripheral asks for Bonding|MITM (0x05).
        p.feed(R2I, &SmpPdu::SecurityRequest(AuthReq::from_bits(0x05)));
        assert!(p.summary().security_request_ignored);
        // Central answers with Bonding only.
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::NoInputNoOutput, 0x01, 16, 0, 0)));
        let s = p.summary();
        assert!(!s.security_request_ignored);
        assert!(s.security_request_unmet);
    }

    #[test]
    fn security_request_rejected_by_central_is_not_ignored() {
        let mut p = PairingSession::new();
        p.feed(R2I, &SmpPdu::SecurityRequest(AuthReq::from_bits(0x01)));
        p.feed(I2R, &SmpPdu::PairingFailed(FailureReason::PairingNotSupported));
        let s = p.summary();
        assert!(!s.security_request_ignored);
        assert!(matches!(s.outcome, Outcome::Failed(_)));
    }

    #[test]
    fn keypress_and_reserved_keypress() {
        let mut p = PairingSession::new();
        // Both KeyboardOnly, MITM|Keypress (0x14), legacy -> Passkey both input.
        p.feed(I2R, &SmpPdu::PairingRequest(f(IoCapability::KeyboardOnly, 0x14, 16, 0, 0)));
        p.feed(R2I, &SmpPdu::PairingResponse(f(IoCapability::KeyboardOnly, 0x14, 16, 0, 0)));
        p.feed(I2R, &SmpPdu::KeypressNotification(KeypressType::EntryStarted));
        p.feed(I2R, &SmpPdu::KeypressNotification(KeypressType::Reserved(9)));
        let s = p.summary();
        assert!(s.keypress_negotiated);
        assert_eq!(s.keypress_notifications, 2);
        assert_eq!(s.reserved_keypress, Some(9));
        assert!(!s.anomalies.contains(Anomaly::UnnegotiatedKeypress));
    }

    #[test]
    fn feed_bytes_records_malformed() {
        let mut p = PairingSession::new();
        assert!(p.feed_bytes(I2R, &[0x01, 0x00]).is_err());
        assert!(p.feed_bytes(I2R, &[0x30]).is_ok());
        let s = p.summary();
        assert!(s.anomalies.contains(Anomaly::MalformedPdu));
        assert!(s.anomalies.contains(Anomaly::ReservedCommand));
        assert_eq!(s.pdus, 2);
    }

    #[test]
    fn anomaly_bits_unique() {
        let mut seen = 0u16;
        for a in Anomaly::ALL {
            assert_eq!(seen & a.bit(), 0);
            seen |= a.bit();
        }
    }
}
