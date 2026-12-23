//! Policy, assessment and findings.

use core::fmt;

use crate::error::Error;
use crate::exchange::{Anomaly, Exchange, Switch};
use crate::identity::{Answer, IdentityClass, IdentitySet};
use crate::method::{Method, Rating};
use crate::tls::{Side, TlsVersion};

/// What an exchange is measured against.
///
/// Start with [`EapPolicy::new`] and change single fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EapPolicy<'p> {
    /// Methods rated below this are reported. Default:
    /// [`Rating::Conditional`].
    ///
    /// A method without a rating is reported whatever this field says, unless
    /// `allowed` lists it.
    pub min_rating: Rating,
    /// If set, every method that is not listed is reported. A listed method that
    /// is rated below `min_rating` is still reported; a listed method without a
    /// rating is not. Default: `None`.
    pub allowed: Option<&'p [Method]>,
    /// The lowest accepted TLS version. Default: [`TlsVersion::Tls12`].
    pub min_tls: TlsVersion,
    /// Accept a visible user part, for example a device name that is meant to
    /// be public. IMSI-based and unreadable identities are reported anyway.
    /// Default: `false`.
    pub allow_visible_identity: bool,
}

impl EapPolicy<'_> {
    /// The default policy.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            min_rating: Rating::Conditional,
            allowed: None,
            min_tls: TlsVersion::Tls12,
            allow_visible_identity: false,
        }
    }

    fn judge(&self, method: Method) -> Option<Verdict> {
        let rating = method.rating().rating;
        let listed = self.allowed.map(|allowed| allowed.contains(&method));
        if rating == Rating::Unrated {
            (listed != Some(true)).then_some(Verdict::Unknown)
        } else if rating < self.min_rating {
            Some(Verdict::BelowRating)
        } else {
            (listed == Some(false)).then_some(Verdict::NotAllowed)
        }
    }
}

impl Default for EapPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

enum Verdict {
    BelowRating,
    NotAllowed,
    Unknown,
}

/// How serious a finding is. The levels are the judgement of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// A limit of the observation, or something to know.
    Info,
    /// Worth a look.
    Low,
    /// Should be changed.
    Medium,
    /// Exposes credentials, or access without authentication.
    High,
}

/// How far a method got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Stage {
    /// The client asked for it in a Nak.
    Requested,
    /// The server offered it.
    Offered,
    /// The client answered it.
    Selected,
}

/// Something in the exchange that the policy does not accept, or that the
/// observation cannot show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The method is rated below the policy.
    MethodBelowPolicy {
        /// The method.
        method: Method,
        /// The furthest stage it reached.
        stage: Stage,
    },
    /// The method is not in the list of allowed methods.
    MethodNotAllowed {
        /// The method.
        method: Method,
        /// The furthest stage it reached.
        stage: Stage,
    },
    /// This crate has no rating for the method.
    MethodUnknown {
        /// The method.
        method: Method,
        /// The furthest stage it reached.
        stage: Stage,
    },
    /// After a Nak the server offered a method with a lower rating.
    Downgrade(Switch),
    /// The server offered a method, but the input shows neither an answer nor a
    /// refusal.
    OfferOpen(Method),
    /// A Success although no method was used. Some switches do this on purpose
    /// for an open port or if the authentication server is down.
    SuccessWithoutMethod,
    /// A Success without a method, but the input may be incomplete.
    SuccessUnexplained,
    /// A Success in a TLS-based method of which the server sent only the start.
    SuccessBeforeHandshake,
    /// An identity with a user part is readable.
    IdentityExposed,
    /// A permanent, IMSI-based identity is readable.
    PermanentIdentityExposed,
    /// An identity could not be judged.
    IdentityUnknown,
    /// The client uses a provisioning identity: it has no credentials for this
    /// network yet.
    ProvisioningIdentity,
    /// The server asks for the permanent SIM identity.
    PermanentIdentityRequested,
    /// EAP-TLS below TLS 1.3: the client certificate, and with it the name of
    /// the user or device, may be readable.
    ClientCertificateReadable,
    /// The server chose a TLS version below the policy.
    TlsVersionSelected(TlsVersion),
    /// The client offers a TLS version below the policy.
    TlsVersionOffered(TlsVersion),
    /// The TLS version of one side is not known, or not completely.
    TlsVersionUnknown(Side),
    /// Packets that could not be read completely.
    Malformed {
        /// Number of packets.
        count: u16,
        /// The first error.
        first: Error,
    },
    /// A departure from the EAP rules, or a packet of an unknown kind.
    Protocol(Anomaly),
    /// EAP re-authentication was used, which this crate does not evaluate.
    Reauthentication,
    /// No method was seen at all.
    NoMethod,
    /// The fixed storage was too small. The other findings are incomplete.
    LimitReached,
    /// It cannot be seen whether the client checks the server certificate.
    ServerCheckNotVisible(Method),
    /// The inner method of a tunnel cannot be seen.
    InnerMethodNotVisible(Method),
}

impl Finding {
    /// A stable code for logs and filters.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MethodBelowPolicy { .. } => "EAP-METHOD-BELOW-POLICY",
            Self::MethodNotAllowed { .. } => "EAP-METHOD-NOT-ALLOWED",
            Self::MethodUnknown { .. } => "EAP-METHOD-UNKNOWN",
            Self::Downgrade(_) => "EAP-DOWNGRADE",
            Self::OfferOpen(_) => "EAP-OFFER-OPEN",
            Self::SuccessWithoutMethod => "EAP-SUCCESS-WITHOUT-METHOD",
            Self::SuccessUnexplained => "EAP-SUCCESS-UNEXPLAINED",
            Self::SuccessBeforeHandshake => "EAP-SUCCESS-EARLY",
            Self::IdentityExposed => "EAP-IDENTITY-EXPOSED",
            Self::PermanentIdentityExposed => "EAP-IDENTITY-PERMANENT",
            Self::IdentityUnknown => "EAP-IDENTITY-UNKNOWN",
            Self::ProvisioningIdentity => "EAP-IDENTITY-PROVISIONING",
            Self::PermanentIdentityRequested => "EAP-IDENTITY-REQUESTED",
            Self::ClientCertificateReadable => "EAP-CLIENT-CERT-READABLE",
            Self::TlsVersionSelected(_) => "EAP-TLS-VERSION-SELECTED",
            Self::TlsVersionOffered(_) => "EAP-TLS-VERSION-OFFERED",
            Self::TlsVersionUnknown(_) => "EAP-TLS-UNKNOWN",
            Self::Malformed { .. } => "EAP-MALFORMED",
            Self::Protocol(_) => "EAP-PROTOCOL",
            Self::Reauthentication => "EAP-REAUTHENTICATION",
            Self::NoMethod => "EAP-NO-METHOD",
            Self::LimitReached => "EAP-LIMIT",
            Self::ServerCheckNotVisible(_) => "EAP-SERVER-CHECK-UNSEEN",
            Self::InnerMethodNotVisible(_) => "EAP-INNER-METHOD-UNSEEN",
        }
    }

    /// The severity, a judgement of this crate.
    #[must_use]
    pub fn severity(&self) -> Severity {
        match self {
            Self::MethodBelowPolicy { method, stage } => {
                let weak = method.rating().rating == Rating::Weak;
                match (*stage == Stage::Selected, weak) {
                    (true, true) => Severity::High,
                    (true, false) | (false, true) => Severity::Medium,
                    (false, false) => Severity::Low,
                }
            }
            Self::MethodNotAllowed { stage, .. } | Self::MethodUnknown { stage, .. } => {
                if *stage == Stage::Selected {
                    Severity::Medium
                } else {
                    Severity::Low
                }
            }
            Self::Downgrade(switch) => match switch.offered.rating().rating {
                Rating::Weak => Severity::High,
                Rating::Legacy => Severity::Medium,
                _ => Severity::Low,
            },
            Self::TlsVersionSelected(version) => {
                if *version < TlsVersion::Tls12 {
                    Severity::High
                } else {
                    Severity::Medium
                }
            }
            Self::TlsVersionOffered(version) => {
                if *version < TlsVersion::Tls12 {
                    Severity::Medium
                } else {
                    Severity::Low
                }
            }
            Self::SuccessWithoutMethod => Severity::High,
            Self::SuccessBeforeHandshake
            | Self::PermanentIdentityExposed
            | Self::Malformed { .. }
            | Self::LimitReached => Severity::Medium,
            Self::SuccessUnexplained
            | Self::IdentityExposed
            | Self::IdentityUnknown
            | Self::PermanentIdentityRequested
            | Self::ClientCertificateReadable
            | Self::TlsVersionUnknown(_)
            | Self::Protocol(_)
            | Self::Reauthentication
            | Self::NoMethod => Severity::Low,
            Self::OfferOpen(_)
            | Self::ProvisioningIdentity
            | Self::ServerCheckNotVisible(_)
            | Self::InnerMethodNotVisible(_) => Severity::Info,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::MethodBelowPolicy { method, stage } => {
                let rated = method.rating();
                write!(
                    f,
                    "{method} was {}; rated {}: {} ({})",
                    stage_text(*stage),
                    rated.rating,
                    rated.reason,
                    rated.reference
                )
            }
            Self::MethodNotAllowed { method, stage } => {
                write!(f, "{method} was {}; the policy does not list it", stage_text(*stage))
            }
            Self::MethodUnknown { method, stage } => {
                write!(f, "{method} was {}; it has no rating", stage_text(*stage))
            }
            Self::Downgrade(switch) => write!(
                f,
                "after the client refused {} ({}) the server offered {} ({})",
                switch.refused,
                switch.refused.rating().rating,
                switch.offered,
                switch.offered.rating().rating
            ),
            Self::OfferOpen(method) => {
                write!(f, "{method} was offered, an answer is not in the input")
            }
            Self::SuccessWithoutMethod => {
                f.write_str("success although no authentication method was used")
            }
            Self::SuccessUnexplained => {
                f.write_str("success without a method; earlier packets may be missing")
            }
            Self::SuccessBeforeHandshake => {
                f.write_str("success before the server took part in the TLS handshake")
            }
            Self::IdentityExposed => f.write_str("an identity with a user part is readable"),
            Self::PermanentIdentityExposed => {
                f.write_str("an identity that looks like a permanent SIM identity is readable")
            }
            Self::IdentityUnknown => f.write_str("an identity could not be judged"),
            Self::ProvisioningIdentity => {
                f.write_str("the client uses an identity for provisioning")
            }
            Self::PermanentIdentityRequested => {
                f.write_str("the server asks for the permanent SIM identity")
            }
            Self::ClientCertificateReadable => {
                f.write_str("EAP-TLS below TLS 1.3, the client certificate may be readable")
            }
            Self::TlsVersionSelected(version) => write!(f, "the server chose {version}"),
            Self::TlsVersionOffered(version) => write!(f, "the client offers {version}"),
            Self::TlsVersionUnknown(side) => write!(
                f,
                "the TLS version of the {} is not completely known",
                match side {
                    Side::Client => "client",
                    Side::Server => "server",
                }
            ),
            Self::Malformed { count, first } => {
                write!(f, "{count} packets could not be read completely, first error: {first}")
            }
            Self::Protocol(anomaly) => f.write_str(match anomaly {
                Anomaly::ReusedIdentifier => "different packets with one identifier",
                Anomaly::ResponseMismatch => "a response does not fit the request before it",
                Anomaly::UnexpectedNak => "a nak at a point where none is allowed",
                Anomaly::NakInRequest => "a nak in a request",
                Anomaly::MethodSequence => "a second method after the client took part in one",
                Anomaly::UnknownCode => "an EAP packet with an unknown code",
                Anomaly::UnknownEapolType => "an EAPOL frame of an unknown type",
                Anomaly::UnknownEapolVersion => "an EAPOL frame of an unknown version",
            }),
            Self::Reauthentication => {
                f.write_str("EAP re-authentication was used, it is not evaluated")
            }
            Self::NoMethod => f.write_str("no authentication method was seen"),
            Self::LimitReached => {
                f.write_str("more methods than the storage holds, findings are incomplete")
            }
            Self::ServerCheckNotVisible(method) => write!(
                f,
                "{method}: not visible whether the client checks the server certificate"
            ),
            Self::InnerMethodNotVisible(method) => {
                write!(f, "{method}: the method inside the tunnel is not visible")
            }
        }
    }
}

const fn stage_text(stage: Stage) -> &'static str {
    match stage {
        Stage::Requested => "requested by the client",
        Stage::Offered => "offered",
        Stage::Selected => "used",
    }
}

/// Compares an exchange with a policy and passes every finding to `sink`.
///
/// No finding does not mean that the network or client is safe: the exchange
/// does not show the most important settings. See the README.
pub fn assess(exchange: &Exchange, policy: &EapPolicy<'_>, mut sink: impl FnMut(Finding)) {
    assess_methods(exchange, policy, &mut sink);
    assess_result(exchange, &mut sink);
    assess_identities(exchange, policy, &mut sink);
    assess_tls(exchange, policy, &mut sink);

    if let Some(first) = exchange.first_error() {
        sink(Finding::Malformed {
            count: exchange.malformed(),
            first,
        });
    }
    exchange.anomalies().map(Finding::Protocol).for_each(&mut sink);
    if exchange.reauthentication_seen() {
        sink(Finding::Reauthentication);
    }
    if exchange.limit_reached() {
        sink(Finding::LimitReached);
    }
    for method in exchange.selected().iter() {
        if method.is_tls_based() {
            sink(Finding::ServerCheckNotVisible(method));
        }
        if method.is_tunnel() {
            sink(Finding::InnerMethodNotVisible(method));
        }
    }
}

fn assess_methods(exchange: &Exchange, policy: &EapPolicy<'_>, sink: &mut impl FnMut(Finding)) {
    let (selected, offered) = (exchange.selected(), exchange.offered());
    let requested = exchange.requested();
    if selected.is_empty() && offered.is_empty() && requested.is_empty() {
        sink(Finding::NoMethod);
    }

    let selected_stage = selected.iter().map(|method| (method, Stage::Selected));
    let offered_stage = offered
        .iter()
        .filter(|method| !selected.contains(*method))
        .map(|method| (method, Stage::Offered));
    let requested_stage = requested
        .iter()
        .filter(|method| !selected.contains(*method) && !offered.contains(*method))
        .map(|method| (method, Stage::Requested));
    for (method, stage) in selected_stage.chain(offered_stage).chain(requested_stage) {
        match policy.judge(method) {
            Some(Verdict::BelowRating) => sink(Finding::MethodBelowPolicy { method, stage }),
            Some(Verdict::NotAllowed) => sink(Finding::MethodNotAllowed { method, stage }),
            Some(Verdict::Unknown) => sink(Finding::MethodUnknown { method, stage }),
            None => {}
        }
        if stage == Stage::Offered && !exchange.refused().contains(method) {
            sink(Finding::OfferOpen(method));
        }
    }

    for switch in exchange.switches() {
        if switch.offered.rating().rating < switch.refused.rating().rating {
            sink(Finding::Downgrade(switch));
        }
    }
}

fn assess_result(exchange: &Exchange, sink: &mut impl FnMut(Finding)) {
    if exchange.success_without_method() {
        sink(Finding::SuccessWithoutMethod);
    }
    if exchange.success_unexplained() {
        sink(Finding::SuccessUnexplained);
    }
    if exchange.success_before_handshake() {
        sink(Finding::SuccessBeforeHandshake);
    }
}

fn assess_identities(exchange: &Exchange, policy: &EapPolicy<'_>, sink: &mut impl FnMut(Finding)) {
    let mut classes: IdentitySet = exchange.outer_identities();
    classes.extend(exchange.inner_identities());
    for class in classes.iter() {
        if class.is_permanent_sim_identity() == Answer::Yes {
            sink(Finding::PermanentIdentityExposed);
        } else if class == IdentityClass::Provisioning {
            sink(Finding::ProvisioningIdentity);
        } else {
            match class.exposes_user_part() {
                Answer::Yes if !policy.allow_visible_identity => sink(Finding::IdentityExposed),
                Answer::Unknown => sink(Finding::IdentityUnknown),
                Answer::Yes | Answer::No => {}
            }
        }
    }
    if exchange.permanent_identity_requested() {
        sink(Finding::PermanentIdentityRequested);
    }
}

fn assess_tls(exchange: &Exchange, policy: &EapPolicy<'_>, sink: &mut impl FnMut(Finding)) {
    let chosen = exchange.tls_versions(Side::Server);
    for version in chosen.iter().filter(|version| *version < policy.min_tls) {
        sink(Finding::TlsVersionSelected(version));
    }
    let listed = exchange.tls_versions(Side::Client);
    for version in listed.iter().filter(|version| *version < policy.min_tls) {
        sink(Finding::TlsVersionOffered(version));
    }
    for side in [Side::Client, Side::Server] {
        if exchange.tls_version_unknown(side) {
            sink(Finding::TlsVersionUnknown(side));
        }
    }
    if exchange.selected().contains(Method::EAP_TLS)
        && chosen.iter().any(|version| version < TlsVersion::Tls13)
    {
        sink(Finding::ClientCertificateReadable);
    }
}
