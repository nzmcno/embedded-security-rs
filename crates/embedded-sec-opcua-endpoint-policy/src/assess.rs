use crate::endpoint::{
    ApplicationType, CertificatePresence, EndpointDescription, SecurityMode, TokenType, UserToken,
};
use crate::finding::{Finding, FindingKind, Findings, Severity};
use crate::list::EndpointList;
use crate::policy::Policy;
use crate::protection::{MessageProtection, TokenProtection};
use crate::security_policy::{PolicyStatus, SecurityPolicy};
use crate::transport::CarrierNote;

/// Counts over the whole list. They are complete even if findings did not
/// fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Assessment {
    /// Number of endpoints.
    pub endpoints: usize,
    /// Endpoints whose messages nothing protects, including those that may
    /// serve discovery only.
    pub unprotected: usize,
    /// Endpoints for which it cannot be told what protects the messages.
    pub unknown: usize,
    /// User token policies with which a password or issued token can be read
    /// on the way.
    pub clear_text_tokens: usize,
    /// Highest severity among all findings. `None` means that there was no
    /// finding, not that the server is secure.
    pub highest: Option<Severity>,
}

/// Judges the endpoints of one server and appends to `findings`.
///
/// Findings on the whole list come first, then those of each endpoint in the
/// order of the list. Check [`Findings::dropped`] afterwards.
pub fn assess<const N: usize>(
    list: &EndpointList<'_>,
    policy: &Policy,
    findings: &mut Findings<N>,
) -> Assessment {
    let overview = Overview::of(list);
    let mut run = Run {
        policy,
        overview: &overview,
        findings,
        result: Assessment {
            endpoints: overview.endpoints,
            unprotected: overview.unprotected,
            unknown: overview.unknown,
            clear_text_tokens: 0,
            highest: None,
        },
    };
    run.whole_list();
    for (index, endpoint) in list.iter().enumerate() {
        run.endpoint(index, &endpoint);
    }
    run.result
}

/// How good an endpoint is compared with others of the same server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Standing {
    /// No protection.
    Open,
    /// Protected by a policy that is deprecated for a reason.
    Weak,
    /// Signed only.
    Signed,
    /// Signed and encrypted.
    Strong,
}

impl Standing {
    const ALL: [Self; 4] = [Self::Open, Self::Weak, Self::Signed, Self::Strong];

    /// `None` where OPC UA security does not decide, or cannot be told.
    fn of(endpoint: &EndpointDescription<'_>) -> Option<Self> {
        let weak = endpoint.security_policy().status() == PolicyStatus::Deprecated;
        match endpoint.message_protection() {
            MessageProtection::Unprotected => Some(Self::Open),
            MessageProtection::SignedOnly
            | MessageProtection::SignedInTls
            | MessageProtection::SignedAndEncrypted
                if weak =>
            {
                Some(Self::Weak)
            }
            MessageProtection::SignedOnly => Some(Self::Signed),
            MessageProtection::SignedInTls | MessageProtection::SignedAndEncrypted => {
                Some(Self::Strong)
            }
            MessageProtection::TlsOnly | MessageProtection::Unknown => None,
        }
    }
}

/// Transports with a secure channel, whose security levels can be compared.
/// A WebSocket without TLS counts as `Tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    Tcp,
    WebSocket,
}

impl Lane {
    fn of(endpoint: &EndpointDescription<'_>) -> Option<Self> {
        let carrier = endpoint.carrier();
        match (carrier.secure_channel, carrier.tls) {
            (Some(true), Some(false)) => Some(Self::Tcp),
            (Some(true), Some(true)) => Some(Self::WebSocket),
            _ => None,
        }
    }
}

/// Lowest security level of a standing, and the endpoint that has it.
type LowestLevels = [Option<(u8, usize)>; 4];

/// Result of the first pass over the list.
struct Overview {
    endpoints: usize,
    unprotected: usize,
    unknown: usize,
    /// Every endpoint belongs to a discovery server and hints at discovery
    /// only. Any other server needs an endpoint for sessions.
    only_discovery: bool,
    /// Best signed endpoint with a policy that is not deprecated.
    best: Option<(Standing, usize)>,
    /// First endpoint with TLS alone and no deprecated policy.
    tls: Option<usize>,
    tcp_levels: LowestLevels,
    web_socket_levels: LowestLevels,
}

impl Overview {
    fn of(list: &EndpointList<'_>) -> Self {
        let mut overview = Self {
            endpoints: list.len(),
            unprotected: 0,
            unknown: 0,
            only_discovery: true,
            best: None,
            tls: None,
            tcp_levels: [None; 4],
            web_socket_levels: [None; 4],
        };
        for (index, endpoint) in list.iter().enumerate() {
            overview.add(index, &endpoint);
        }
        overview
    }

    fn add(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        self.only_discovery &= endpoint.application_type() == ApplicationType::DiscoveryServer
            && endpoint.hints_at_discovery_only();
        match endpoint.message_protection() {
            MessageProtection::Unprotected => self.unprotected += 1,
            MessageProtection::Unknown => self.unknown += 1,
            MessageProtection::TlsOnly => {
                if endpoint.security_policy().status() != PolicyStatus::Deprecated {
                    self.tls = self.tls.or(Some(index));
                }
            }
            _ => {}
        }

        let Some(standing) = Standing::of(endpoint) else {
            return;
        };
        if standing >= Standing::Signed && self.best.map_or(true, |(best, _)| standing > best) {
            self.best = Some((standing, index));
        }
        let (Some(lane), Some(level)) = (Lane::of(endpoint), endpoint.security_level()) else {
            return;
        };
        let levels = match lane {
            Lane::Tcp => &mut self.tcp_levels,
            Lane::WebSocket => &mut self.web_socket_levels,
        };
        for (candidate, lowest) in Standing::ALL.into_iter().zip(levels.iter_mut()) {
            if candidate == standing && lowest.map_or(true, |(known, _)| level < known) {
                *lowest = Some((level, index));
            }
        }
    }

    /// An endpoint that a client should prefer to one without protection.
    fn alternative(&self) -> Option<usize> {
        self.best.map(|(_, index)| index).or(self.tls)
    }

    /// The lowest level among better endpoints on the same transport.
    fn lowest_better(&self, lane: Lane, standing: Standing) -> Option<(u8, usize)> {
        let levels = match lane {
            Lane::Tcp => &self.tcp_levels,
            Lane::WebSocket => &self.web_socket_levels,
        };
        Standing::ALL
            .into_iter()
            .zip(levels.iter())
            .filter(|(candidate, _)| *candidate > standing)
            .filter_map(|(_, lowest)| *lowest)
            .min()
    }
}

/// Grade of a policy that is deprecated or superseded; `None` for others.
const fn deprecation_severity(policy: SecurityPolicy) -> Option<Severity> {
    match policy.status() {
        PolicyStatus::Superseded => Some(Severity::Low),
        PolicyStatus::Deprecated => Some(match policy {
            SecurityPolicy::Basic128Rsa15 => Severity::High,
            _ => Severity::Medium,
        }),
        _ => None,
    }
}

/// The second pass, which makes the findings.
struct Run<'r, const N: usize> {
    policy: &'r Policy,
    overview: &'r Overview,
    findings: &'r mut Findings<N>,
    result: Assessment,
}

impl<const N: usize> Run<'_, N> {
    fn push(&mut self, finding: Finding) {
        self.result.highest = self.result.highest.max(Some(finding.severity));
        self.findings.push(finding);
    }

    fn whole_list(&mut self) {
        if self.overview.endpoints == 0 {
            self.push(Finding::new(FindingKind::NoEndpoints, Severity::Medium));
        } else if self.overview.alternative().is_none() {
            let severity = if self.overview.only_discovery {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.push(Finding::new(FindingKind::NoStrongEndpoint, severity));
        }
    }

    fn endpoint(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        self.messages(index, endpoint);
        self.mode_and_policy(index, endpoint);
        self.transport(index, endpoint);
        self.certificate(index, endpoint);
        self.tokens(index, endpoint);
        self.compare(index, endpoint);
    }

    fn at(&mut self, index: usize, kind: FindingKind, severity: Severity) {
        let mut finding = Finding::new(kind, severity);
        finding.endpoint = Some(index);
        self.push(finding);
    }

    fn at_token(&mut self, index: usize, number: usize, kind: FindingKind, severity: Severity) {
        let mut finding = Finding::new(kind, severity);
        finding.endpoint = Some(index);
        finding.token = Some(number);
        self.push(finding);
    }

    fn at_with_other(&mut self, index: usize, other: usize, kind: FindingKind, severity: Severity) {
        let mut finding = Finding::new(kind, severity);
        finding.endpoint = Some(index);
        finding.other = Some(other);
        self.push(finding);
    }

    /// The verdict on the endpoint.
    fn messages(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        let (kind, severity) = match endpoint.message_protection() {
            MessageProtection::SignedAndEncrypted => return,
            MessageProtection::SignedInTls => (FindingKind::TlsOnly, Severity::Info),
            MessageProtection::TlsOnly => (FindingKind::TlsOnly, Severity::Low),
            MessageProtection::SignedOnly if self.policy.sign_only_accepted => {
                (FindingKind::SignOnly, Severity::Info)
            }
            MessageProtection::SignedOnly => (FindingKind::SignOnly, Severity::Medium),
            MessageProtection::Unprotected if endpoint.hints_at_discovery_only() => {
                (FindingKind::DiscoveryLikely, Severity::Low)
            }
            MessageProtection::Unprotected => (FindingKind::NoProtection, Severity::High),
            MessageProtection::Unknown => (FindingKind::ProtectionUnknown, Severity::Medium),
        };
        self.at(index, kind, severity);
    }

    fn mode_and_policy(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        let policy = endpoint.security_policy();
        let conflict = match endpoint.mode() {
            SecurityMode::None => policy.has_algorithms(),
            SecurityMode::Sign | SecurityMode::SignAndEncrypt => policy == SecurityPolicy::None,
            SecurityMode::Invalid | SecurityMode::Unknown(_) => {
                self.at(index, FindingKind::ModeInvalid, Severity::Medium);
                false
            }
        };
        if conflict {
            self.at(index, FindingKind::ModePolicyConflict, Severity::Medium);
        }
        if let Some(severity) = deprecation_severity(policy) {
            self.at(index, FindingKind::PolicyDeprecated(policy), severity);
        } else if !policy.has_algorithms() && policy != SecurityPolicy::None {
            self.at(index, FindingKind::PolicyUnknown(policy), Severity::Medium);
        }
    }

    fn transport(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        let (kind, severity) = match endpoint.carrier().note {
            CarrierNote::Nothing => return,
            CarrierNote::ProfileNotGiven => (FindingKind::TransportNotGiven, Severity::Info),
            CarrierNote::UrlNotGiven | CarrierNote::Unknown => {
                (FindingKind::TransportUnknown, Severity::Medium)
            }
            CarrierNote::Conflict => (FindingKind::TransportConflict, Severity::Medium),
            CarrierNote::Deprecated => (FindingKind::TransportDeprecated, Severity::Medium),
        };
        self.at(index, kind, severity);
    }

    /// The certificate is needed if the policy is not None or a token is
    /// encrypted or signed (OPC 10000-4, 5.5.4.1).
    fn certificate(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        let policy = endpoint.security_policy();
        let needed = policy.has_algorithms()
            || policy == SecurityPolicy::Unknown
            || endpoint.tokens().is_some_and(|mut tokens| {
                tokens.any(|token| {
                    matches!(
                        endpoint.token_protection(&token),
                        TokenProtection::Encrypted | TokenProtection::Signed
                    )
                })
            });
        if !needed {
            return;
        }
        match endpoint.server_certificate() {
            CertificatePresence::Present => {}
            CertificatePresence::Missing => {
                self.at(index, FindingKind::CertificateMissing, Severity::Medium);
            }
            CertificatePresence::NotSupplied => {
                self.at(index, FindingKind::CertificateNotSupplied, Severity::Info);
            }
        }
    }

    fn tokens(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        let Some(tokens) = endpoint.tokens() else {
            self.at(index, FindingKind::TokensNotSupplied, Severity::Low);
            return;
        };
        if tokens.len() == 0 {
            self.at(index, FindingKind::NoTokens, Severity::Low);
            return;
        }
        let discovery = endpoint.hints_at_discovery_only();
        let mut password_seen = false;
        for (number, token) in tokens.enumerate() {
            token_findings(endpoint, &token, |kind, severity| {
                self.at_token(index, number, kind, severity);
            });
            match token.token_type() {
                TokenType::Anonymous => {
                    let accepted = self.policy.anonymous_accepted;
                    let severity = anonymous_severity(endpoint, discovery, accepted);
                    self.at_token(index, number, FindingKind::Anonymous, severity);
                }
                TokenType::UserName => {
                    if password_seen {
                        self.at_token(index, number, FindingKind::TokenRepeated, Severity::Low);
                    }
                    password_seen = true;
                }
                _ => {}
            }
            if endpoint.token_protection(&token) == TokenProtection::ClearText {
                self.result.clear_text_tokens += 1;
            }
        }
    }

    /// Compares the endpoint with better ones of the same server.
    fn compare(&mut self, index: usize, endpoint: &EndpointDescription<'_>) {
        let Some(standing) = Standing::of(endpoint) else {
            return;
        };
        // Discovery without protection is normal next to a strong endpoint. A
        // high security level is not, so the levels are compared in any case.
        let discovery = standing == Standing::Open && endpoint.hints_at_discovery_only();
        if standing <= Standing::Weak && !discovery {
            if let Some(other) = self.overview.alternative() {
                self.at_with_other(
                    index,
                    other,
                    FindingKind::WeakBesideStrong,
                    Severity::Medium,
                );
            }
        }
        let (Some(lane), Some(level)) = (Lane::of(endpoint), endpoint.security_level()) else {
            return;
        };
        if let Some((better, other)) = self.overview.lowest_better(lane, standing) {
            if level >= better {
                let severity = if level > better {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                self.at_with_other(index, other, FindingKind::LevelOrder, severity);
            }
        }
    }
}

/// Without a user, only the client application can be identified.
fn anonymous_severity(
    endpoint: &EndpointDescription<'_>,
    discovery: bool,
    accepted: bool,
) -> Severity {
    if endpoint.message_protection() == MessageProtection::Unprotected {
        return if discovery {
            Severity::Low
        } else {
            Severity::High
        };
    }
    match (application_is_known(endpoint), accepted) {
        (true, true) => Severity::Info,
        (true, false) => Severity::Low,
        (false, _) => Severity::Medium,
    }
}

/// Whether the client application has to authenticate, with a policy that is
/// not deprecated for a reason. "Cannot tell" counts as no.
fn application_is_known(endpoint: &EndpointDescription<'_>) -> bool {
    endpoint.authenticates_application() == Some(true)
        && endpoint.security_policy().status() != PolicyStatus::Deprecated
}

/// Findings that depend on one token policy and its endpoint alone.
fn token_findings(
    endpoint: &EndpointDescription<'_>,
    token: &UserToken,
    mut add: impl FnMut(FindingKind, Severity),
) {
    if matches!(token.token_type(), TokenType::Unknown(_)) {
        add(FindingKind::TokenTypeUnknown, Severity::Medium);
        return;
    }
    match endpoint.token_protection(token) {
        TokenProtection::NotNeeded => return,
        TokenProtection::Encrypted | TokenProtection::Signed => {}
        TokenProtection::ChannelOnly => add(FindingKind::TokenChannelOnly, Severity::Low),
        TokenProtection::ClearText => add(FindingKind::TokenClearText, Severity::High),
        TokenProtection::NoProof => {
            // A client application that authenticates is at least a known one.
            let severity = if application_is_known(endpoint) {
                Severity::Medium
            } else {
                Severity::High
            };
            add(FindingKind::TokenNoProof, severity);
        }
        TokenProtection::NotAllowed => add(FindingKind::TokenNotAllowed, Severity::Medium),
        TokenProtection::Unknown => add(FindingKind::TokenProtectionUnknown, Severity::Medium),
    }

    let own = token.security_policy();
    if let Some(severity) = deprecation_severity(own) {
        add(FindingKind::TokenPolicyDeprecated(own), severity);
    }

    // Rules for modes other than None (OPC 10000-4, 7.40.4 and 7.41).
    if endpoint.authenticates_application() != Some(true) {
        return;
    }
    let is_password = token.token_type() == TokenType::UserName;
    let is_secret = is_password || token.token_type() == TokenType::IssuedToken;
    if is_secret && own.has_algorithms() && own != endpoint.security_policy() {
        let severity = if own.key_kind() == endpoint.security_policy().key_kind() {
            Severity::Info
        } else {
            Severity::Low
        };
        add(FindingKind::TokenPolicyDiffers, severity);
    }
    if is_password
        && own == SecurityPolicy::NotGiven
        && endpoint.message_protection() == MessageProtection::SignedOnly
    {
        add(FindingKind::TokenPolicyNotStated, Severity::Info);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standings_are_ordered() {
        for pair in Standing::ALL.windows(2) {
            assert!(pair[0] < pair[1]);
        }
    }

    #[test]
    fn only_deprecated_policies_have_a_grade() {
        assert_eq!(
            deprecation_severity(SecurityPolicy::Basic128Rsa15),
            Some(Severity::High)
        );
        assert_eq!(
            deprecation_severity(SecurityPolicy::Basic256),
            Some(Severity::Medium)
        );
        assert_eq!(
            deprecation_severity(SecurityPolicy::EccCurve25519),
            Some(Severity::Medium)
        );
        assert_eq!(
            deprecation_severity(SecurityPolicy::EccNistP256),
            Some(Severity::Low)
        );
        assert_eq!(deprecation_severity(SecurityPolicy::Basic256Sha256), None);
        assert_eq!(deprecation_severity(SecurityPolicy::None), None);
        assert_eq!(deprecation_severity(SecurityPolicy::Unknown), None);
    }

    #[test]
    fn capacity_does_not_change_the_counts() {
        const NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";
        let tokens = [UserToken::new(TokenType::UserName)];
        let endpoints = [EndpointDescription::new(SecurityMode::None, NONE)
            .with_endpoint_url("opc.tcp://server.test")
            .with_tokens(&tokens)];
        let list = EndpointList::new(&endpoints);
        let mut none = Findings::<0>::new();
        let mut many = Findings::<16>::new();
        let first = assess(&list, &Policy::new(), &mut none);
        let second = assess(&list, &Policy::new(), &mut many);
        assert_eq!(first, second);
        assert_eq!(first.unprotected, 1);
        assert_eq!(first.clear_text_tokens, 1);
        assert_eq!(first.highest, Some(Severity::High));
        assert_eq!(many.dropped(), 0);
        assert_eq!(none.dropped(), many.len());
    }
}
