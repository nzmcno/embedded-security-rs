use core::fmt;

use crate::security_policy::SecurityPolicy;

/// Severity of a finding. The grading is this crate's own judgement, not one
/// of the OPC Foundation or the BSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Weakness with little effect alone, or an accepted risk.
    Low,
    /// Weakness, or something that could not be judged.
    Medium,
    /// Attackers in the network can read, change or log in.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// What was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The list is empty, so nothing was judged.
    NoEndpoints,
    /// No endpoint of the list has protection that is recognised as current.
    NoStrongEndpoint,
    /// Nothing protects the messages.
    NoProtection,
    /// Nothing protects the messages, but the endpoint may serve discovery
    /// only.
    DiscoveryLikely,
    /// Messages are signed, not encrypted.
    SignOnly,
    /// Encryption rests on TLS alone.
    TlsOnly,
    /// It cannot be told what protects the messages.
    ProtectionUnknown,
    /// The security mode is 0 or an undefined number.
    ModeInvalid,
    /// Mode None with a real policy, or a signing mode with policy None.
    ModePolicyConflict,
    /// The policy is deprecated or superseded.
    PolicyDeprecated(SecurityPolicy),
    /// The policy is missing, unknown, or not meant for endpoints.
    PolicyUnknown(SecurityPolicy),
    /// Transport profile and URL scheme contradict each other.
    TransportConflict,
    /// The transport is not recognised, or its URL is missing where it
    /// matters.
    TransportUnknown,
    /// The transport profile is missing; only the URL was used.
    TransportNotGiven,
    /// SOAP over HTTP.
    TransportDeprecated,
    /// Clients need the server certificate and it is missing.
    CertificateMissing,
    /// Clients need the server certificate and the caller did not say whether
    /// it is there.
    CertificateNotSupplied,
    /// The caller did not supply the user token policies.
    TokensNotSupplied,
    /// The server lists no user token policy.
    NoTokens,
    /// Sessions without a user are accepted.
    Anonymous,
    /// A password or issued token can be read on the way.
    TokenClearText,
    /// A password or issued token depends on the encryption of the channel.
    TokenChannelOnly,
    /// A certificate is accepted without proof of possession.
    TokenNoProof,
    /// The policy of the token needs a secure channel and there is none.
    TokenNotAllowed,
    /// The token's own policy is deprecated or superseded.
    TokenPolicyDeprecated(SecurityPolicy),
    /// It cannot be told what protects the token.
    TokenProtectionUnknown,
    /// The token type is not defined.
    TokenTypeUnknown,
    /// The token uses another policy than the endpoint.
    TokenPolicyDiffers,
    /// With mode Sign the server has to name a policy for passwords.
    TokenPolicyNotStated,
    /// More than one policy for user name and password.
    TokenRepeated,
    /// A weak endpoint next to a strong one.
    WeakBesideStrong,
    /// The server ranks a weaker endpoint as high as a stronger one.
    LevelOrder,
}

impl FindingKind {
    /// Stable code. The policy inside a kind does not change it.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoEndpoints => "OPCUA-NO-ENDPOINTS",
            Self::NoStrongEndpoint => "OPCUA-NO-STRONG-ENDPOINT",
            Self::NoProtection => "OPCUA-NO-PROTECTION",
            Self::DiscoveryLikely => "OPCUA-DISCOVERY-LIKELY",
            Self::SignOnly => "OPCUA-SIGN-ONLY",
            Self::TlsOnly => "OPCUA-TLS-ONLY",
            Self::ProtectionUnknown => "OPCUA-PROTECTION-UNKNOWN",
            Self::ModeInvalid => "OPCUA-MODE-INVALID",
            Self::ModePolicyConflict => "OPCUA-MODE-POLICY-CONFLICT",
            Self::PolicyDeprecated(_) => "OPCUA-POLICY-DEPRECATED",
            Self::PolicyUnknown(_) => "OPCUA-POLICY-UNKNOWN",
            Self::TransportConflict => "OPCUA-TRANSPORT-CONFLICT",
            Self::TransportUnknown => "OPCUA-TRANSPORT-UNKNOWN",
            Self::TransportNotGiven => "OPCUA-TRANSPORT-NOT-GIVEN",
            Self::TransportDeprecated => "OPCUA-TRANSPORT-DEPRECATED",
            Self::CertificateMissing => "OPCUA-CERTIFICATE-MISSING",
            Self::CertificateNotSupplied => "OPCUA-CERTIFICATE-NOT-SUPPLIED",
            Self::TokensNotSupplied => "OPCUA-TOKENS-NOT-SUPPLIED",
            Self::NoTokens => "OPCUA-NO-TOKENS",
            Self::Anonymous => "OPCUA-ANONYMOUS",
            Self::TokenClearText => "OPCUA-TOKEN-CLEAR-TEXT",
            Self::TokenChannelOnly => "OPCUA-TOKEN-CHANNEL-ONLY",
            Self::TokenNoProof => "OPCUA-TOKEN-NO-PROOF",
            Self::TokenNotAllowed => "OPCUA-TOKEN-NOT-ALLOWED",
            Self::TokenPolicyDeprecated(_) => "OPCUA-TOKEN-POLICY-DEPRECATED",
            Self::TokenProtectionUnknown => "OPCUA-TOKEN-PROTECTION-UNKNOWN",
            Self::TokenTypeUnknown => "OPCUA-TOKEN-TYPE-UNKNOWN",
            Self::TokenPolicyDiffers => "OPCUA-TOKEN-POLICY-DIFFERS",
            Self::TokenPolicyNotStated => "OPCUA-TOKEN-POLICY-NOT-STATED",
            Self::TokenRepeated => "OPCUA-TOKEN-REPEATED",
            Self::WeakBesideStrong => "OPCUA-WEAK-BESIDE-STRONG",
            Self::LevelOrder => "OPCUA-LEVEL-ORDER",
        }
    }

    const fn text(&self) -> &'static str {
        match self {
            Self::NoEndpoints => "the list is empty, nothing was judged",
            Self::NoStrongEndpoint => {
                "no endpoint has protection that this crate recognises as current"
            }
            Self::NoProtection => "messages are neither signed nor encrypted",
            Self::DiscoveryLikely => {
                "no message protection; probably for discovery only, check that the server refuses \
                 sessions here"
            }
            Self::SignOnly => "messages are signed but can be read on the way",
            Self::TlsOnly => {
                "encryption rests on TLS alone; its version, certificates and end point are not \
                 visible here"
            }
            Self::ProtectionUnknown => "cannot tell what protects the messages",
            Self::ModeInvalid => "the security mode is 0 or undefined; clients have to reject it",
            Self::ModePolicyConflict => "security mode and security policy contradict each other",
            Self::PolicyDeprecated(_) => "deprecated security policy",
            Self::PolicyUnknown(_) => "security policy cannot be judged",
            Self::TransportConflict => "transport profile and URL scheme contradict each other",
            Self::TransportUnknown => "cannot tell which transport is used, or whether it has TLS",
            Self::TransportNotGiven => "no transport profile; the URL scheme was used instead",
            Self::TransportDeprecated => "SOAP over HTTP is a deprecated transport",
            Self::CertificateMissing => "clients need the server certificate, and it is missing",
            Self::CertificateNotSupplied => {
                "clients need the server certificate; the input does not say whether it is there"
            }
            Self::TokensNotSupplied => "the input does not say which user tokens are accepted",
            Self::NoTokens => "no user token policy; some clients take that as anonymous access",
            Self::Anonymous => "sessions without a user are accepted",
            Self::TokenClearText => "password or issued token can be read on the way",
            Self::TokenChannelOnly => {
                "password or issued token is protected by the encryption of the channel only"
            }
            Self::TokenNoProof => {
                "a user certificate is accepted, and no proof of possession is asked for"
            }
            Self::TokenNotAllowed => {
                "ECC and RSA-DH policies must not protect a user token without a secure channel"
            }
            Self::TokenPolicyDeprecated(_) => "deprecated security policy for the user token",
            Self::TokenProtectionUnknown => "cannot tell what protects the user token",
            Self::TokenTypeUnknown => "undefined user token type",
            Self::TokenPolicyDiffers => "the user token uses another policy than the endpoint",
            Self::TokenPolicyNotStated => {
                "with mode Sign the server has to name a security policy for passwords"
            }
            Self::TokenRepeated => "more than one policy for user name and password",
            Self::WeakBesideStrong => {
                "a client can be led to this endpoint instead of a strong one"
            }
            Self::LevelOrder => {
                "the server ranks this endpoint as high as a stronger one, or higher"
            }
        }
    }
}

/// One finding. Refers to endpoints and tokens by index only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// How serious it is.
    pub severity: Severity,
    /// Index of the endpoint, `None` for the whole list.
    pub endpoint: Option<usize>,
    /// Index of the user token policy within the endpoint.
    pub token: Option<usize>,
    /// Index of a second endpoint that this one was compared with.
    pub other: Option<usize>,
}

impl Finding {
    pub(crate) const fn new(kind: FindingKind, severity: Severity) -> Self {
        Self {
            kind,
            severity,
            endpoint: None,
            token: None,
            other: None,
        }
    }

    /// Stable code, for example `OPCUA-NO-PROTECTION`.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.severity)?;
        if let Some(endpoint) = self.endpoint {
            write!(f, ", endpoint {endpoint}")?;
        }
        if let Some(token) = self.token {
            write!(f, ", token {token}")?;
        }
        write!(f, ": {}", self.kind.text())?;
        if let FindingKind::PolicyDeprecated(policy)
        | FindingKind::PolicyUnknown(policy)
        | FindingKind::TokenPolicyDeprecated(policy) = self.kind
        {
            write!(f, ": {policy}")?;
        }
        if let Some(other) = self.other {
            write!(f, " (endpoint {other})")?;
        }
        Ok(())
    }
}

/// Up to `N` findings, in the order in which they were made.
#[derive(Clone, Copy)]
pub struct Findings<const N: usize> {
    slots: [Option<Finding>; N],
    len: usize,
    dropped: usize,
}

impl<const N: usize> Findings<N> {
    /// An empty collection.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.slots.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The findings that were kept.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.slots.iter().flatten()
    }

    /// The first finding with this code.
    #[must_use]
    pub fn find_code(&self, code: &str) -> Option<&Finding> {
        self.iter().find(|finding| finding.code() == code)
    }

    /// Number of findings that were kept.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no finding was kept. Check [`dropped`](Self::dropped) too.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of findings that did not fit. If it is not 0, the result is
    /// incomplete: use a larger `N`.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for Findings<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Findings")
            .field("kept", &self.slots.get(..self.len).unwrap_or_default())
            .field("dropped", &self.dropped)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn severity_order() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn display_names_code_severity_and_indexes() {
        let mut finding = Finding::new(
            FindingKind::TokenPolicyDeprecated(SecurityPolicy::Basic256),
            Severity::Medium,
        );
        finding.endpoint = Some(2);
        finding.token = Some(0);
        assert_eq!(
            finding.to_string(),
            "OPCUA-TOKEN-POLICY-DEPRECATED (medium), endpoint 2, token 0: \
             deprecated security policy for the user token: Basic256"
        );
        let mut finding = Finding::new(FindingKind::LevelOrder, Severity::Low);
        finding.endpoint = Some(1);
        finding.other = Some(0);
        assert_eq!(
            finding.to_string(),
            "OPCUA-LEVEL-ORDER (low), endpoint 1: the server ranks this endpoint as high as a \
             stronger one, or higher (endpoint 0)"
        );
    }

    #[test]
    fn findings_beyond_the_capacity_are_counted() {
        let finding = Finding::new(FindingKind::NoTokens, Severity::Low);
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        findings.push(finding);
        findings.push(finding);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings.dropped(), 1);
        assert_eq!(findings.iter().count(), 1);

        let mut none = Findings::<0>::new();
        none.push(finding);
        assert!(none.is_empty());
        assert_eq!(none.dropped(), 1);
    }
}
