//! What protects the messages and the user tokens of one endpoint.

use crate::endpoint::{ApplicationType, EndpointDescription, SecurityMode, TokenType, UserToken};
use crate::security_policy::{PolicyStatus, SecurityPolicy};
use crate::transport::Carrier;

/// What protects the messages of an endpoint, according to its description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MessageProtection {
    /// OPC UA signs and encrypts them.
    SignedAndEncrypted,
    /// OPC UA signs them. Encryption comes from TLS alone.
    SignedInTls,
    /// OPC UA signs them. They can be read on the way.
    SignedOnly,
    /// TLS alone protects them. OPC UA does not.
    TlsOnly,
    /// Nothing protects them.
    Unprotected,
    /// The description does not allow a statement.
    Unknown,
}

/// What protects one user token on its way to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenProtection {
    /// Anonymous: there is no secret.
    NotNeeded,
    /// The password or issued token is encrypted by itself.
    Encrypted,
    /// Not encrypted by itself. The messages around it are encrypted.
    ChannelOnly,
    /// The password or issued token can be read on the way.
    ClearText,
    /// The user has to sign to prove that the certificate is theirs.
    Signed,
    /// A certificate is accepted, and no signature is asked for.
    NoProof,
    /// The policy needs a secure channel, and mode None or policy None means
    /// that there is none.
    NotAllowed,
    /// The description does not allow a statement.
    Unknown,
}

/// What OPC UA itself does to the messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnSecurity {
    Nothing,
    Signed,
    Encrypted,
    Unknown,
}

/// Algorithms in effect for a user token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenAlgorithm {
    Nothing,
    Real,
    NotAllowed,
    Unknown,
}

impl EndpointDescription<'_> {
    pub(crate) const fn carrier(&self) -> Carrier {
        Carrier::of(self.transport_profile, self.url_scheme)
    }

    const fn own_security(&self) -> OwnSecurity {
        let signs = match self.mode {
            SecurityMode::None => return OwnSecurity::Nothing,
            SecurityMode::Sign => OwnSecurity::Signed,
            SecurityMode::SignAndEncrypt => OwnSecurity::Encrypted,
            SecurityMode::Invalid | SecurityMode::Unknown(_) => return OwnSecurity::Unknown,
        };
        match self.security_policy.status() {
            // Policy None has no algorithm to sign with.
            PolicyStatus::NoSecurity => OwnSecurity::Nothing,
            PolicyStatus::Current | PolicyStatus::Superseded | PolicyStatus::Deprecated => signs,
            PolicyStatus::NotForEndpoints | PolicyStatus::NotGiven | PolicyStatus::Unknown => {
                OwnSecurity::Unknown
            }
        }
    }

    /// Whether the client application has to sign with its certificate when it
    /// connects. `None` means "cannot tell".
    ///
    /// On HTTPS the mode does not protect messages, but client and server
    /// still sign while a session is created (OPC 10000-6, 7.4.1).
    #[must_use]
    pub const fn authenticates_application(&self) -> Option<bool> {
        match self.own_security() {
            OwnSecurity::Signed | OwnSecurity::Encrypted => Some(true),
            OwnSecurity::Nothing => Some(false),
            OwnSecurity::Unknown => None,
        }
    }

    /// What protects the messages.
    ///
    /// This says nothing about the quality of the policy: see
    /// [`SecurityPolicy::status`].
    #[must_use]
    pub const fn message_protection(&self) -> MessageProtection {
        let carrier = self.carrier();
        match (carrier.secure_channel, self.own_security()) {
            (Some(true), OwnSecurity::Encrypted) => MessageProtection::SignedAndEncrypted,
            (Some(true), OwnSecurity::Signed) => match carrier.tls {
                Some(true) => MessageProtection::SignedInTls,
                Some(false) | None => MessageProtection::SignedOnly,
            },
            // Either OPC UA does nothing, or it has no say on this transport.
            (_, OwnSecurity::Nothing) | (Some(false), _) => match carrier.tls {
                Some(true) => MessageProtection::TlsOnly,
                Some(false) => MessageProtection::Unprotected,
                None => MessageProtection::Unknown,
            },
            (Some(true), OwnSecurity::Unknown) | (None, _) => MessageProtection::Unknown,
        }
    }

    /// Whether something suggests that the endpoint only serves discovery: it
    /// lists no user token policy, or it belongs to a discovery server and
    /// lists nothing but anonymous ones.
    ///
    /// This is a hint, not proof: a description cannot show that sessions are
    /// refused. `false` means that there is no such hint, also if the caller
    /// supplied neither tokens nor application type.
    #[must_use]
    pub fn hints_at_discovery_only(&self) -> bool {
        let discovery_server = matches!(self.application_type, ApplicationType::DiscoveryServer);
        match self.tokens() {
            None => discovery_server,
            // A policy for a password or certificate only makes sense where
            // sessions are accepted.
            Some(mut tokens) => {
                tokens.len() == 0
                    || (discovery_server
                        && tokens.all(|token| token.token_type() == TokenType::Anonymous))
            }
        }
    }

    /// Algorithms in effect for a token of this endpoint.
    ///
    /// `is_secret` is set for passwords and issued tokens. On transports
    /// without a secure channel, an inherited policy does not encrypt them
    /// (OPC 10000-6, 7.4.1).
    const fn token_algorithm(&self, token: &UserToken, is_secret: bool) -> TokenAlgorithm {
        let own = token.security_policy();
        match own.status() {
            PolicyStatus::NoSecurity => TokenAlgorithm::Nothing,
            PolicyStatus::Current | PolicyStatus::Superseded | PolicyStatus::Deprecated => {
                if !own.needs_secure_channel() {
                    return TokenAlgorithm::Real;
                }
                match self.own_security() {
                    OwnSecurity::Signed | OwnSecurity::Encrypted => TokenAlgorithm::Real,
                    OwnSecurity::Nothing => TokenAlgorithm::NotAllowed,
                    OwnSecurity::Unknown => TokenAlgorithm::Unknown,
                }
            }
            PolicyStatus::NotForEndpoints | PolicyStatus::Unknown => TokenAlgorithm::Unknown,
            // Null or empty: the policy of the endpoint applies.
            PolicyStatus::NotGiven => {
                if matches!(self.security_policy, SecurityPolicy::None) {
                    return TokenAlgorithm::Nothing;
                }
                if is_secret {
                    match self.carrier().secure_channel {
                        Some(true) => {}
                        Some(false) => return TokenAlgorithm::Nothing,
                        None => return TokenAlgorithm::Unknown,
                    }
                }
                match self.own_security() {
                    OwnSecurity::Signed | OwnSecurity::Encrypted => TokenAlgorithm::Real,
                    // Mode None with a real policy contradicts itself.
                    OwnSecurity::Nothing | OwnSecurity::Unknown => TokenAlgorithm::Unknown,
                }
            }
        }
    }

    /// What protects `token` on its way to the server, if it is used with this
    /// endpoint.
    #[must_use]
    pub const fn token_protection(&self, token: &UserToken) -> TokenProtection {
        match token.token_type() {
            TokenType::Anonymous => TokenProtection::NotNeeded,
            TokenType::Unknown(_) => TokenProtection::Unknown,
            TokenType::Certificate => match self.token_algorithm(token, false) {
                TokenAlgorithm::Real => TokenProtection::Signed,
                TokenAlgorithm::Nothing => TokenProtection::NoProof,
                TokenAlgorithm::NotAllowed => TokenProtection::NotAllowed,
                TokenAlgorithm::Unknown => TokenProtection::Unknown,
            },
            TokenType::UserName | TokenType::IssuedToken => {
                match self.token_algorithm(token, true) {
                    TokenAlgorithm::Real => TokenProtection::Encrypted,
                    TokenAlgorithm::NotAllowed => TokenProtection::NotAllowed,
                    TokenAlgorithm::Unknown => TokenProtection::Unknown,
                    TokenAlgorithm::Nothing => match self.message_protection() {
                        MessageProtection::SignedAndEncrypted
                        | MessageProtection::SignedInTls
                        | MessageProtection::TlsOnly => TokenProtection::ChannelOnly,
                        MessageProtection::SignedOnly | MessageProtection::Unprotected => {
                            TokenProtection::ClearText
                        }
                        MessageProtection::Unknown => TokenProtection::Unknown,
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";
    const STRONG: &str = "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss";
    const ECC: &str = "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_AesGcm";
    const TCP: &str = "opc.tcp://server.test:4840";
    const HTTPS: &str = "https://server.test";
    const HTTPS_BINARY: &str = "http://opcfoundation.org/UA-Profile/Transport/https-uabinary";
    const WSS_BINARY: &str = "http://opcfoundation.org/UA-Profile/Transport/wss-uasc-uabinary";

    fn endpoint(mode: SecurityMode, policy: &str, url: &str) -> EndpointDescription<'static> {
        EndpointDescription::new(mode, policy).with_endpoint_url(url)
    }

    #[test]
    fn messages_on_tcp() {
        for (mode, policy, expected) in [
            (SecurityMode::None, NONE, MessageProtection::Unprotected),
            (SecurityMode::None, STRONG, MessageProtection::Unprotected),
            (SecurityMode::Sign, NONE, MessageProtection::Unprotected),
            (
                SecurityMode::SignAndEncrypt,
                NONE,
                MessageProtection::Unprotected,
            ),
            (SecurityMode::Sign, STRONG, MessageProtection::SignedOnly),
            (
                SecurityMode::SignAndEncrypt,
                STRONG,
                MessageProtection::SignedAndEncrypted,
            ),
            (SecurityMode::Sign, "", MessageProtection::Unknown),
            (SecurityMode::Sign, "x", MessageProtection::Unknown),
            (SecurityMode::Invalid, NONE, MessageProtection::Unknown),
            (SecurityMode::Unknown(7), STRONG, MessageProtection::Unknown),
        ] {
            assert_eq!(
                endpoint(mode, policy, TCP).message_protection(),
                expected,
                "{mode:?} {policy}"
            );
        }
    }

    #[test]
    fn messages_on_other_transports() {
        let https = endpoint(SecurityMode::SignAndEncrypt, STRONG, HTTPS);
        assert_eq!(https.message_protection(), MessageProtection::TlsOnly);
        assert_eq!(https.authenticates_application(), Some(true));

        let plain = endpoint(SecurityMode::Sign, STRONG, "http://server.test")
            .with_transport_profile_uri(HTTPS_BINARY);
        assert_eq!(plain.message_protection(), MessageProtection::Unprotected);

        let web_socket = |mode, policy, url| {
            endpoint(mode, policy, url)
                .with_transport_profile_uri(WSS_BINARY)
                .message_protection()
        };
        assert_eq!(
            web_socket(SecurityMode::Sign, STRONG, "opc.wss://server.test"),
            MessageProtection::SignedInTls
        );
        assert_eq!(
            web_socket(SecurityMode::Sign, STRONG, "opc.ws://server.test"),
            MessageProtection::SignedOnly
        );
        assert_eq!(
            web_socket(SecurityMode::None, NONE, "opc.wss://server.test"),
            MessageProtection::TlsOnly
        );
        assert_eq!(
            web_socket(SecurityMode::None, NONE, ""),
            MessageProtection::Unknown
        );
        // Without a profile it is open whether mode and policy apply.
        assert_eq!(
            endpoint(SecurityMode::Sign, STRONG, "opc.wss://server.test").message_protection(),
            MessageProtection::Unknown
        );
        // Neither URL nor profile.
        assert_eq!(
            endpoint(SecurityMode::None, NONE, "").message_protection(),
            MessageProtection::Unknown
        );
    }

    /// Rows of OPC 10000-4, Table 189.
    #[test]
    fn password_on_tcp() {
        let password = UserToken::new(TokenType::UserName);
        for (mode, policy, own, expected) in [
            (SecurityMode::None, NONE, "", TokenProtection::ClearText),
            (SecurityMode::None, NONE, NONE, TokenProtection::ClearText),
            (SecurityMode::None, NONE, STRONG, TokenProtection::Encrypted),
            (SecurityMode::Sign, STRONG, "", TokenProtection::Encrypted),
            (
                SecurityMode::Sign,
                STRONG,
                STRONG,
                TokenProtection::Encrypted,
            ),
            (SecurityMode::Sign, STRONG, NONE, TokenProtection::ClearText),
            (
                SecurityMode::SignAndEncrypt,
                STRONG,
                NONE,
                TokenProtection::ChannelOnly,
            ),
            // Not in the table.
            (SecurityMode::Sign, NONE, "", TokenProtection::ClearText),
            (SecurityMode::None, STRONG, "", TokenProtection::Unknown),
            (SecurityMode::None, NONE, "x", TokenProtection::Unknown),
            (SecurityMode::None, NONE, ECC, TokenProtection::NotAllowed),
            (SecurityMode::Sign, ECC, ECC, TokenProtection::Encrypted),
            // Policy None leaves no secure channel, whatever the mode says.
            (SecurityMode::Sign, NONE, ECC, TokenProtection::NotAllowed),
            (SecurityMode::Invalid, NONE, ECC, TokenProtection::Unknown),
            (SecurityMode::Sign, "x", ECC, TokenProtection::Unknown),
        ] {
            let token = password.with_security_policy_uri(own);
            assert_eq!(
                endpoint(mode, policy, TCP).token_protection(&token),
                expected,
                "{mode:?} {policy} {own}"
            );
        }
    }

    #[test]
    fn password_on_https_needs_an_explicit_policy() {
        let https = endpoint(SecurityMode::Sign, STRONG, HTTPS);
        let password = UserToken::new(TokenType::UserName);
        assert_eq!(
            https.token_protection(&password),
            TokenProtection::ChannelOnly
        );
        assert_eq!(
            https.token_protection(&password.with_security_policy_uri(STRONG)),
            TokenProtection::Encrypted
        );
        let plain = endpoint(SecurityMode::Sign, STRONG, "http://server.test");
        assert_eq!(
            plain.token_protection(&password),
            TokenProtection::ClearText
        );
    }

    #[test]
    fn inherited_policy_on_an_unclear_transport_is_unknown() {
        let password = UserToken::new(TokenType::UserName);
        let certificate = UserToken::new(TokenType::Certificate);
        let clear = endpoint(SecurityMode::Sign, STRONG, TCP);
        for unclear in [
            // JSON without a secure channel, or UA-SC inside: not stated.
            endpoint(SecurityMode::Sign, STRONG, "opc.wss://server.test"),
            clear.with_transport_profile_uri("urn:example:transport"),
            clear.with_transport_profile_uri(HTTPS_BINARY),
            endpoint(SecurityMode::Sign, STRONG, ""),
        ] {
            assert_eq!(
                unclear.token_protection(&password),
                TokenProtection::Unknown
            );
            // A policy of its own encrypts on every transport.
            assert_eq!(
                unclear.token_protection(&password.with_security_policy_uri(STRONG)),
                TokenProtection::Encrypted
            );
            // The user signs on every transport.
            assert_eq!(
                unclear.token_protection(&certificate),
                TokenProtection::Signed
            );
        }
    }

    #[test]
    fn certificate_anonymous_and_unknown_tokens() {
        let certificate = UserToken::new(TokenType::Certificate);
        let open = endpoint(SecurityMode::None, NONE, TCP);
        assert_eq!(
            open.token_protection(&certificate),
            TokenProtection::NoProof
        );
        assert_eq!(
            open.token_protection(&certificate.with_security_policy_uri(STRONG)),
            TokenProtection::Signed
        );
        assert_eq!(
            endpoint(SecurityMode::Sign, STRONG, HTTPS).token_protection(&certificate),
            TokenProtection::Signed
        );
        assert_eq!(
            open.token_protection(&UserToken::new(TokenType::Anonymous)),
            TokenProtection::NotNeeded
        );
        assert_eq!(
            open.token_protection(&UserToken::new(TokenType::Unknown(9))),
            TokenProtection::Unknown
        );
    }

    #[test]
    fn discovery_hints() {
        let open = endpoint(SecurityMode::None, NONE, TCP);
        assert!(!open.hints_at_discovery_only()); // tokens not supplied
        assert!(open.with_tokens(&[]).hints_at_discovery_only());
        let tokens = [UserToken::new(TokenType::Anonymous)];
        let listed = open.with_tokens(&tokens);
        assert!(!listed.hints_at_discovery_only());
        assert!(listed
            .with_application_type(ApplicationType::DiscoveryServer)
            .hints_at_discovery_only());
        // A password policy speaks for sessions, also on a discovery server.
        let tokens = [
            UserToken::new(TokenType::Anonymous),
            UserToken::new(TokenType::UserName),
        ];
        assert!(!open
            .with_tokens(&tokens)
            .with_application_type(ApplicationType::DiscoveryServer)
            .hints_at_discovery_only());
    }
}
