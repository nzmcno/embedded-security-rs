use core::fmt;

use crate::error::DecodeErrorKind;
use crate::security_policy::SecurityPolicy;
use crate::transport::{TransportProfile, UrlScheme};
use crate::wire::Reader;

/// Message security mode of an endpoint (OPC 10000-4, 7.20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityMode {
    /// 0: a default value that has to be rejected.
    Invalid,
    /// 1: no security.
    None,
    /// 2: messages are signed, but readable.
    Sign,
    /// 3: messages are signed and encrypted.
    SignAndEncrypt,
    /// Any other number.
    Unknown(i32),
}

impl SecurityMode {
    /// Converts the encoded number.
    #[must_use]
    pub const fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Invalid,
            1 => Self::None,
            2 => Self::Sign,
            3 => Self::SignAndEncrypt,
            other => Self::Unknown(other),
        }
    }
}

/// Type of a user token (OPC 10000-4, 7.42).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenType {
    /// 0: no user is named.
    Anonymous,
    /// 1: user name and password.
    UserName,
    /// 2: X.509 certificate of the user.
    Certificate,
    /// 3: token of an authorization service.
    IssuedToken,
    /// Any other number.
    Unknown(i32),
}

impl TokenType {
    /// Converts the encoded number.
    #[must_use]
    pub const fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Anonymous,
            1 => Self::UserName,
            2 => Self::Certificate,
            3 => Self::IssuedToken,
            other => Self::Unknown(other),
        }
    }
}

/// Type of the application that an endpoint belongs to (OPC 10000-4, 7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApplicationType {
    /// The caller did not supply it.
    NotSupplied,
    /// 0: server.
    Server,
    /// 1: client.
    Client,
    /// 2: client and server.
    ClientAndServer,
    /// 3: discovery server.
    DiscoveryServer,
    /// Any other number.
    Unknown(i32),
}

impl ApplicationType {
    /// Converts the encoded number.
    #[must_use]
    pub const fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Server,
            1 => Self::Client,
            2 => Self::ClientAndServer,
            3 => Self::DiscoveryServer,
            other => Self::Unknown(other),
        }
    }
}

/// Whether the description holds a server certificate. Its content is never
/// looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CertificatePresence {
    /// The caller did not supply this information.
    NotSupplied,
    /// Null or empty.
    Missing,
    /// At least one octet.
    Present,
}

/// One user token policy of an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserToken {
    token_type: TokenType,
    security_policy: SecurityPolicy,
}

impl UserToken {
    /// Encoded size if all strings are null: five fields of four octets.
    pub(crate) const SMALLEST: usize = 20;

    /// A token policy without a security policy of its own.
    #[must_use]
    pub const fn new(token_type: TokenType) -> Self {
        Self {
            token_type,
            security_policy: SecurityPolicy::NotGiven,
        }
    }

    /// Sets the security policy URI of the token policy. Null and empty mean
    /// the same: pass an empty string for both.
    #[must_use]
    pub fn with_security_policy_uri(mut self, uri: &str) -> Self {
        self.security_policy = SecurityPolicy::from_uri(uri);
        self
    }

    /// Type of the token.
    #[must_use]
    pub const fn token_type(&self) -> TokenType {
        self.token_type
    }

    /// The token policy's own security policy.
    /// [`NotGiven`](SecurityPolicy::NotGiven) means that the policy of the
    /// endpoint applies.
    #[must_use]
    pub const fn security_policy(&self) -> SecurityPolicy {
        self.security_policy
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeErrorKind> {
        reader.bytes()?; // policy ID
        let token_type = TokenType::from_i32(reader.i32()?);
        reader.bytes()?; // issued token type
        reader.bytes()?; // issuer endpoint URL
        let security_policy = SecurityPolicy::from_uri_bytes(reader.bytes()?);
        Ok(Self {
            token_type,
            security_policy,
        })
    }
}

/// Where the user token policies of an endpoint are.
#[derive(Clone, Copy)]
pub(crate) enum TokenSource<'a> {
    NotSupplied,
    Typed(&'a [UserToken]),
    /// Exactly `count` encoded token policies.
    Encoded { octets: &'a [u8], count: usize },
}

impl fmt::Debug for TokenSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSupplied => f.write_str("NotSupplied"),
            Self::Typed(tokens) => write!(f, "{} token policies", tokens.len()),
            Self::Encoded { count, .. } => write!(f, "{count} token policies"),
        }
    }
}

/// The security-relevant part of one endpoint description.
///
/// URL, URIs, names and the certificate are reduced to an enum value as soon
/// as they are passed in, so the typed form holds no text. `Debug` shows only
/// those values and the number of token policies.
#[derive(Debug, Clone, Copy)]
pub struct EndpointDescription<'a> {
    pub(crate) mode: SecurityMode,
    pub(crate) security_policy: SecurityPolicy,
    pub(crate) url_scheme: UrlScheme,
    pub(crate) transport_profile: TransportProfile,
    pub(crate) application_type: ApplicationType,
    pub(crate) server_certificate: CertificatePresence,
    pub(crate) security_level: Option<u8>,
    pub(crate) tokens: TokenSource<'a>,
}

impl<'a> EndpointDescription<'a> {
    /// An endpoint with mode and security policy URI. Everything else counts
    /// as "not supplied" until it is set, and gives findings that say so.
    #[must_use]
    pub fn new(mode: SecurityMode, security_policy_uri: &str) -> Self {
        Self {
            mode,
            security_policy: SecurityPolicy::from_uri(security_policy_uri),
            url_scheme: UrlScheme::NotGiven,
            transport_profile: TransportProfile::NotGiven,
            application_type: ApplicationType::NotSupplied,
            server_certificate: CertificatePresence::NotSupplied,
            security_level: None,
            tokens: TokenSource::NotSupplied,
        }
    }

    /// Sets the endpoint URL. Only its scheme is kept.
    #[must_use]
    pub fn with_endpoint_url(mut self, url: &str) -> Self {
        self.url_scheme = UrlScheme::from_url(url);
        self
    }

    /// Sets the transport profile URI.
    #[must_use]
    pub fn with_transport_profile_uri(mut self, uri: &str) -> Self {
        self.transport_profile = TransportProfile::from_uri(uri);
        self
    }

    /// Sets the user token policies. An empty slice means that the server
    /// lists none.
    #[must_use]
    pub const fn with_tokens(mut self, tokens: &'a [UserToken]) -> Self {
        self.tokens = TokenSource::Typed(tokens);
        self
    }

    /// Sets whether the description holds a server certificate.
    #[must_use]
    pub const fn with_server_certificate(mut self, presence: CertificatePresence) -> Self {
        self.server_certificate = presence;
        self
    }

    /// Sets the security level, the server's own ranking of its endpoints.
    #[must_use]
    pub const fn with_security_level(mut self, level: u8) -> Self {
        self.security_level = Some(level);
        self
    }

    /// Sets the type of the application.
    #[must_use]
    pub const fn with_application_type(mut self, application_type: ApplicationType) -> Self {
        self.application_type = application_type;
        self
    }

    /// Security mode.
    #[must_use]
    pub const fn mode(&self) -> SecurityMode {
        self.mode
    }

    /// Security policy.
    #[must_use]
    pub const fn security_policy(&self) -> SecurityPolicy {
        self.security_policy
    }

    /// Scheme of the endpoint URL.
    #[must_use]
    pub const fn url_scheme(&self) -> UrlScheme {
        self.url_scheme
    }

    /// Transport profile.
    #[must_use]
    pub const fn transport_profile(&self) -> TransportProfile {
        self.transport_profile
    }

    /// Type of the application.
    #[must_use]
    pub const fn application_type(&self) -> ApplicationType {
        self.application_type
    }

    /// Whether there is a server certificate.
    #[must_use]
    pub const fn server_certificate(&self) -> CertificatePresence {
        self.server_certificate
    }

    /// Security level, if supplied.
    #[must_use]
    pub const fn security_level(&self) -> Option<u8> {
        self.security_level
    }

    /// The user token policies in the order of the server. `None` if the
    /// caller did not supply them.
    #[must_use]
    pub fn tokens(&self) -> Option<Tokens<'a>> {
        match self.tokens {
            TokenSource::NotSupplied => None,
            TokenSource::Typed(tokens) => Some(Tokens(TokensInner::Typed(tokens.iter()))),
            TokenSource::Encoded { octets, count } => Some(Tokens(TokensInner::Encoded {
                reader: Reader::new(octets),
                left: count,
            })),
        }
    }
}

/// Iterator over the user token policies of an endpoint.
#[derive(Clone)]
pub struct Tokens<'a>(TokensInner<'a>);

#[derive(Clone)]
enum TokensInner<'a> {
    Typed(core::slice::Iter<'a, UserToken>),
    Encoded { reader: Reader<'a>, left: usize },
}

impl Iterator for Tokens<'_> {
    type Item = UserToken;

    fn next(&mut self) -> Option<UserToken> {
        match &mut self.0 {
            TokensInner::Typed(tokens) => tokens.next().copied(),
            TokensInner::Encoded { reader, left } => {
                *left = left.checked_sub(1)?;
                // Cannot fail: the same octets were decoded before.
                UserToken::decode(reader).ok()
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = match &self.0 {
            TokensInner::Typed(tokens) => tokens.len(),
            TokensInner::Encoded { left, .. } => *left,
        };
        (left, Some(left))
    }
}

impl ExactSizeIterator for Tokens<'_> {}

impl fmt::Debug for Tokens<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tokens({} left)", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn numbers_map_to_names_and_unknowns_are_kept() {
        assert_eq!(SecurityMode::from_i32(0), SecurityMode::Invalid);
        assert_eq!(SecurityMode::from_i32(1), SecurityMode::None);
        assert_eq!(SecurityMode::from_i32(2), SecurityMode::Sign);
        assert_eq!(SecurityMode::from_i32(3), SecurityMode::SignAndEncrypt);
        assert_eq!(SecurityMode::from_i32(4), SecurityMode::Unknown(4));
        assert_eq!(SecurityMode::from_i32(-1), SecurityMode::Unknown(-1));
        assert_eq!(TokenType::from_i32(0), TokenType::Anonymous);
        assert_eq!(TokenType::from_i32(1), TokenType::UserName);
        assert_eq!(TokenType::from_i32(2), TokenType::Certificate);
        assert_eq!(TokenType::from_i32(3), TokenType::IssuedToken);
        assert_eq!(TokenType::from_i32(4), TokenType::Unknown(4));
        assert_eq!(ApplicationType::from_i32(0), ApplicationType::Server);
        assert_eq!(ApplicationType::from_i32(1), ApplicationType::Client);
        assert_eq!(
            ApplicationType::from_i32(2),
            ApplicationType::ClientAndServer
        );
        assert_eq!(
            ApplicationType::from_i32(3),
            ApplicationType::DiscoveryServer
        );
        assert_eq!(ApplicationType::from_i32(9), ApplicationType::Unknown(9));
    }

    #[test]
    fn nothing_is_assumed_by_the_constructor() {
        let endpoint = EndpointDescription::new(SecurityMode::Sign, "");
        assert_eq!(endpoint.security_policy(), SecurityPolicy::NotGiven);
        assert_eq!(endpoint.url_scheme(), UrlScheme::NotGiven);
        assert_eq!(endpoint.transport_profile(), TransportProfile::NotGiven);
        assert_eq!(endpoint.application_type(), ApplicationType::NotSupplied);
        assert_eq!(
            endpoint.server_certificate(),
            CertificatePresence::NotSupplied
        );
        assert_eq!(endpoint.security_level(), None);
        assert!(endpoint.tokens().is_none());
    }

    #[test]
    fn typed_tokens_come_back_in_order() {
        let tokens = [
            UserToken::new(TokenType::Anonymous),
            UserToken::new(TokenType::UserName),
        ];
        let endpoint = EndpointDescription::new(SecurityMode::None, "").with_tokens(&tokens);
        let mut listed = endpoint.tokens().expect("tokens were set");
        assert_eq!(listed.len(), 2);
        assert_eq!(format!("{listed:?}"), "Tokens(2 left)");
        assert_eq!(listed.next(), Some(tokens[0]));
        assert_eq!(listed.next(), Some(tokens[1]));
        assert_eq!(listed.next(), None);
    }

    #[test]
    fn encoded_token() {
        let mut octets = [0u8; 24];
        octets[0] = 2; // policy ID of two octets
        octets[4] = b'i';
        octets[5] = b'd';
        octets[6] = 1; // user name
        octets[10..14].fill(0xFF); // null issued token type
        // Issuer URL and policy URI: empty.
        let mut reader = Reader::new(&octets);
        assert_eq!(
            UserToken::decode(&mut reader),
            Ok(UserToken::new(TokenType::UserName))
        );
        // 6 + 4 + 4 + 4 + 4 = 22 of 24 octets.
        assert_eq!(reader.remaining(), 2);
    }
}
