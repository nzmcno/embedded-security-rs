/// Start of every transport profile URI.
const PREFIX: &[u8] = b"http://opcfoundation.org/UA-Profile/Transport/";

/// Longest URL scheme that is recognised: `opc.https`.
const LONGEST_SCHEME: usize = 9;

/// Transport of an endpoint, recognised by its transport profile URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportProfile {
    /// No URI: null or empty.
    NotGiven,
    /// OPC UA over TCP with UA Secure Conversation.
    UaTcp,
    /// HTTPS with any encoding: binary, SOAP/XML, JSON or OpenAPI.
    Https,
    /// WebSocket with UA Secure Conversation inside.
    WebSocketSecureChannel,
    /// WebSocket with JSON messages. There is no secure channel inside.
    WebSocketJson,
    /// SOAP over HTTP with WS Secure Conversation. Deprecated.
    SoapHttp,
    /// Any other URI. The URI itself is not kept.
    Unknown,
}

impl TransportProfile {
    /// Recognises a transport profile URI by exact comparison.
    #[must_use]
    pub fn from_uri(uri: &str) -> Self {
        Self::from_uri_bytes(uri.as_bytes())
    }

    pub(crate) fn from_uri_bytes(uri: &[u8]) -> Self {
        if uri.is_empty() {
            return Self::NotGiven;
        }
        let Some(name) = uri.strip_prefix(PREFIX) else {
            return Self::Unknown;
        };
        match name {
            b"uatcp-uasc-uabinary" => Self::UaTcp,
            b"https-uabinary" | b"https-uasoapxml" | b"https-uajson" | b"https-uajson-openapi" => {
                Self::Https
            }
            b"wss-uasc-uabinary" => Self::WebSocketSecureChannel,
            b"wss-uajson" | b"wss-uajson-openapi" => Self::WebSocketJson,
            b"soaphttp-wssc-uaxml"
            | b"soaphttp-wssc-uabinary"
            | b"soaphttp-wssc-uaxml-uabinary" => Self::SoapHttp,
            _ => Self::Unknown,
        }
    }
}

/// Scheme of an endpoint URL. The rest of the URL is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UrlScheme {
    /// No URL: null or empty.
    NotGiven,
    /// `opc.tcp`.
    OpcTcp,
    /// `https` or `opc.https`.
    Https,
    /// `http` or `opc.http`: no TLS.
    PlainHttp,
    /// `wss` or `opc.wss`.
    WebSocketTls,
    /// `ws` or `opc.ws`: no TLS.
    PlainWebSocket,
    /// Any other scheme, or no `://`.
    Unknown,
}

impl UrlScheme {
    /// Reads the scheme of a URL. Letter case does not matter.
    #[must_use]
    pub fn from_url(url: &str) -> Self {
        Self::from_url_bytes(url.as_bytes())
    }

    pub(crate) fn from_url_bytes(url: &[u8]) -> Self {
        if url.is_empty() {
            return Self::NotGiven;
        }
        let colon = url
            .iter()
            .take(LONGEST_SCHEME + 1)
            .position(|&octet| octet == b':');
        let Some((scheme, rest)) = colon.and_then(|at| url.split_at_checked(at)) else {
            return Self::Unknown;
        };
        if !rest.starts_with(b"://") {
            return Self::Unknown;
        }
        let is = |name: &[u8]| scheme.eq_ignore_ascii_case(name);
        if is(b"opc.tcp") {
            Self::OpcTcp
        } else if is(b"https") || is(b"opc.https") {
            Self::Https
        } else if is(b"http") || is(b"opc.http") {
            Self::PlainHttp
        } else if is(b"wss") || is(b"opc.wss") {
            Self::WebSocketTls
        } else if is(b"ws") || is(b"opc.ws") {
            Self::PlainWebSocket
        } else {
            Self::Unknown
        }
    }
}

/// What the transport contributes. `None` means "cannot tell".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Carrier {
    /// The connection runs inside TLS.
    pub(crate) tls: Option<bool>,
    /// Mode and policy of the endpoint apply to the messages.
    pub(crate) secure_channel: Option<bool>,
    pub(crate) note: CarrierNote,
}

/// What is worth reporting about the transport itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarrierNote {
    Nothing,
    /// No profile URI, so only the URL was used.
    ProfileNotGiven,
    /// No URL, so it is open whether TLS is used.
    UrlNotGiven,
    /// Profile and URL scheme contradict each other.
    Conflict,
    /// SOAP/HTTP.
    Deprecated,
    /// Unknown profile, or neither profile nor a known scheme.
    Unknown,
}

impl Carrier {
    pub(crate) const fn of(profile: TransportProfile, scheme: UrlScheme) -> Self {
        use CarrierNote as Note;
        use TransportProfile as Profile;
        use UrlScheme as Scheme;

        let (tls, secure_channel, note) = match (profile, scheme) {
            (Profile::UaTcp, Scheme::OpcTcp | Scheme::NotGiven) => {
                (Some(false), Some(true), Note::Nothing)
            }

            (Profile::Https, Scheme::Https) => (Some(true), Some(false), Note::Nothing),
            (Profile::Https, Scheme::PlainHttp) => (Some(false), Some(false), Note::Nothing),
            (Profile::Https, Scheme::NotGiven) => (None, Some(false), Note::UrlNotGiven),

            (Profile::WebSocketSecureChannel, Scheme::WebSocketTls) => {
                (Some(true), Some(true), Note::Nothing)
            }
            (Profile::WebSocketSecureChannel, Scheme::PlainWebSocket) => {
                (Some(false), Some(true), Note::Nothing)
            }
            (Profile::WebSocketSecureChannel, Scheme::NotGiven) => {
                (None, Some(true), Note::UrlNotGiven)
            }

            (Profile::WebSocketJson, Scheme::WebSocketTls) => {
                (Some(true), Some(false), Note::Nothing)
            }
            (Profile::WebSocketJson, Scheme::PlainWebSocket) => {
                (Some(false), Some(false), Note::Nothing)
            }
            (Profile::WebSocketJson, Scheme::NotGiven) => (None, Some(false), Note::UrlNotGiven),

            (Profile::NotGiven, Scheme::OpcTcp) => {
                (Some(false), Some(true), Note::ProfileNotGiven)
            }
            (Profile::NotGiven, Scheme::Https) => (Some(true), Some(false), Note::ProfileNotGiven),
            (Profile::NotGiven, Scheme::PlainHttp) => {
                (Some(false), Some(false), Note::ProfileNotGiven)
            }
            // The URL does not say whether a secure channel runs inside.
            (Profile::NotGiven, Scheme::WebSocketTls) => (Some(true), None, Note::ProfileNotGiven),
            (Profile::NotGiven, Scheme::PlainWebSocket) => {
                (Some(false), None, Note::ProfileNotGiven)
            }

            (Profile::SoapHttp, _) => (None, None, Note::Deprecated),
            (Profile::Unknown, _) | (Profile::NotGiven, Scheme::NotGiven | Scheme::Unknown) => {
                (None, None, Note::Unknown)
            }

            (
                Profile::UaTcp
                | Profile::Https
                | Profile::WebSocketSecureChannel
                | Profile::WebSocketJson,
                _,
            ) => (None, None, Note::Conflict),
        };
        Self {
            tls,
            secure_channel,
            note,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn profiles_are_recognised() {
        for (name, expected) in [
            ("uatcp-uasc-uabinary", TransportProfile::UaTcp),
            ("https-uabinary", TransportProfile::Https),
            ("https-uasoapxml", TransportProfile::Https),
            ("https-uajson", TransportProfile::Https),
            ("https-uajson-openapi", TransportProfile::Https),
            ("wss-uasc-uabinary", TransportProfile::WebSocketSecureChannel),
            ("wss-uajson", TransportProfile::WebSocketJson),
            ("wss-uajson-openapi", TransportProfile::WebSocketJson),
            ("soaphttp-wssc-uaxml", TransportProfile::SoapHttp),
            ("soaphttp-wssc-uabinary", TransportProfile::SoapHttp),
            ("soaphttp-wssc-uaxml-uabinary", TransportProfile::SoapHttp),
            ("pubsub-udp-uadp", TransportProfile::Unknown),
            ("https-uabinary/", TransportProfile::Unknown),
            ("", TransportProfile::Unknown),
        ] {
            let uri = format!("http://opcfoundation.org/UA-Profile/Transport/{name}");
            assert_eq!(TransportProfile::from_uri(&uri), expected, "{name}");
        }
        assert_eq!(TransportProfile::from_uri(""), TransportProfile::NotGiven);
        assert_eq!(
            TransportProfile::from_uri("uatcp-uasc-uabinary"),
            TransportProfile::Unknown
        );
    }

    #[test]
    fn schemes_are_recognised() {
        for (url, expected) in [
            ("", UrlScheme::NotGiven),
            ("opc.tcp://a.test:4840", UrlScheme::OpcTcp),
            ("OPC.TCP://a.test", UrlScheme::OpcTcp),
            ("https://a.test", UrlScheme::Https),
            ("opc.https://a.test", UrlScheme::Https),
            ("http://a.test", UrlScheme::PlainHttp),
            ("opc.http://a.test", UrlScheme::PlainHttp),
            ("wss://a.test", UrlScheme::WebSocketTls),
            ("opc.wss://a.test", UrlScheme::WebSocketTls),
            ("ws://a.test", UrlScheme::PlainWebSocket),
            ("opc.ws://a.test", UrlScheme::PlainWebSocket),
            ("opc.tcp:a.test", UrlScheme::Unknown),
            (" opc.tcp://a.test", UrlScheme::Unknown),
            ("a.test:4840", UrlScheme::Unknown),
            ("://", UrlScheme::Unknown),
            ("a.test", UrlScheme::Unknown),
            ("ftp://a.test", UrlScheme::Unknown),
        ] {
            assert_eq!(UrlScheme::from_url(url), expected, "{url}");
        }
    }

    #[test]
    fn tls_is_never_assumed_without_a_url() {
        for profile in [
            TransportProfile::Https,
            TransportProfile::WebSocketSecureChannel,
            TransportProfile::WebSocketJson,
        ] {
            let carrier = Carrier::of(profile, UrlScheme::NotGiven);
            assert_eq!(carrier.tls, None);
            assert_eq!(carrier.note, CarrierNote::UrlNotGiven);
        }
    }

    #[test]
    fn contradictions_leave_everything_open() {
        for (profile, scheme) in [
            (TransportProfile::UaTcp, UrlScheme::Https),
            (TransportProfile::UaTcp, UrlScheme::Unknown),
            (TransportProfile::Https, UrlScheme::OpcTcp),
            (TransportProfile::Https, UrlScheme::WebSocketTls),
            (TransportProfile::WebSocketSecureChannel, UrlScheme::Https),
            (TransportProfile::WebSocketJson, UrlScheme::OpcTcp),
        ] {
            assert_eq!(
                Carrier::of(profile, scheme),
                Carrier {
                    tls: None,
                    secure_channel: None,
                    note: CarrierNote::Conflict
                }
            );
        }
    }
}
