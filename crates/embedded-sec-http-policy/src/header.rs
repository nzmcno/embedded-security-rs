//! Recognised response header names (compared ASCII case-insensitively,
//! RFC 9110 §5.1).

use crate::bytes::{eq_ci, trim_end};

/// A response header this crate analyses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderId {
    /// `Strict-Transport-Security` (RFC 6797).
    StrictTransportSecurity,
    /// `Content-Security-Policy` (W3C CSP Level 3).
    ContentSecurityPolicy,
    /// `Content-Security-Policy-Report-Only`.
    ContentSecurityPolicyReportOnly,
    /// `X-Content-Type-Options` (WHATWG Fetch).
    XContentTypeOptions,
    /// `X-Frame-Options` (RFC 7034).
    XFrameOptions,
    /// `Referrer-Policy` (W3C Referrer Policy).
    ReferrerPolicy,
    /// `Server` (RFC 9110 §10.2.4).
    Server,
    /// `X-Powered-By` (non-standard).
    XPoweredBy,
    /// `Access-Control-Allow-Origin` (WHATWG Fetch, CORS).
    AccessControlAllowOrigin,
    /// `Access-Control-Allow-Credentials`.
    AccessControlAllowCredentials,
    /// `Set-Cookie` (RFC 6265).
    SetCookie,
}

const NAMES: &[(&[u8], HeaderId)] = &[
    (b"strict-transport-security", HeaderId::StrictTransportSecurity),
    (b"content-security-policy", HeaderId::ContentSecurityPolicy),
    (b"content-security-policy-report-only", HeaderId::ContentSecurityPolicyReportOnly),
    (b"x-content-type-options", HeaderId::XContentTypeOptions),
    (b"x-frame-options", HeaderId::XFrameOptions),
    (b"referrer-policy", HeaderId::ReferrerPolicy),
    (b"server", HeaderId::Server),
    (b"x-powered-by", HeaderId::XPoweredBy),
    (b"access-control-allow-origin", HeaderId::AccessControlAllowOrigin),
    (b"access-control-allow-credentials", HeaderId::AccessControlAllowCredentials),
    (b"set-cookie", HeaderId::SetCookie),
];

impl HeaderId {
    /// Classifies a header field name; whitespace after the name is ignored.
    ///
    /// Whitespace before the name makes the line a continuation of the
    /// previous one (RFC 9112 §5.2), so it is not a header of its own.
    #[must_use]
    pub fn from_name(name: &[u8]) -> Option<Self> {
        let name = trim_end(name);
        NAMES
            .iter()
            .find(|(known, _)| eq_ci(known, name))
            .map(|(_, id)| *id)
    }

    /// Canonical lowercase header name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::StrictTransportSecurity => "strict-transport-security",
            Self::ContentSecurityPolicy => "content-security-policy",
            Self::ContentSecurityPolicyReportOnly => "content-security-policy-report-only",
            Self::XContentTypeOptions => "x-content-type-options",
            Self::XFrameOptions => "x-frame-options",
            Self::ReferrerPolicy => "referrer-policy",
            Self::Server => "server",
            Self::XPoweredBy => "x-powered-by",
            Self::AccessControlAllowOrigin => "access-control-allow-origin",
            Self::AccessControlAllowCredentials => "access-control-allow-credentials",
            Self::SetCookie => "set-cookie",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HeaderId;

    #[test]
    fn classification_is_case_insensitive() {
        assert_eq!(HeaderId::from_name(b"Set-Cookie"), Some(HeaderId::SetCookie));
        assert_eq!(HeaderId::from_name(b"STRICT-TRANSPORT-SECURITY"), Some(HeaderId::StrictTransportSecurity));
        assert_eq!(HeaderId::from_name(b"server "), Some(HeaderId::Server));
        assert_eq!(HeaderId::from_name(b" server"), None);
        assert_eq!(HeaderId::from_name(b"content-security-policy-report-only"), Some(HeaderId::ContentSecurityPolicyReportOnly));
        assert_eq!(HeaderId::from_name(b"x-unknown"), None);
        assert_eq!(HeaderId::from_name(b""), None);
    }

    #[test]
    fn names_round_trip() {
        for id in [HeaderId::SetCookie, HeaderId::XFrameOptions, HeaderId::ReferrerPolicy] {
            assert_eq!(HeaderId::from_name(id.name().as_bytes()), Some(id));
        }
    }
}
