//! Caller-supplied policy and response context.

/// Explicit policy for [`crate::evaluate_headers`].
///
/// Construct with [`HttpPolicy::recommended`] (also `Default`) and adjust
/// public fields. Defaults target an HTML-serving embedded web UI; relax the
/// CSP / clickjacking requirements for pure JSON APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HttpPolicy {
    /// Report missing HSTS on HTTPS responses (default `true`).
    pub require_hsts: bool,
    /// Minimum HSTS `max-age` in seconds (default 31 536 000 = 365 days).
    pub min_hsts_max_age: u64,
    /// Require `includeSubDomains` (default `false`).
    pub require_hsts_include_subdomains: bool,
    /// Report missing enforced CSP (default `true`).
    pub require_csp: bool,
    /// Report missing `X-Content-Type-Options: nosniff` (default `true`).
    pub require_nosniff: bool,
    /// Report missing clickjacking protection (default `true`).
    pub require_clickjacking_protection: bool,
    /// Report version-like `Server` / `X-Powered-By` values (default `true`).
    pub flag_version_disclosure: bool,
    /// Report cookies without `Secure` on HTTPS (default `true`).
    pub require_cookie_secure: bool,
    /// Report cookies without `HttpOnly` (default `true`).
    pub require_cookie_httponly: bool,
    /// Report cookies without `SameSite` (default `false`; browsers default
    /// to `Lax`).
    pub require_cookie_samesite: bool,
    /// Report cookies without a valid `Path` (default `false`).
    pub flag_cookie_missing_path: bool,
}

impl HttpPolicy {
    /// Default policy described on each field.
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            require_hsts: true,
            min_hsts_max_age: 31_536_000,
            require_hsts_include_subdomains: false,
            require_csp: true,
            require_nosniff: true,
            require_clickjacking_protection: true,
            flag_version_disclosure: true,
            require_cookie_secure: true,
            require_cookie_httponly: true,
            require_cookie_samesite: false,
            flag_cookie_missing_path: false,
        }
    }
}

impl Default for HttpPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}

/// Facts about the response that are not in its headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ResponseContext<'a> {
    /// Response was received over HTTPS.
    pub https: bool,
    /// Host the response came from (for cookie `Domain` comparison).
    pub host: Option<&'a [u8]>,
}

impl<'a> ResponseContext<'a> {
    /// Creates a context.
    #[must_use]
    pub const fn new(https: bool, host: Option<&'a [u8]>) -> Self {
        Self { https, host }
    }
}
