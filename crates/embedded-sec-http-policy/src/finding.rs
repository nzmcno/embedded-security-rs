//! Typed findings and a fixed-capacity findings list.

use core::fmt;

use crate::header::HeaderId;

/// Severity of a finding, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Informational.
    Info,
    /// Advisory / hardening opportunity.
    Low,
    /// Weakness worth fixing.
    Medium,
    /// Serious weakness.
    High,
}

/// What was observed. Cookie findings carry the cookie's 0-based ordinal
/// among `Set-Cookie` headers, never its name or value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// HTTPS response without `Strict-Transport-Security` (RFC 6797).
    HstsMissing,
    /// HSTS value would be ignored by a user agent (see `HstsError`).
    HstsInvalid,
    /// HSTS `max-age` below policy minimum.
    HstsMaxAgeTooShort {
        /// Observed `max-age`.
        max_age: u64,
        /// Policy minimum.
        min: u64,
    },
    /// HSTS without `includeSubDomains` while policy requires it.
    HstsMissingIncludeSubDomains,
    /// HSTS sent over plain HTTP (ignored by user agents, RFC 6797 §8.1).
    HstsOverHttp,
    /// No enforced `Content-Security-Policy`.
    CspMissing,
    /// Only `Content-Security-Policy-Report-Only` present (not enforced).
    CspReportOnlyOnly,
    /// Enforced CSP present but no `script-src-elem`, `script-src` or
    /// `default-src`.
    CspNoScriptRestriction,
    /// Effective script policy allows inline script elements or event handler
    /// attributes.
    CspUnsafeInline,
    /// Effective script policy allows `eval()`.
    CspUnsafeEval,
    /// Effective script policy allows `*` or scheme-wide sources.
    CspWildcardScriptSource,
    /// CSP exceeded tokenizer limits; assessment may be incomplete.
    CspTooComplex,
    /// `X-Content-Type-Options` missing.
    XContentTypeOptionsMissing,
    /// `X-Content-Type-Options` present but not `nosniff`.
    XContentTypeOptionsInvalid,
    /// Any site may frame the page: neither a valid `X-Frame-Options` nor CSP
    /// `frame-ancestors`, or every `frame-ancestors` allows any host (it
    /// overrides `X-Frame-Options`).
    ClickjackingProtectionMissing,
    /// `X-Frame-Options` value other than `DENY` / `SAMEORIGIN` (e.g. the
    /// obsolete `ALLOW-FROM`).
    XFrameOptionsInvalid,
    /// Effective `Referrer-Policy` is `unsafe-url`.
    ReferrerPolicyUnsafeUrl,
    /// `Server` or `X-Powered-By` contains a version-like token (heuristic:
    /// any ASCII digit).
    VersionDisclosure(HeaderId),
    /// `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.
    CorsWildcardWithCredentials,
    /// `Access-Control-Allow-Origin: null`.
    CorsNullOrigin,
    /// `Set-Cookie` without a cookie name. Browsers ignore it if the value is
    /// empty too; otherwise they store it, although RFC 6265 does not, and
    /// the other cookie findings apply as well.
    CookieMalformed {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// More than [`crate::MAX_COOKIE_ATTRIBUTES`] attributes; the rest were
    /// not examined, but browsers apply them.
    CookieTooComplex {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// Cookie without `Secure` on an HTTPS response.
    CookieMissingSecure {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// Cookie without `HttpOnly`.
    CookieMissingHttpOnly {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// `SameSite=None` without `Secure` (rejected by current browsers).
    CookieSameSiteNoneWithoutSecure {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// Unrecognised `SameSite` value.
    CookieInvalidSameSite {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// No `SameSite` attribute while policy requires one.
    CookieMissingSameSite {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// `Domain` with fewer than two labels (public-suffix-like scope).
    CookieDomainTooBroad {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// `Domain` differs from the response host (scope wider than needed).
    CookieDomainWiderThanHost {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// No valid `Path` attribute (advisory).
    CookieMissingPath {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// `__Secure-` / `__Host-` prefix requirements violated.
    CookiePrefixViolation {
        /// Cookie ordinal.
        cookie: u16,
    },
    /// A single-valued header appears more than once with identical values.
    DuplicateHeader(HeaderId),
    /// A single-valued header appears more than once with different values.
    DuplicateConflictingHeader(HeaderId),
    /// More headers than [`crate::MAX_HEADERS`]; the rest were not examined.
    TooManyHeaders,
    /// A header value longer than [`crate::MAX_VALUE_LEN`] was skipped.
    OversizedHeader,
}

impl FindingKind {
    /// Default severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::HstsMissing
            | Self::HstsInvalid
            | Self::CspUnsafeInline
            | Self::CorsWildcardWithCredentials
            | Self::CookieMissingSecure { .. }
            | Self::CookiePrefixViolation { .. } => Severity::High,
            Self::HstsMaxAgeTooShort { .. }
            | Self::CspMissing
            | Self::CspReportOnlyOnly
            | Self::CspNoScriptRestriction
            | Self::CspUnsafeEval
            | Self::CspWildcardScriptSource
            | Self::ClickjackingProtectionMissing
            | Self::XContentTypeOptionsMissing
            | Self::XContentTypeOptionsInvalid
            | Self::XFrameOptionsInvalid
            | Self::ReferrerPolicyUnsafeUrl
            | Self::CookieSameSiteNoneWithoutSecure { .. }
            | Self::CookieDomainTooBroad { .. }
            | Self::DuplicateConflictingHeader(_) => Severity::Medium,
            Self::HstsMissingIncludeSubDomains
            | Self::VersionDisclosure(_)
            | Self::CorsNullOrigin
            | Self::CookieMissingHttpOnly { .. }
            | Self::CookieInvalidSameSite { .. }
            | Self::CookieMissingSameSite { .. }
            | Self::CookieDomainWiderThanHost { .. }
            | Self::CookieMalformed { .. } => Severity::Low,
            Self::HstsOverHttp
            | Self::CspTooComplex
            | Self::CookieTooComplex { .. }
            | Self::CookieMissingPath { .. }
            | Self::DuplicateHeader(_)
            | Self::TooManyHeaders
            | Self::OversizedHeader => Severity::Info,
        }
    }

    /// Short, stable, lowercase description.
    #[must_use]
    pub const fn description(&self) -> &'static str {
        match self {
            Self::HstsMissing => "strict-transport-security missing on https response",
            Self::HstsInvalid => "strict-transport-security value invalid",
            Self::HstsMaxAgeTooShort { .. } => "hsts max-age below policy minimum",
            Self::HstsMissingIncludeSubDomains => "hsts lacks includesubdomains",
            Self::HstsOverHttp => "hsts sent over plain http is ignored",
            Self::CspMissing => "content-security-policy missing",
            Self::CspReportOnlyOnly => "content-security-policy is report-only",
            Self::CspNoScriptRestriction => "csp does not restrict scripts",
            Self::CspUnsafeInline => "csp allows inline script",
            Self::CspUnsafeEval => "csp allows eval",
            Self::CspWildcardScriptSource => "csp allows wildcard or scheme-wide script sources",
            Self::CspTooComplex => "csp exceeded analysis limits",
            Self::XContentTypeOptionsMissing => "x-content-type-options missing",
            Self::XContentTypeOptionsInvalid => "x-content-type-options is not nosniff",
            Self::ClickjackingProtectionMissing => "no effective x-frame-options or csp frame-ancestors",
            Self::XFrameOptionsInvalid => "x-frame-options value not deny or sameorigin",
            Self::ReferrerPolicyUnsafeUrl => "referrer-policy unsafe-url",
            Self::VersionDisclosure(_) => "software version disclosed in header",
            Self::CorsWildcardWithCredentials => "cors wildcard origin with credentials",
            Self::CorsNullOrigin => "cors allows null origin",
            Self::CookieMalformed { .. } => "set-cookie without a cookie name",
            Self::CookieTooComplex { .. } => "set-cookie exceeded analysis limits",
            Self::CookieMissingSecure { .. } => "cookie without secure attribute",
            Self::CookieMissingHttpOnly { .. } => "cookie without httponly attribute",
            Self::CookieSameSiteNoneWithoutSecure { .. } => "samesite=none cookie without secure",
            Self::CookieInvalidSameSite { .. } => "cookie samesite value invalid",
            Self::CookieMissingSameSite { .. } => "cookie without samesite attribute",
            Self::CookieDomainTooBroad { .. } => "cookie domain too broad",
            Self::CookieDomainWiderThanHost { .. } => "cookie domain wider than response host",
            Self::CookieMissingPath { .. } => "cookie without path attribute",
            Self::CookiePrefixViolation { .. } => "cookie name prefix requirements violated",
            Self::DuplicateHeader(_) => "duplicate header",
            Self::DuplicateConflictingHeader(_) => "duplicate header with conflicting values",
            Self::TooManyHeaders => "too many headers; remainder not examined",
            Self::OversizedHeader => "oversized header value skipped",
        }
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was observed.
    pub kind: FindingKind,
    /// Severity (defaults to [`FindingKind::severity`]).
    pub severity: Severity,
}

impl Finding {
    /// Creates a finding with the kind's default severity.
    #[must_use]
    pub const fn new(kind: FindingKind) -> Self {
        Self {
            severity: kind.severity(),
            kind,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.severity, self.kind.description())
    }
}

/// Fixed-capacity list of findings; overflow is counted in
/// [`Findings::dropped`].
///
/// RAM: `N * size_of::<Option<Finding>>()` (≈ 32 bytes each on 64-bit hosts, estimate: the largest variant holds two `u64`) plus
/// two counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: u32,
}

impl<const N: usize> Findings<N> {
    /// Creates an empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
        }
    }

    /// Appends a finding with default severity; returns `false` when full.
    pub fn push(&mut self, kind: FindingKind) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(Finding::new(kind));
                self.len = self.len.saturating_add(1);
                true
            }
            None => {
                self.dropped = self.dropped.saturating_add(1);
                false
            }
        }
    }

    /// Iterates over stored findings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().take(self.len).filter_map(Option::as_ref)
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing is stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit (saturating).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// `true` if a stored finding has exactly this kind.
    #[must_use]
    pub fn contains(&self, kind: &FindingKind) -> bool {
        self.iter().any(|f| f.kind == *kind)
    }

    /// Highest stored severity.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(|f| f.severity).max()
    }
}

impl<const N: usize> Default for Findings<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity() {
        let mut f = Findings::<2>::new();
        assert!(f.push(FindingKind::HstsMissing));
        assert!(f.push(FindingKind::CspMissing));
        assert!(!f.push(FindingKind::TooManyHeaders));
        assert_eq!(f.len(), 2);
        assert_eq!(f.dropped(), 1);
        assert_eq!(f.max_severity(), Some(Severity::High));
    }

    #[test]
    fn display() {
        let s = std::format!("{}", Finding::new(FindingKind::CspUnsafeEval));
        assert_eq!(s, "Medium: csp allows eval");
    }
}
