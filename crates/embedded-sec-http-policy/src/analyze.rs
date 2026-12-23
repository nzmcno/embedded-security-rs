//! Single-pass header analysis.

use crate::bytes::{eq_ci, starts_with_ci, trim};
use crate::cookie::{label_count, parse_set_cookie, SameSite};
use crate::csp::CspSummary;
use crate::finding::{FindingKind, Findings};
use crate::header::HeaderId;
use crate::hsts::{parse_hsts, Hsts};
use crate::policy::{HttpPolicy, ResponseContext};

/// Maximum number of header fields examined per response.
pub const MAX_HEADERS: usize = 128;
/// Header values longer than this are skipped (with an `OversizedHeader`
/// finding).
pub const MAX_VALUE_LEN: usize = 8192;

/// Tracks a single-valued header: first value, count, conflicts.
#[derive(Debug, Clone, Copy, Default)]
struct Slot<'a> {
    first: Option<&'a [u8]>,
    count: u16,
    conflicting: bool,
}

impl<'a> Slot<'a> {
    fn record(&mut self, value: &'a [u8]) {
        let value = trim(value);
        match self.first {
            None => self.first = Some(value),
            Some(first) => {
                if !eq_ci(first, value) {
                    self.conflicting = true;
                }
            }
        }
        self.count = self.count.saturating_add(1);
    }

    fn report_duplicates<const N: usize>(&self, id: HeaderId, out: &mut Findings<N>) {
        if self.count > 1 {
            out.push(if self.conflicting {
                FindingKind::DuplicateConflictingHeader(id)
            } else {
                FindingKind::DuplicateHeader(id)
            });
        }
    }
}

/// Summary of what was seen (no header values are retained).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HeaderSummary {
    /// Header fields examined (≤ [`MAX_HEADERS`]).
    pub headers_examined: u16,
    /// `Set-Cookie` fields seen.
    pub cookies: u16,
    /// Parsed HSTS policy (first header, HTTPS only), if valid.
    pub hsts: Option<Hsts>,
    /// Combined enforced CSP assessment.
    pub csp: CspSummary,
}

/// Referrer-Policy token: `Some(true)` for `unsafe-url`, `Some(false)` for
/// any other defined policy, `None` for unknown tokens (ignored, W3C
/// Referrer Policy §8.1: the last recognised token wins).
fn referrer_token(token: &[u8]) -> Option<bool> {
    const SAFE: [&[u8]; 7] = [
        b"no-referrer",
        b"no-referrer-when-downgrade",
        b"same-origin",
        b"origin",
        b"strict-origin",
        b"origin-when-cross-origin",
        b"strict-origin-when-cross-origin",
    ];
    if eq_ci(token, b"unsafe-url") {
        Some(true)
    } else if SAFE.iter().any(|known| eq_ci(known, token)) {
        Some(false)
    } else {
        None
    }
}

fn has_digit(value: &[u8]) -> bool {
    value.iter().any(u8::is_ascii_digit)
}

/// Analyses one response's header fields and appends findings to `out`.
///
/// `headers` yields `(name, value)` pairs in wire order. Names are compared
/// ASCII case-insensitively. At most [`MAX_HEADERS`] fields are examined.
/// Never fails and never panics.
///
/// ```rust,ignore
/// let pairs: [(&[u8], &[u8]); 2] = [
///     (b"Strict-Transport-Security", b"max-age=31536000"),
///     (b"Set-Cookie", b"sid=synthetic; Secure; HttpOnly; Path=/"),
/// ];
/// let mut out = Findings::<16>::new();
/// evaluate_headers(pairs.iter().copied(), &ResponseContext::new(true, None), &HttpPolicy::recommended(), &mut out);
/// ```
pub fn evaluate_headers<'a, I, const N: usize>(
    headers: I,
    ctx: &ResponseContext<'_>,
    policy: &HttpPolicy,
    out: &mut Findings<N>,
) -> HeaderSummary
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut hsts = Slot::default();
    let mut xcto = Slot::default();
    let mut xfo = Slot::default();
    let mut acao = Slot::default();
    let mut acac = Slot::default();
    let mut csp = CspSummary::new();
    let mut csp_report_only = false;
    let mut referrer_unsafe: Option<bool> = None;
    let mut server_disclosed = false;
    let mut powered_disclosed = false;
    let mut oversized_reported = false;
    let mut cookies: u16 = 0;
    let mut examined: usize = 0;

    for (name, value) in headers {
        if examined >= MAX_HEADERS {
            out.push(FindingKind::TooManyHeaders);
            break;
        }
        examined = examined.saturating_add(1);
        let Some(id) = HeaderId::from_name(name) else {
            continue;
        };
        if value.len() > MAX_VALUE_LEN {
            if !oversized_reported {
                out.push(FindingKind::OversizedHeader);
                oversized_reported = true;
            }
            continue;
        }
        match id {
            HeaderId::StrictTransportSecurity => hsts.record(value),
            HeaderId::XContentTypeOptions => xcto.record(value),
            HeaderId::XFrameOptions => xfo.record(value),
            HeaderId::AccessControlAllowOrigin => acao.record(value),
            HeaderId::AccessControlAllowCredentials => acac.record(value),
            HeaderId::ContentSecurityPolicy => csp.add_header_value(value),
            HeaderId::ContentSecurityPolicyReportOnly => csp_report_only = true,
            HeaderId::ReferrerPolicy => {
                for token in value.split(|&b| b == b',') {
                    if let Some(is_unsafe) = referrer_token(trim(token)) {
                        referrer_unsafe = Some(is_unsafe);
                    }
                }
            }
            HeaderId::Server => {
                if policy.flag_version_disclosure && !server_disclosed && has_digit(value) {
                    out.push(FindingKind::VersionDisclosure(HeaderId::Server));
                    server_disclosed = true;
                }
            }
            HeaderId::XPoweredBy => {
                if policy.flag_version_disclosure && !powered_disclosed && has_digit(value) {
                    out.push(FindingKind::VersionDisclosure(HeaderId::XPoweredBy));
                    powered_disclosed = true;
                }
            }
            HeaderId::SetCookie => {
                evaluate_cookie(cookies, value, ctx, policy, out);
                cookies = cookies.saturating_add(1);
            }
        }
    }

    // HSTS (RFC 6797 §8.1: only the first header is processed; ignored over HTTP).
    let mut parsed_hsts = None;
    match hsts.first {
        Some(v) if ctx.https => match parse_hsts(v) {
            Ok(h) => {
                parsed_hsts = Some(h);
                if h.max_age < policy.min_hsts_max_age {
                    out.push(FindingKind::HstsMaxAgeTooShort {
                        max_age: h.max_age,
                        min: policy.min_hsts_max_age,
                    });
                }
                if policy.require_hsts_include_subdomains && !h.include_subdomains {
                    out.push(FindingKind::HstsMissingIncludeSubDomains);
                }
            }
            Err(_) => {
                out.push(FindingKind::HstsInvalid);
            }
        },
        Some(_) => {
            out.push(FindingKind::HstsOverHttp);
        }
        None => {
            if ctx.https && policy.require_hsts {
                out.push(FindingKind::HstsMissing);
            }
        }
    }

    // CSP.
    if csp.policies == 0 {
        if policy.require_csp {
            out.push(if csp_report_only {
                FindingKind::CspReportOnlyOnly
            } else {
                FindingKind::CspMissing
            });
        }
    } else {
        if !csp.restricts_scripts {
            out.push(FindingKind::CspNoScriptRestriction);
        } else {
            if csp.allows_inline || csp.allows_inline_handlers {
                out.push(FindingKind::CspUnsafeInline);
            }
            if csp.allows_eval {
                out.push(FindingKind::CspUnsafeEval);
            }
            if csp.allows_broad_sources {
                out.push(FindingKind::CspWildcardScriptSource);
            }
        }
        if csp.truncated {
            out.push(FindingKind::CspTooComplex);
        }
    }

    // X-Content-Type-Options.
    match xcto.first {
        None => {
            if policy.require_nosniff {
                out.push(FindingKind::XContentTypeOptionsMissing);
            }
        }
        Some(v) => {
            if !eq_ci(v, b"nosniff") {
                out.push(FindingKind::XContentTypeOptionsInvalid);
            }
        }
    }

    // Clickjacking: X-Frame-Options or CSP frame-ancestors. Browsers ignore
    // X-Frame-Options if an enforced policy has frame-ancestors (CSP3 §6.4.2.2).
    let xfo_valid = match xfo.first {
        None => false,
        Some(v) => {
            let ok = eq_ci(v, b"deny") || eq_ci(v, b"sameorigin");
            if !ok {
                out.push(FindingKind::XFrameOptionsInvalid);
            }
            ok
        }
    };
    let framing_restricted = if csp.has_frame_ancestors {
        csp.restricts_framing
    } else {
        xfo_valid
    };
    if policy.require_clickjacking_protection && !framing_restricted {
        out.push(FindingKind::ClickjackingProtectionMissing);
    }

    if referrer_unsafe == Some(true) {
        out.push(FindingKind::ReferrerPolicyUnsafeUrl);
    }

    // CORS (WHATWG Fetch: credentials are never honoured with `*`; the
    // combination signals a misconfiguration). `true` is case-sensitive.
    if let Some(origin) = acao.first {
        if origin == b"*" && acac.first.is_some_and(|v| v == b"true") {
            out.push(FindingKind::CorsWildcardWithCredentials);
        }
        if eq_ci(origin, b"null") {
            out.push(FindingKind::CorsNullOrigin);
        }
    }

    hsts.report_duplicates(HeaderId::StrictTransportSecurity, out);
    xcto.report_duplicates(HeaderId::XContentTypeOptions, out);
    xfo.report_duplicates(HeaderId::XFrameOptions, out);
    acao.report_duplicates(HeaderId::AccessControlAllowOrigin, out);
    acac.report_duplicates(HeaderId::AccessControlAllowCredentials, out);

    HeaderSummary {
        headers_examined: u16::try_from(examined).unwrap_or(u16::MAX),
        cookies,
        hsts: parsed_hsts,
        csp,
    }
}

/// Appends findings for one `Set-Cookie` value (ordinal `index`).
fn evaluate_cookie<const N: usize>(
    index: u16,
    value: &[u8],
    ctx: &ResponseContext<'_>,
    policy: &HttpPolicy,
    out: &mut Findings<N>,
) {
    let cookie = index;
    let Ok(c) = parse_set_cookie(value) else {
        out.push(FindingKind::CookieMalformed { cookie });
        return;
    };
    if c.name.is_empty() {
        // Browsers store it, so its attributes are judged below as well.
        out.push(FindingKind::CookieMalformed { cookie });
    }
    if c.attributes_truncated {
        out.push(FindingKind::CookieTooComplex { cookie });
    }

    if ctx.https && policy.require_cookie_secure && !c.secure {
        out.push(FindingKind::CookieMissingSecure { cookie });
    }
    if policy.require_cookie_httponly && !c.http_only {
        out.push(FindingKind::CookieMissingHttpOnly { cookie });
    }
    match c.same_site {
        Some(SameSite::None) if !c.secure => {
            out.push(FindingKind::CookieSameSiteNoneWithoutSecure { cookie });
        }
        Some(SameSite::Invalid) => {
            out.push(FindingKind::CookieInvalidSameSite { cookie });
        }
        None if policy.require_cookie_samesite => {
            out.push(FindingKind::CookieMissingSameSite { cookie });
        }
        _ => {}
    }
    if let Some(domain) = c.domain {
        if label_count(domain) < 2 {
            out.push(FindingKind::CookieDomainTooBroad { cookie });
        } else if let Some(host) = ctx.host {
            let host = host.strip_suffix(b".").unwrap_or(host);
            let domain = domain.strip_suffix(b".").unwrap_or(domain);
            if !eq_ci(domain, host) {
                out.push(FindingKind::CookieDomainWiderThanHost { cookie });
            }
        }
    }
    if policy.flag_cookie_missing_path && c.path.is_none() {
        out.push(FindingKind::CookieMissingPath { cookie });
    }

    // Cookie prefixes (draft-ietf-httpbis-rfc6265bis §4.1.3): matched
    // case-insensitively here (stricter than older drafts).
    let violation = if starts_with_ci(c.name, b"__Host-") {
        let root_path = matches!(c.path, Some(p) if p == b"/");
        !c.secure || !ctx.https || c.domain.is_some() || !root_path
    } else if starts_with_ci(c.name, b"__Secure-") {
        !c.secure || !ctx.https
    } else {
        false
    };
    if violation {
        out.push(FindingKind::CookiePrefixViolation { cookie });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn referrer_tokens() {
        assert_eq!(referrer_token(b"unsafe-url"), Some(true));
        assert_eq!(referrer_token(b"No-Referrer"), Some(false));
        assert_eq!(referrer_token(b"bogus"), None);
        assert_eq!(referrer_token(b""), None);
    }

    #[test]
    fn slot_conflicts() {
        let mut s = Slot::default();
        s.record(b" DENY ");
        s.record(b"deny");
        assert!(!s.conflicting);
        s.record(b"SAMEORIGIN");
        assert!(s.conflicting);
        assert_eq!(s.count, 3);
    }
}
