//! `embedded-sec-http-policy`: analyse HTTP response security headers and
//! `Set-Cookie` attributes against an explicit policy, producing typed
//! findings. For authorized, defensive assessment of responses the operator
//! may inspect (for example an embedded device's own web UI). It sends no
//! requests and never stores cookie values.
//!
//! Checks: `Strict-Transport-Security` (RFC 6797), `Content-Security-Policy`
//! (bounded tokenizer, not a full CSP parser), `X-Content-Type-Options`,
//! `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy: unsafe-url`,
//! `Server` / `X-Powered-By` version disclosure, CORS `*` with credentials,
//! `Set-Cookie` attributes and `__Host-` / `__Secure-` prefixes, and
//! duplicate single-valued headers.
//!
//! Input is either `(name, value)` byte pairs ([`evaluate_headers`]) or, with
//! the `httparse` feature, a raw response head (`evaluate_response_bytes`).
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod analyze;
mod bytes;
mod cookie;
mod csp;
mod error;
mod finding;
mod header;
mod hsts;
mod policy;
#[cfg(feature = "httparse")]
mod raw;

pub use analyze::{evaluate_headers, HeaderSummary, MAX_HEADERS, MAX_VALUE_LEN};
pub use cookie::{parse_set_cookie, CookieError, SameSite, SetCookie, MAX_COOKIE_ATTRIBUTES};
pub use csp::{
    assess_policy, CspSummary, PolicyAssessment, MAX_CSP_DIRECTIVES, MAX_CSP_POLICIES,
    MAX_CSP_SOURCES,
};
pub use error::Error;
pub use finding::{Finding, FindingKind, Findings, Severity};
pub use header::HeaderId;
pub use hsts::{parse_hsts, Hsts, HstsError, MAX_HSTS_DIRECTIVES};
pub use policy::{HttpPolicy, ResponseContext};
#[cfg(feature = "httparse")]
pub use raw::{evaluate_response_bytes, ResponseSummary, MAX_RAW_HEADERS};
