//! Caller-supplied evaluation policy.

use crate::protocol::ProtocolVersion;

/// Seconds per day.
const DAY: u64 = 86_400;

/// Explicit policy for [`crate::evaluate_session`] and
/// [`crate::evaluate_certificate`].
///
/// Construct with [`TlsPolicy::recommended`] (also `Default`) and adjust
/// public fields. Defaults are conservative starting points, not a
/// compliance profile; document any change in your deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TlsPolicy {
    /// Minimum acceptable protocol (default TLS 1.2). Versions deprecated by
    /// RFC are always reported as `DeprecatedProtocol` regardless.
    pub min_protocol: ProtocolVersion,
    /// Minimum RSA modulus size in bits (default 2048).
    pub min_rsa_bits: u32,
    /// Minimum EC key / curve size in bits (default 256).
    pub min_ec_bits: u32,
    /// Minimum finite-field DH group size in bits (default 2048).
    pub min_dh_bits: u32,
    /// Allowed clock skew in seconds for validity checks (default 300).
    pub clock_skew_secs: u32,
    /// Maximum leaf validity period in seconds (default 398 days, the
    /// CA/Browser Forum Baseline Requirements limit in force from 2020; the
    /// BR schedule reduces it further — configure to your requirement).
    /// `None` disables the check.
    pub max_leaf_validity_secs: Option<u64>,
    /// Accept self-issued leaf certificates (default `false`).
    pub allow_self_issued_leaf: bool,
    /// Require a subjectAltName on the leaf (default `true`).
    pub require_san: bool,
    /// Fall back to the subject CN for hostname matching when the leaf has
    /// no SAN extension (default `false`; RFC 9525 removes CN-ID).
    pub allow_common_name_fallback: bool,
    /// Report sessions without SNI (default `false`).
    pub require_sni: bool,
    /// Report sessions without ALPN (default `false`).
    pub require_alpn: bool,
    /// Report AES-CBC suites with HMAC-SHA1 (default `true`, Low).
    pub flag_cbc_sha1: bool,
    /// Report suites without forward secrecy (default `true`, Low).
    pub flag_no_forward_secrecy: bool,
    /// Report suites the IANA registry does not mark "Recommended"
    /// (default `false`, Info).
    pub flag_not_recommended: bool,
}

impl TlsPolicy {
    /// The default policy described on each field.
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            min_protocol: ProtocolVersion::Tls12,
            min_rsa_bits: 2048,
            min_ec_bits: 256,
            min_dh_bits: 2048,
            clock_skew_secs: 300,
            max_leaf_validity_secs: Some(398 * DAY),
            allow_self_issued_leaf: false,
            require_san: true,
            allow_common_name_fallback: false,
            require_sni: false,
            require_alpn: false,
            flag_cbc_sha1: true,
            flag_no_forward_secrecy: true,
            flag_not_recommended: false,
        }
    }
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self::recommended()
    }
}
