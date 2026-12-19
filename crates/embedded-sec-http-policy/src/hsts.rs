//! `Strict-Transport-Security` parsing (RFC 6797 §6.1, paraphrased).
//!
//! Directives are separated by `;`; each is `name [= value]`, names are
//! case-insensitive, values are a token or a quoted-string. `max-age`
//! (delta-seconds) is required; `includeSubDomains` is optional; every
//! directive may appear at most once; unknown directives are ignored.
//! Simplification: a `;` inside a quoted-string is not supported (no
//! defined directive needs one).

use core::fmt;

use crate::bytes::{eq_ci, split_once, trim, unquote};

/// Maximum number of directives examined.
pub const MAX_HSTS_DIRECTIVES: usize = 16;

/// A parsed HSTS policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Hsts {
    /// `max-age` in seconds (saturates at `u64::MAX`).
    pub max_age: u64,
    /// `includeSubDomains` present.
    pub include_subdomains: bool,
    /// `preload` present (not defined by RFC 6797; informational).
    pub preload: bool,
}

/// Why an HSTS header value is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HstsError {
    /// No `max-age` directive.
    MissingMaxAge,
    /// `max-age` value is empty or not all decimal digits.
    InvalidMaxAge,
    /// A recognised directive appears more than once.
    DuplicateDirective,
    /// More than [`MAX_HSTS_DIRECTIVES`] directives.
    TooManyDirectives,
}

impl fmt::Display for HstsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingMaxAge => "hsts max-age directive missing",
            Self::InvalidMaxAge => "hsts max-age value invalid",
            Self::DuplicateDirective => "hsts directive repeated",
            Self::TooManyDirectives => "too many hsts directives",
        })
    }
}

impl core::error::Error for HstsError {}

fn parse_delta_seconds(value: &[u8]) -> Result<u64, HstsError> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(HstsError::InvalidMaxAge);
    }
    let mut n: u64 = 0;
    for &d in value {
        n = n.saturating_mul(10).saturating_add(u64::from(d - b'0'));
    }
    Ok(n)
}

/// Parses one `Strict-Transport-Security` field value.
///
/// # Errors
///
/// Returns [`HstsError`] when the value would be ignored by a user agent
/// following RFC 6797.
pub fn parse_hsts(value: &[u8]) -> Result<Hsts, HstsError> {
    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;
    let mut preload = false;
    for (index, directive) in value.split(|&b| b == b';').enumerate() {
        if index >= MAX_HSTS_DIRECTIVES {
            return Err(HstsError::TooManyDirectives);
        }
        let directive = trim(directive);
        if directive.is_empty() {
            continue;
        }
        let (name, raw_value) = split_once(directive, b'=');
        let name = trim(name);
        if eq_ci(name, b"max-age") {
            if max_age.is_some() {
                return Err(HstsError::DuplicateDirective);
            }
            let v = raw_value.map(|v| unquote(trim(v))).unwrap_or(&[]);
            max_age = Some(parse_delta_seconds(v)?);
        } else if eq_ci(name, b"includesubdomains") {
            if include_subdomains {
                return Err(HstsError::DuplicateDirective);
            }
            include_subdomains = true;
        } else if eq_ci(name, b"preload") {
            if preload {
                return Err(HstsError::DuplicateDirective);
            }
            preload = true;
        }
    }
    let max_age = max_age.ok_or(HstsError::MissingMaxAge)?;
    Ok(Hsts {
        max_age,
        include_subdomains,
        preload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typical_values() {
        let h = parse_hsts(b"max-age=31536000; includeSubDomains").unwrap();
        assert_eq!(h.max_age, 31_536_000);
        assert!(h.include_subdomains);
        assert!(!h.preload);
        let h = parse_hsts(b"MAX-AGE=\"300\";preload").unwrap();
        assert_eq!(h.max_age, 300);
        assert!(h.preload);
        assert_eq!(parse_hsts(b"max-age=0").unwrap().max_age, 0);
        assert_eq!(parse_hsts(b" ; max-age=1 ; ; foo=bar").unwrap().max_age, 1);
    }

    #[test]
    fn saturates_huge_values() {
        assert_eq!(parse_hsts(b"max-age=99999999999999999999999").unwrap().max_age, u64::MAX);
    }

    #[test]
    fn invalid_values() {
        assert_eq!(parse_hsts(b""), Err(HstsError::MissingMaxAge));
        assert_eq!(parse_hsts(b"includeSubDomains"), Err(HstsError::MissingMaxAge));
        assert_eq!(parse_hsts(b"max-age"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age="), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age=-1"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age=1 0"), Err(HstsError::InvalidMaxAge));
        assert_eq!(parse_hsts(b"max-age=1; max-age=2"), Err(HstsError::DuplicateDirective));
        assert_eq!(
            parse_hsts(b"max-age=1; includeSubDomains; includesubdomains"),
            Err(HstsError::DuplicateDirective)
        );
        let many = b"max-age=1;a;a;a;a;a;a;a;a;a;a;a;a;a;a;a;a";
        assert_eq!(parse_hsts(many), Err(HstsError::TooManyDirectives));
    }
}
