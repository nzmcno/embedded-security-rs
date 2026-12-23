//! `Set-Cookie` attribute parsing (RFC 6265 §5.2, with SameSite and cookie
//! prefixes from draft-ietf-httpbis-rfc6265bis; paraphrased).
//!
//! The cookie *value* is never stored or returned.

use core::fmt;

use crate::bytes::{eq_ci, split_once, trim};

/// Maximum number of attributes examined per cookie; later ones are ignored
/// and [`SetCookie::attributes_truncated`] is set.
pub const MAX_COOKIE_ATTRIBUTES: usize = 32;

/// User agents ignore an attribute with a longer value, even `Secure` and
/// `HttpOnly` (6265bis §5.6).
const MAX_ATTRIBUTE_VALUE_LEN: usize = 1024;

/// `SameSite` attribute value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SameSite {
    /// `Strict`.
    Strict,
    /// `Lax`.
    Lax,
    /// `None`.
    None,
    /// Any other value (user agents treat it as if absent / default).
    Invalid,
}

/// Security-relevant attributes of one `Set-Cookie` field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SetCookie<'a> {
    /// Cookie name (trimmed), empty if the field has only a value. The value
    /// is deliberately not kept.
    pub name: &'a [u8],
    /// `Secure` present.
    pub secure: bool,
    /// `HttpOnly` present.
    pub http_only: bool,
    /// Last `SameSite` attribute, if any.
    pub same_site: Option<SameSite>,
    /// Last non-empty `Domain` value, with one leading `.` removed.
    pub domain: Option<&'a [u8]>,
    /// Last `Path` value that starts with `/` (others fall back to the
    /// default path per RFC 6265 §5.2.4 and are treated as absent).
    pub path: Option<&'a [u8]>,
    /// `Expires` or `Max-Age` present (persistent cookie).
    pub persistent: bool,
    /// More than [`MAX_COOKIE_ATTRIBUTES`] attributes were present.
    pub attributes_truncated: bool,
}

/// Why a `Set-Cookie` value would be ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CookieError {
    /// The name-value pair is empty and has no `=`.
    MissingEquals,
    /// The name-value pair has a `=`, but name and value are empty.
    EmptyName,
}

impl fmt::Display for CookieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingEquals => "set-cookie name-value pair is empty",
            Self::EmptyName => "set-cookie name and value are empty",
        })
    }
}

impl core::error::Error for CookieError {}

/// Parses the attributes of one `Set-Cookie` field value.
///
/// # Errors
///
/// [`CookieError`] when neither a name nor a value is present, so every user
/// agent ignores the field. A value without a name is accepted with an empty
/// [`SetCookie::name`]: RFC 6265 §5.2 ignores such a cookie, but 6265bis §5.6
/// and current browsers store it.
pub fn parse_set_cookie(value: &[u8]) -> Result<SetCookie<'_>, CookieError> {
    let mut parts = value.split(|&b| b == b';');
    let pair = parts.next().unwrap_or(&[]);
    let (before, after) = split_once(pair, b'=');
    let before = trim(before);
    let name: &[u8] = match after {
        Some(v) if before.is_empty() && trim(v).is_empty() => return Err(CookieError::EmptyName),
        Some(_) => before,
        None if before.is_empty() => return Err(CookieError::MissingEquals),
        // Without `=` the whole pair is the value.
        None => &[],
    };

    let mut cookie = SetCookie {
        name,
        secure: false,
        http_only: false,
        same_site: None,
        domain: None,
        path: None,
        persistent: false,
        attributes_truncated: false,
    };

    for (index, attribute) in parts.enumerate() {
        if index >= MAX_COOKIE_ATTRIBUTES {
            cookie.attributes_truncated = true;
            break;
        }
        let (attr_name, attr_value) = split_once(attribute, b'=');
        let attr_name = trim(attr_name);
        let attr_value = trim(attr_value.unwrap_or(&[]));
        if attr_value.len() > MAX_ATTRIBUTE_VALUE_LEN {
            continue;
        }
        if eq_ci(attr_name, b"secure") {
            cookie.secure = true;
        } else if eq_ci(attr_name, b"httponly") {
            cookie.http_only = true;
        } else if eq_ci(attr_name, b"samesite") {
            cookie.same_site = Some(if eq_ci(attr_value, b"strict") {
                SameSite::Strict
            } else if eq_ci(attr_value, b"lax") {
                SameSite::Lax
            } else if eq_ci(attr_value, b"none") {
                SameSite::None
            } else {
                SameSite::Invalid
            });
        } else if eq_ci(attr_name, b"domain") {
            let d = attr_value.strip_prefix(b".").unwrap_or(attr_value);
            if !d.is_empty() {
                cookie.domain = Some(d);
            }
        } else if eq_ci(attr_name, b"path") {
            cookie.path = if attr_value.first() == Some(&b'/') {
                Some(attr_value)
            } else {
                None
            };
        } else if eq_ci(attr_name, b"expires") || eq_ci(attr_name, b"max-age") {
            cookie.persistent = true;
        }
    }
    Ok(cookie)
}

/// Number of non-empty dot-separated labels in a domain.
pub(crate) fn label_count(domain: &[u8]) -> usize {
    domain
        .split(|&b| b == b'.')
        .filter(|label| !label.is_empty())
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_cookie() {
        let c = parse_set_cookie(
            b"sid=synthetic; Path=/; Domain=.example.test; Secure; HttpOnly; SameSite=Lax; Max-Age=60",
        )
        .unwrap();
        assert_eq!(c.name, b"sid");
        assert!(c.secure && c.http_only && c.persistent);
        assert_eq!(c.same_site, Some(SameSite::Lax));
        assert_eq!(c.domain, Some(&b"example.test"[..]));
        assert_eq!(c.path, Some(&b"/"[..]));
        assert!(!c.attributes_truncated);
    }

    #[test]
    fn minimal_and_case_insensitive() {
        let c = parse_set_cookie(b"a=").unwrap();
        assert!(!c.secure && c.same_site.is_none() && c.path.is_none());
        let c = parse_set_cookie(b"a=b;SECURE;httponly;samesite=NONE").unwrap();
        assert!(c.secure && c.http_only);
        assert_eq!(c.same_site, Some(SameSite::None));
    }

    #[test]
    fn last_attribute_wins_and_invalid_values() {
        let c = parse_set_cookie(b"a=b; SameSite=Strict; SameSite=bogus").unwrap();
        assert_eq!(c.same_site, Some(SameSite::Invalid));
        let c = parse_set_cookie(b"a=b; Path=/x; Path=relative").unwrap();
        assert_eq!(c.path, None);
        let c = parse_set_cookie(b"a=b; Domain=").unwrap();
        assert_eq!(c.domain, None);
    }

    #[test]
    fn value_with_equals_is_fine() {
        let c = parse_set_cookie(b"tok=a=b=c; Secure").unwrap();
        assert_eq!(c.name, b"tok");
        assert!(c.secure);
    }

    #[test]
    fn errors() {
        assert_eq!(parse_set_cookie(b""), Err(CookieError::MissingEquals));
        assert_eq!(parse_set_cookie(b" ; Secure"), Err(CookieError::MissingEquals));
        assert_eq!(parse_set_cookie(b" = ; Secure"), Err(CookieError::EmptyName));
    }

    #[test]
    fn value_without_name_is_a_cookie() {
        for value in [&b"synthetic; HttpOnly"[..], b" =synthetic; HttpOnly"] {
            let c = parse_set_cookie(value).unwrap();
            assert!(c.name.is_empty());
            assert!(c.http_only && !c.secure);
        }
    }

    #[test]
    fn attribute_with_long_value_is_ignored() {
        for (len, secure) in [(MAX_ATTRIBUTE_VALUE_LEN, true), (MAX_ATTRIBUTE_VALUE_LEN + 1, false)] {
            let mut v = std::vec::Vec::from(&b"a=b; Path=/; Secure="[..]);
            v.resize(v.len() + len, b'x');
            let c = parse_set_cookie(&v).unwrap();
            assert_eq!(c.secure, secure);
            assert_eq!(c.path, Some(&b"/"[..]));
        }
    }

    #[test]
    fn attribute_limit() {
        let mut v = std::vec::Vec::from(&b"a=b"[..]);
        for _ in 0..=MAX_COOKIE_ATTRIBUTES {
            v.extend_from_slice(b"; x");
        }
        v.extend_from_slice(b"; Secure");
        let c = parse_set_cookie(&v).unwrap();
        assert!(c.attributes_truncated);
        assert!(!c.secure, "attributes after the limit are ignored");
    }

    #[test]
    fn labels() {
        assert_eq!(label_count(b"example.test"), 2);
        assert_eq!(label_count(b"test"), 1);
        assert_eq!(label_count(b"a..b."), 2);
        assert_eq!(label_count(b""), 0);
    }
}
