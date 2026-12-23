//! Package URL syntax (ECMA-427 clause 5 and Annex C).

use core::fmt;

/// The part of a purl that is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PurlError {
    /// The purl does not start with `pkg:`.
    Scheme,
    /// The type is missing or is not a lower-case identifier.
    Type,
    /// A namespace segment is empty or wrongly encoded.
    Namespace,
    /// The name is missing or wrongly encoded.
    Name,
    /// The version is empty or wrongly encoded.
    Version,
    /// A qualifier is not `key=value`, or its key or value is not valid.
    Qualifier,
    /// Two qualifiers have the same key.
    DuplicateQualifier,
    /// A subpath segment is empty, `.`, `..` or wrongly encoded.
    Subpath,
}

impl fmt::Display for PurlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "purl does not start with pkg:",
            Self::Type => "invalid purl type",
            Self::Namespace => "invalid purl namespace",
            Self::Name => "invalid purl name",
            Self::Version => "invalid purl version",
            Self::Qualifier => "invalid purl qualifier",
            Self::DuplicateQualifier => "duplicate purl qualifier",
            Self::Subpath => "invalid purl subpath",
        })
    }
}

impl core::error::Error for PurlError {}

/// Checks that `purl` follows the ECMA-427 grammar for a valid purl.
///
/// The check is strict: it accepts the canonical form only. For example a `+`
/// in a version must be written `%2B`, a `:` must not be percent-encoded, and
/// `pkg://` is refused. Rules of individual purl types, such as "cargo has no
/// namespace", are not checked.
///
/// ```rust
/// use embedded_sec_sbom_export::{check_purl, PurlError};
///
/// assert_eq!(check_purl("pkg:cargo/heapless@0.8.0"), Ok(()));
/// assert_eq!(check_purl("pkg:cargo/heapless@"), Err(PurlError::Version));
/// ```
///
/// # Errors
///
/// The first invalid part.
pub fn check_purl(purl: &str) -> Result<(), PurlError> {
    let rest = purl.strip_prefix("pkg:").ok_or(PurlError::Scheme)?;
    // A separator inside a component must be percent-encoded, so the first
    // occurrence of each one is the separator.
    let (rest, subpath) = split_optional(rest, '#');
    let (rest, qualifiers) = split_optional(rest, '?');
    let (path, version) = split_optional(rest, '@');
    let (kind, path) = split_optional(path, '/');

    if !is_key(kind, false) {
        return Err(PurlError::Type);
    }
    let path = path.ok_or(PurlError::Name)?;
    let (namespace, name) = match path.rsplit_once('/') {
        Some((namespace, name)) => (Some(namespace), name),
        None => (None, path),
    };
    if namespace.is_some_and(|n| !n.split('/').all(|segment| is_encoded(segment, false))) {
        return Err(PurlError::Namespace);
    }
    if !is_encoded(name, true) {
        return Err(PurlError::Name);
    }
    if version.is_some_and(|v| !is_encoded(v, true)) {
        return Err(PurlError::Version);
    }
    if let Some(qualifiers) = qualifiers {
        check_qualifiers(qualifiers)?;
    }
    if subpath.is_some_and(|s| {
        !s.split('/')
            .all(|segment| segment != "." && segment != ".." && is_encoded(segment, false))
    }) {
        return Err(PurlError::Subpath);
    }
    Ok(())
}

fn split_optional(text: &str, separator: char) -> (&str, Option<&str>) {
    match text.split_once(separator) {
        Some((before, after)) => (before, Some(after)),
        None => (text, None),
    }
}

fn check_qualifiers(qualifiers: &str) -> Result<(), PurlError> {
    for (index, qualifier) in qualifiers.split('&').enumerate() {
        let (key, value) = qualifier.split_once('=').ok_or(PurlError::Qualifier)?;
        if !is_key(key, true) || !is_encoded(value, true) {
            return Err(PurlError::Qualifier);
        }
        let duplicate = qualifiers
            .split('&')
            .take(index)
            .any(|earlier| earlier.split_once('=').is_some_and(|(k, _)| k == key));
        if duplicate {
            return Err(PurlError::DuplicateQualifier);
        }
    }
    Ok(())
}

/// A type or qualifier key: a lower-case letter, then lower-case letters,
/// digits, `.`, `-` and, for keys, `_`.
fn is_key(text: &str, allow_underscore: bool) -> bool {
    text.starts_with(|c: char| c.is_ascii_lowercase())
        && text.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-')
                || (allow_underscore && b == b'_')
        })
}

/// Characters that must appear as they are, never percent-encoded.
fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b':')
}

/// A non-empty component that is encoded exactly as clause 5.4 requires and
/// decodes to UTF-8.
fn is_encoded(component: &str, allow_slash: bool) -> bool {
    if component.is_empty() {
        return false;
    }
    let mut rest = component.as_bytes();
    while !rest.is_empty() {
        let Some((octet, encoded, tail)) = next_octet(rest) else {
            return false;
        };
        rest = tail;
        if !encoded {
            if !is_unreserved(octet) {
                return false;
            }
            continue;
        }
        let length = match octet {
            0x00..=0x7f => {
                if is_unreserved(octet) || (octet == b'/' && !allow_slash) {
                    return false;
                }
                continue;
            }
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return false,
        };
        // The rest of a multi-byte character must follow, also encoded.
        let mut character = [octet, 0, 0, 0];
        for slot in character.iter_mut().take(length).skip(1) {
            let Some((octet, true, tail)) = next_octet(rest) else {
                return false;
            };
            *slot = octet;
            rest = tail;
        }
        let valid = character
            .get(..length)
            .is_some_and(|bytes| core::str::from_utf8(bytes).is_ok());
        if !valid {
            return false;
        }
    }
    true
}

/// Splits off one octet and tells whether it was percent-encoded. `None` at
/// the end of the input and for `%` with invalid hex digits. A `%` with fewer
/// than two characters after it is returned as a plain octet.
fn next_octet(bytes: &[u8]) -> Option<(u8, bool, &[u8])> {
    match bytes {
        [b'%', high, low, tail @ ..] => {
            let octet = (hex_value(*high)? << 4) | hex_value(*low)?;
            Some((octet, true, tail))
        }
        [octet, tail @ ..] => Some((*octet, false, tail)),
        [] => None,
    }
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_purls() {
        for purl in [
            // Examples in ECMA-427 clause 5 and the cargo type definition.
            "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
            "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?packaging=sources",
            "pkg:npm/foobar@12.3.1",
            "pkg:cargo/rand@0.7.2",
            // Synthetic.
            "pkg:generic/a",
            "pkg:generic/a/b/c",
            "pkg:generic/a#src/..x/.y",
            "pkg:generic/a@1.0%2Bbuild",
            "pkg:generic/a@sha256:00ff",
            "pkg:generic/a%2Fb",
            "pkg:generic/%C3%A9%e6%b0%b4%F0%9F%A6%80",
            "pkg:npm/%40scope/name",
            "pkg:generic/a?download_url=https:%2F%2Fexample.com%2Fa",
        ] {
            assert_eq!(check_purl(purl), Ok(()), "{purl}");
        }
    }

    #[test]
    fn invalid_purls() {
        for (purl, error) in [
            ("", PurlError::Scheme),
            ("cargo/a", PurlError::Scheme),
            ("PKG:cargo/a", PurlError::Scheme),
            ("pkg%3Acargo/a", PurlError::Scheme),
            ("pkg:", PurlError::Type),
            ("pkg:/a", PurlError::Type),
            ("pkg://cargo/a", PurlError::Type),
            ("pkg:Cargo/a", PurlError::Type),
            ("pkg:3cargo/a", PurlError::Type),
            ("pkg:car_go/a", PurlError::Type),
            ("pkg:cargo", PurlError::Name),
            ("pkg:cargo/", PurlError::Name),
            ("pkg:cargo/@1.0", PurlError::Name),
            ("pkg:cargo/a b", PurlError::Name),
            ("pkg:cargo/a\nPackageName: b", PurlError::Name),
            ("pkg:cargo/caf\u{e9}", PurlError::Name),
            ("pkg:cargo/a/", PurlError::Name),
            ("pkg:generic//a", PurlError::Namespace),
            ("pkg:generic/a%2Fb/c", PurlError::Namespace),
            ("pkg:cargo/a@", PurlError::Version),
            ("pkg:cargo/a@1+b", PurlError::Version),
            ("pkg:cargo/a@1@2", PurlError::Version),
            ("pkg:cargo/a?", PurlError::Qualifier),
            ("pkg:cargo/a?x", PurlError::Qualifier),
            ("pkg:cargo/a?x=", PurlError::Qualifier),
            ("pkg:cargo/a?X=1", PurlError::Qualifier),
            ("pkg:cargo/a?in%20x=1", PurlError::Qualifier),
            ("pkg:cargo/a?x=1&&y=2", PurlError::Qualifier),
            ("pkg:cargo/a?u=https://x", PurlError::Qualifier),
            ("pkg:cargo/a?x=1&y=2&x=3", PurlError::DuplicateQualifier),
            ("pkg:cargo/a#", PurlError::Subpath),
            ("pkg:cargo/a#b/../c", PurlError::Subpath),
            ("pkg:cargo/a#./b", PurlError::Subpath),
            ("pkg:cargo/a#b//c", PurlError::Subpath),
            ("pkg:cargo/a#b%2Fc", PurlError::Subpath),
        ] {
            assert_eq!(check_purl(purl), Err(error), "{purl:?}");
        }
    }

    #[test]
    fn percent_encoding_must_be_needed_complete_and_utf8() {
        for name in [
            "%", "%4", "%zz", "a%", // incomplete or not hex
            "%41", "%3A", "%2E", "%7E", // must not be encoded
            "%80", "%C3", "%C3a", "%C3%28", "%C0%AF", "%ED%A0%80", "%F5%80%80%80",
            "%E6%B0", // not UTF-8
        ] {
            let purl = std::format!("pkg:generic/{name}");
            assert_eq!(check_purl(&purl), Err(PurlError::Name), "{purl}");
        }
    }
}
