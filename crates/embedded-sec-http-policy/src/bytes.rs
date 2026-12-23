//! Small byte-slice helpers (ASCII only, never panic).

const fn is_http_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Trims HTTP whitespace (WHATWG Fetch: space, tab, LF, CR) from both ends.
/// A form feed stays: browsers do not remove it from a header value.
pub(crate) fn trim(s: &[u8]) -> &[u8] {
    let mut s = trim_end(s);
    while let [first, rest @ ..] = s {
        if !is_http_whitespace(*first) {
            break;
        }
        s = rest;
    }
    s
}

/// [`trim`] for the end only.
pub(crate) fn trim_end(s: &[u8]) -> &[u8] {
    let mut s = s;
    while let [rest @ .., last] = s {
        if !is_http_whitespace(*last) {
            break;
        }
        s = rest;
    }
    s
}

/// `true` for a `token` (RFC 9110 §5.6.2; same characters as RFC 2616 §2.2).
pub(crate) fn is_token(s: &[u8]) -> bool {
    !s.is_empty()
        && s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `true` for a complete quoted-string without `"` or `\` inside.
pub(crate) fn is_plain_quoted_string(s: &[u8]) -> bool {
    match s {
        [b'"', inner @ .., b'"'] => !inner.iter().any(|&b| b == b'"' || b == b'\\'),
        _ => false,
    }
}

/// ASCII case-insensitive equality.
pub(crate) fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// ASCII case-insensitive prefix test.
pub(crate) fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Splits at the first `sep`, returning `(before, Some(after))`, or
/// `(s, None)` when `sep` is absent.
pub(crate) fn split_once(s: &[u8], sep: u8) -> (&[u8], Option<&[u8]>) {
    match s.iter().position(|&b| b == sep) {
        Some(i) => {
            let before = s.get(..i).unwrap_or(&[]);
            let after = s.get(i.saturating_add(1)..).unwrap_or(&[]);
            (before, Some(after))
        }
        None => (s, None),
    }
}

/// Removes one pair of surrounding double quotes, if present.
pub(crate) fn unquote(s: &[u8]) -> &[u8] {
    match s {
        [b'"', inner @ .., b'"'] => inner,
        _ => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(trim(b"  a b\t"), b"a b");
        assert_eq!(trim(b""), b"");
        assert_eq!(trim(b" \t\r\n"), b"");
        assert_eq!(trim(b" x\x0c "), b"x\x0c");
        assert_eq!(trim_end(b" x \r"), b" x");
        assert!(is_token(b"max-age") && !is_token(b"") && !is_token(b"a b") && !is_token(b"\"a\""));
        assert!(is_plain_quoted_string(b"\"\"") && is_plain_quoted_string(b"\"a b\""));
        assert!(!is_plain_quoted_string(b"\"") && !is_plain_quoted_string(b"\"a\"b\"") && !is_plain_quoted_string(b"a"));
        assert!(eq_ci(b"NoSniff", b"nosniff"));
        assert!(starts_with_ci(b"__HOST-x", b"__host-"));
        assert!(!starts_with_ci(b"__ho", b"__host-"));
        assert_eq!(split_once(b"a=b=c", b'='), (&b"a"[..], Some(&b"b=c"[..])));
        assert_eq!(split_once(b"abc", b'='), (&b"abc"[..], None));
        assert_eq!(split_once(b"=", b'='), (&b""[..], Some(&b""[..])));
        assert_eq!(unquote(b"\"123\""), b"123");
        assert_eq!(unquote(b"\""), b"\"");
        assert_eq!(unquote(b"\"\""), b"");
    }
}
