//! Small byte-slice helpers (ASCII only, never panic).

/// Trims ASCII whitespace (HTTP OWS is a subset) from both ends.
pub(crate) fn trim(s: &[u8]) -> &[u8] {
    s.trim_ascii()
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
