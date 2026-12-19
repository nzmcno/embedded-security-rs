use crate::cursor::strip_line_ending;
use crate::ParseError;

/// Resource limits and RFC 5424 conformance options applied by every parser.
///
/// Construct with [`Limits::DEFAULT`] (or [`Limits::new`]) and adjust fields as
/// needed; the struct is `#[non_exhaustive]` so new limits can be added.
///
/// The two RFC 5424 options default to: reject VERSION values other than `1`
/// ([`Limits::allow_unknown_rfc5424_version`] = `false`) and tolerate (but
/// report, see [`crate::StructuredData::has_unescaped_bracket`]) an unescaped
/// `]` inside a PARAM-VALUE ([`Limits::strict_sd_param_escapes`] = `false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Maximum line length in bytes, excluding a trailing `\n` / `\r\n`.
    pub max_line_len: usize,
    /// Maximum number of RFC 5424 SD-ELEMENTs per line.
    pub max_sd_elements: u16,
    /// Maximum number of RFC 5424 SD-PARAMs per line (all elements together).
    pub max_sd_params: u16,
    /// Maximum number of logfmt pairs per line.
    pub max_logfmt_pairs: u16,
    /// Accept a well-formed RFC 5424 VERSION in `2..=999` (default `false`).
    ///
    /// RFC 5424 §6.2.2 defines only VERSION `1`; a later version's header
    /// layout is unknown, so by default such lines fail with
    /// [`ParseError::UnsupportedVersion`]. When `true` they are parsed with the
    /// version-1 grammar and the value is kept in
    /// [`crate::Rfc5424Record::version`] so callers can flag them.
    pub allow_unknown_rfc5424_version: bool,
    /// Reject an unescaped `]` inside an RFC 5424 PARAM-VALUE (default `false`).
    ///
    /// RFC 5424 §6.3.3 requires `]` to be escaped as `\]`. The value is still
    /// unambiguously terminated by `"`, so by default the byte is tolerated and
    /// reported through [`crate::StructuredData::has_unescaped_bracket`]. When
    /// `true` the line fails with [`ParseError::InvalidStructuredData`].
    pub strict_sd_param_escapes: bool,
}

impl Limits {
    /// Default limits: 2048-byte lines, 16 SD-ELEMENTs, 64 SD-PARAMs, 64 logfmt pairs.
    pub const DEFAULT: Self = Self::new(2048, 16, 64, 64);

    /// Creates limits from explicit values; the RFC 5424 options keep their
    /// defaults (both `false`).
    #[must_use]
    pub const fn new(
        max_line_len: usize,
        max_sd_elements: u16,
        max_sd_params: u16,
        max_logfmt_pairs: u16,
    ) -> Self {
        Self {
            max_line_len,
            max_sd_elements,
            max_sd_params,
            max_logfmt_pairs,
            allow_unknown_rfc5424_version: false,
            strict_sd_param_escapes: false,
        }
    }

    /// Returns a copy with [`Limits::allow_unknown_rfc5424_version`] set.
    #[must_use]
    pub const fn with_unknown_rfc5424_version(self, allow: bool) -> Self {
        Self {
            allow_unknown_rfc5424_version: allow,
            ..self
        }
    }

    /// Returns a copy with [`Limits::strict_sd_param_escapes`] set.
    #[must_use]
    pub const fn with_strict_sd_param_escapes(self, strict: bool) -> Self {
        Self {
            strict_sd_param_escapes: strict,
            ..self
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Strips one line ending and enforces the empty/length limits.
pub(crate) fn prepare_line<'a>(line: &'a [u8], limits: &Limits) -> Result<&'a [u8], ParseError> {
    let line = strip_line_ending(line);
    if line.is_empty() {
        return Err(ParseError::Empty);
    }
    if line.len() > limits.max_line_len {
        return Err(ParseError::LineTooLong);
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_line_boundaries() {
        let limits = Limits::new(3, 1, 1, 1);
        assert_eq!(prepare_line(b"", &limits), Err(ParseError::Empty));
        assert_eq!(prepare_line(b"\r\n", &limits), Err(ParseError::Empty));
        assert_eq!(prepare_line(b"ab", &limits), Ok(&b"ab"[..]));
        assert_eq!(prepare_line(b"abc\n", &limits), Ok(&b"abc"[..]));
        assert_eq!(prepare_line(b"abcd", &limits), Err(ParseError::LineTooLong));
    }

    #[test]
    fn default_matches_const() {
        assert_eq!(Limits::default(), Limits::DEFAULT);
        assert_eq!(Limits::DEFAULT.max_line_len, 2048);
        assert!(!Limits::DEFAULT.allow_unknown_rfc5424_version);
        assert!(!Limits::DEFAULT.strict_sd_param_escapes);
    }

    #[test]
    fn builders_set_only_their_flag() {
        let l = Limits::DEFAULT.with_unknown_rfc5424_version(true);
        assert!(l.allow_unknown_rfc5424_version);
        assert!(!l.strict_sd_param_escapes);
        assert_eq!(l.max_line_len, Limits::DEFAULT.max_line_len);
        let s = Limits::DEFAULT.with_strict_sd_param_escapes(true);
        assert!(s.strict_sd_param_escapes);
        assert!(!s.allow_unknown_rfc5424_version);
        assert_eq!(s.with_strict_sd_param_escapes(false), Limits::DEFAULT);
    }
}
