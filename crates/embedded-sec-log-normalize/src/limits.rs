use crate::cursor::strip_line_ending;
use crate::ParseError;

/// Resource limits applied by every parser.
///
/// Construct with [`Limits::DEFAULT`] (or [`Limits::new`]) and adjust fields as
/// needed; the struct is `#[non_exhaustive]` so new limits can be added.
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
}

impl Limits {
    /// Default limits: 2048-byte lines, 16 SD-ELEMENTs, 64 SD-PARAMs, 64 logfmt pairs.
    pub const DEFAULT: Self = Self::new(2048, 16, 64, 64);

    /// Creates limits from explicit values.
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
    }
}
