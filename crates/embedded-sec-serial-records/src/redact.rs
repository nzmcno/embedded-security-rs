//! Literal-prefix value masking.

use core::fmt;

use crate::error::Error;

/// Masks the value following caller-supplied literal patterns (e.g. `password=`).
///
/// For every occurrence of a pattern, the bytes after it up to the next terminator byte
/// (default space or tab) or the end of the data are overwritten with the mask byte (default
/// `*`). Matching is literal (optionally ASCII case-insensitive), scans left to right, does not
/// re-scan masked bytes, and prefers the first pattern in caller order at each position.
///
/// Work per call is bounded by `data.len() × Σ pattern lengths` byte comparisons, at most
/// `data.len() × MAX_PATTERNS × MAX_PATTERN_LEN`.
///
/// This is a best-effort masker for obvious key/value secrets, not a data-loss-prevention
/// guarantee: values not introduced by a configured pattern are not detected.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Redaction<'r> {
    patterns: &'r [&'r [u8]],
    terminators: &'r [u8],
    mask: u8,
    ascii_case_insensitive: bool,
}

/// Result of [`Redaction::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct RedactOutcome {
    /// Pattern occurrences whose value was masked (saturating).
    pub values_masked: u16,
    /// `true` if the last masked value ran to the end of the data (no terminator seen), so a
    /// continuation of the same data should keep masking.
    pub open_value: bool,
}

impl<'r> Redaction<'r> {
    /// Maximum number of patterns.
    pub const MAX_PATTERNS: usize = 16;
    /// Maximum length of one pattern.
    pub const MAX_PATTERN_LEN: usize = 64;
    /// Default value terminators: space and horizontal tab.
    pub const DEFAULT_TERMINATORS: &'static [u8] = b" \t";
    /// Default mask byte.
    pub const DEFAULT_MASK: u8 = b'*';

    /// Creates a redaction for `patterns`.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyPattern`], [`Error::TooManyPatterns`] or [`Error::PatternTooLong`].
    pub fn new(patterns: &'r [&'r [u8]]) -> Result<Self, Error> {
        if patterns.len() > Self::MAX_PATTERNS {
            return Err(Error::TooManyPatterns);
        }
        for p in patterns {
            if p.is_empty() {
                return Err(Error::EmptyPattern);
            }
            if p.len() > Self::MAX_PATTERN_LEN {
                return Err(Error::PatternTooLong);
            }
        }
        Ok(Self {
            patterns,
            terminators: Self::DEFAULT_TERMINATORS,
            mask: Self::DEFAULT_MASK,
            ascii_case_insensitive: false,
        })
    }

    /// Replaces the value terminator set (an empty set masks to the end of the data).
    #[must_use]
    pub const fn with_terminators(self, terminators: &'r [u8]) -> Self {
        Self {
            terminators,
            ..self
        }
    }

    /// Replaces the mask byte.
    #[must_use]
    pub const fn with_mask(self, mask: u8) -> Self {
        Self { mask, ..self }
    }

    /// Enables or disables ASCII case-insensitive pattern matching.
    #[must_use]
    pub const fn ascii_case_insensitive(self, enabled: bool) -> Self {
        Self {
            ascii_case_insensitive: enabled,
            ..self
        }
    }

    /// Number of configured patterns.
    #[must_use]
    pub const fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    /// Masks values in `data` in place. If `continue_masking` is `true`, `data` is treated as
    /// the continuation of a value left open by a previous call (see
    /// [`RedactOutcome::open_value`]) and is masked from its first byte up to a terminator.
    pub fn apply(&self, data: &mut [u8], continue_masking: bool) -> RedactOutcome {
        let len = data.len();
        let mut out = RedactOutcome::default();
        let mut i = 0usize;
        if continue_masking {
            i = self.mask_value(data, 0);
            out.open_value = i >= len;
        }
        while i < len {
            match self.match_at(data, i) {
                Some(pattern_len) => {
                    let start = i.saturating_add(pattern_len);
                    let end = self.mask_value(data, start);
                    out.values_masked = out.values_masked.saturating_add(1);
                    out.open_value = end >= len;
                    // `pattern_len >= 1`, so `end >= start > i`: progress is guaranteed.
                    i = end.max(start);
                }
                None => i += 1,
            }
        }
        out
    }

    /// Length of the first pattern matching at `pos`, if any.
    fn match_at(&self, data: &[u8], pos: usize) -> Option<usize> {
        for &p in self.patterns {
            let Some(end) = pos.checked_add(p.len()) else {
                continue;
            };
            let Some(window) = data.get(pos..end) else {
                continue;
            };
            let hit = if self.ascii_case_insensitive {
                window.eq_ignore_ascii_case(p)
            } else {
                window == p
            };
            if hit {
                return Some(p.len());
            }
        }
        None
    }

    /// Masks from `start` up to (excluding) the next terminator; returns that index.
    fn mask_value(&self, data: &mut [u8], start: usize) -> usize {
        let mut j = start;
        while let Some(b) = data.get_mut(j) {
            if self.terminators.contains(&*b) {
                break;
            }
            *b = self.mask;
            j += 1;
        }
        j
    }
}

impl fmt::Debug for Redaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redaction")
            .field("patterns", &self.patterns.len())
            .field("terminators", &self.terminators.len())
            .field("ascii_case_insensitive", &self.ascii_case_insensitive)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATTERNS: &[&[u8]] = &[b"password=", b"token="];

    fn redact(input: &[u8], r: &Redaction<'_>) -> (std::vec::Vec<u8>, RedactOutcome) {
        let mut v = input.to_vec();
        let o = r.apply(&mut v, false);
        (v, o)
    }

    #[test]
    fn validation() {
        assert_eq!(Redaction::new(&[b"".as_slice()]), Err(Error::EmptyPattern));
        let long = [b'a'; 65];
        let pats: [&[u8]; 1] = [&long];
        assert_eq!(Redaction::new(&pats), Err(Error::PatternTooLong));
        let a: &[u8] = b"a";
        let many: [&[u8]; 17] = [a; 17];
        assert_eq!(Redaction::new(&many), Err(Error::TooManyPatterns));
        assert!(Redaction::new(&[]).is_ok());
    }

    #[test]
    fn masks_values_until_terminator() {
        let r = Redaction::new(PATTERNS).unwrap();
        let (v, o) = redact(b"user=a password=hunter2 token=xyz", &r);
        assert_eq!(v, b"user=a password=******* token=***");
        assert_eq!(o.values_masked, 2);
        assert!(o.open_value);
    }

    #[test]
    fn terminated_value_is_not_open() {
        let r = Redaction::new(PATTERNS).unwrap();
        let (v, o) = redact(b"password=ab c", &r);
        assert_eq!(v, b"password=** c");
        assert!(!o.open_value);
    }

    #[test]
    fn pattern_at_end_and_empty_value() {
        let r = Redaction::new(PATTERNS).unwrap();
        let (v, o) = redact(b"x password=", &r);
        assert_eq!(v, b"x password=");
        assert_eq!(o.values_masked, 1);
        // The value may continue in the next chunk.
        assert!(o.open_value);
        let (v, o) = redact(b"password= next", &r);
        assert_eq!(v, b"password= next");
        assert!(!o.open_value);
    }

    #[test]
    fn continuation_and_case_insensitive() {
        let r = Redaction::new(PATTERNS).unwrap().ascii_case_insensitive(true);
        let mut v = *b"cret rest PASSWORD=Q";
        let o = r.apply(&mut v, true);
        assert_eq!(&v, b"**** rest PASSWORD=*");
        assert_eq!(o.values_masked, 1);
        let (v, _) = redact(b"PASSWORD=x", &Redaction::new(PATTERNS).unwrap());
        assert_eq!(v, b"PASSWORD=x");
    }

    #[test]
    fn custom_mask_and_terminators() {
        let r = Redaction::new(PATTERNS)
            .unwrap()
            .with_mask(b'#')
            .with_terminators(b"&");
        let (v, _) = redact(b"token=a b&c=1", &r);
        assert_eq!(v, b"token=###&c=1");
        let dbg = std::format!("{r:?}");
        assert!(!dbg.contains("token"));
    }
}
