use core::fmt;

/// Escape convention of a borrowed [`Text`] value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Escapes {
    /// No escapes: bytes are taken literally.
    None,
    /// RFC 5424 §6.3.3 PARAM-VALUE: `\"`, `\\` and `\]` decode to the escaped
    /// byte; a backslash before any other byte is a literal backslash.
    SdParam,
    /// logfmt quoted value: `\"`, `\\`, `\n`, `\r`, `\t` decode; any other
    /// backslash sequence is kept literally (both bytes).
    Logfmt,
}

/// Borrowed text from a log line plus its escape convention.
///
/// The raw bytes are not copied or unescaped; [`Text::bytes`] decodes lazily.
/// `Debug` prints only the length and escape style, never the content, because
/// log values may carry secrets or personal data.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Text<'a> {
    raw: &'a [u8],
    escapes: Escapes,
}

impl<'a> Text<'a> {
    /// Text without escapes.
    #[must_use]
    pub const fn plain(raw: &'a [u8]) -> Self {
        Self {
            raw,
            escapes: Escapes::None,
        }
    }

    /// Text with the given escape convention.
    #[must_use]
    pub const fn with_escapes(raw: &'a [u8], escapes: Escapes) -> Self {
        Self { raw, escapes }
    }

    /// Raw bytes as they appear in the line (escapes not decoded).
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Escape convention.
    #[must_use]
    pub const fn escapes(&self) -> Escapes {
        self.escapes
    }

    /// `true` if the raw bytes are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// `true` if decoding could change the bytes (an escape style is set and
    /// the raw text contains a backslash).
    #[must_use]
    pub fn has_escapes(&self) -> bool {
        !matches!(self.escapes, Escapes::None) && self.raw.contains(&b'\\')
    }

    /// Lazily decoded bytes.
    #[must_use]
    pub fn bytes(&self) -> TextBytes<'a> {
        TextBytes {
            rest: self.raw,
            escapes: self.escapes,
        }
    }

    /// Number of decoded bytes (O(len)).
    #[must_use]
    pub fn decoded_len(&self) -> usize {
        self.bytes().count()
    }

    /// Copies the decoded bytes into `buf`; `None` if `buf` is too small.
    pub fn copy_to<'b>(&self, buf: &'b mut [u8]) -> Option<&'b [u8]> {
        let mut n = 0usize;
        for b in self.bytes() {
            let slot = buf.get_mut(n)?;
            *slot = b;
            n += 1;
        }
        buf.get(..n)
    }

    /// Compares the decoded bytes with `other`, ASCII case-insensitively.
    #[must_use]
    pub fn eq_ignore_ascii_case(&self, other: &[u8]) -> bool {
        let mut decoded = self.bytes();
        for &expected in other {
            match decoded.next() {
                Some(b) if b.eq_ignore_ascii_case(&expected) => {}
                _ => return false,
            }
        }
        decoded.next().is_none()
    }
}

impl fmt::Debug for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Text")
            .field("len", &self.raw.len())
            .field("escapes", &self.escapes)
            .finish_non_exhaustive()
    }
}

/// Iterator over the decoded bytes of a [`Text`].
#[derive(Clone)]
pub struct TextBytes<'a> {
    rest: &'a [u8],
    escapes: Escapes,
}

impl Iterator for TextBytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        let (&b, tail) = self.rest.split_first()?;
        self.rest = tail;
        if b != b'\\' {
            return Some(b);
        }
        let Some(&next) = tail.first() else {
            return Some(b'\\');
        };
        let decoded = match self.escapes {
            Escapes::None => None,
            Escapes::SdParam => match next {
                b'"' | b'\\' | b']' => Some(next),
                _ => None,
            },
            Escapes::Logfmt => match next {
                b'"' => Some(b'"'),
                b'\\' => Some(b'\\'),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                _ => None,
            },
        };
        match decoded {
            Some(d) => {
                self.rest = tail.get(1..).unwrap_or(&[]);
                Some(d)
            }
            // Literal backslash; the following byte is processed normally.
            None => Some(b'\\'),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.rest.len();
        (len.div_ceil(2), Some(len))
    }
}

impl fmt::Debug for TextBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextBytes")
            .field("remaining_raw", &self.rest.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::vec::Vec;

    fn decode(t: Text<'_>) -> Vec<u8> {
        t.bytes().collect()
    }

    #[test]
    fn plain_is_identity() {
        let t = Text::plain(br#"a\"b"#);
        assert_eq!(decode(t), br#"a\"b"#.to_vec());
        assert!(!t.has_escapes());
    }

    #[test]
    fn sd_param_escapes_rfc5424_6_3_3() {
        // \" \\ \] decode; \n stays as backslash + n.
        let t = Text::with_escapes(br#"a\"b\\c\]d\ne\"#, Escapes::SdParam);
        assert_eq!(decode(t), br#"a"b\c]d\ne\"#.to_vec());
        assert!(t.has_escapes());
    }

    #[test]
    fn logfmt_escapes() {
        let t = Text::with_escapes(br#"x\ny\tz\"q\\\u"#, Escapes::Logfmt);
        assert_eq!(decode(t), b"x\ny\tz\"q\\\\u".to_vec());
    }

    #[test]
    fn trailing_backslash_is_literal() {
        let t = Text::with_escapes(b"abc\\", Escapes::Logfmt);
        assert_eq!(decode(t), b"abc\\".to_vec());
        assert_eq!(t.decoded_len(), 4);
    }

    #[test]
    fn copy_to_respects_capacity() {
        let t = Text::with_escapes(br#"a\"b"#, Escapes::SdParam);
        let mut buf = [0u8; 3];
        assert_eq!(t.copy_to(&mut buf), Some(&b"a\"b"[..]));
        let mut small = [0u8; 2];
        assert_eq!(t.copy_to(&mut small), None);
        let mut empty: [u8; 0] = [];
        assert_eq!(Text::plain(b"").copy_to(&mut empty), Some(&b""[..]));
    }

    #[test]
    fn case_insensitive_compare() {
        assert!(Text::plain(b"WaRn").eq_ignore_ascii_case(b"warn"));
        assert!(!Text::plain(b"warn").eq_ignore_ascii_case(b"warning"));
        assert!(!Text::plain(b"warning").eq_ignore_ascii_case(b"warn"));
    }

    #[test]
    fn debug_hides_content() {
        let shown = format!("{:?}", Text::plain(b"hunter2"));
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("len: 7"));
        let iter_shown = format!("{:?}", Text::plain(b"hunter2").bytes());
        assert!(!iter_shown.contains("104")); // 'h' as a byte value
    }
}
