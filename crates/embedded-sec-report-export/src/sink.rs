use core::fmt;

/// A `core::fmt::Write` sink over a caller-provided byte buffer.
///
/// Writes are all-or-nothing: a `write_str` that does not fit returns
/// `fmt::Error` and leaves the buffer unchanged, so the written prefix is always
/// valid UTF-8.
///
/// ```rust
/// use core::fmt::Write;
/// use embedded_sec_report_export::SliceWriter;
///
/// let mut buf = [0u8; 8];
/// let mut w = SliceWriter::new(&mut buf);
/// w.write_str("abc").unwrap();
/// assert!(w.write_str("too long!").is_err());
/// assert_eq!(w.as_str(), "abc");
/// ```
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceWriter<'a> {
    /// Creates an empty writer over `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Bytes written so far.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Text written so far.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only whole `&str` values are ever copied in, so this cannot fail;
        // fall back to "" rather than panic.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Number of bytes written.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total buffer size.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Bytes still available.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.len)
    }

    /// Discards the written content (the buffer is reused).
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

impl fmt::Debug for SliceWriter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Content may contain identifiers; show sizes only.
        f.debug_struct("SliceWriter")
            .field("len", &self.len)
            .field("capacity", &self.buf.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;
    use std::format;

    #[test]
    fn exact_fit_and_overflow() {
        let mut buf = [0u8; 4];
        let mut w = SliceWriter::new(&mut buf);
        assert!(w.is_empty());
        w.write_str("ab").unwrap();
        w.write_str("cd").unwrap();
        assert_eq!(w.remaining(), 0);
        assert!(w.write_str("e").is_err());
        assert_eq!(w.as_str(), "abcd");
        assert_eq!(w.len(), 4);
        assert_eq!(w.capacity(), 4);
        w.write_str("").unwrap();
    }

    #[test]
    fn partial_multibyte_write_is_rejected_whole() {
        let mut buf = [0u8; 3];
        let mut w = SliceWriter::new(&mut buf);
        w.write_str("a").unwrap();
        // "é€" is 2 + 3 bytes and does not fit; nothing may be copied.
        assert!(w.write_str("é€").is_err());
        assert_eq!(w.as_bytes(), b"a");
        w.write_str("é").unwrap();
        assert_eq!(w.as_str(), "aé");
    }

    #[test]
    fn zero_capacity() {
        let mut buf = [0u8; 0];
        let mut w = SliceWriter::new(&mut buf);
        assert!(w.write_str("x").is_err());
        assert_eq!(w.as_str(), "");
    }

    #[test]
    fn clear_and_debug_redacts_content() {
        let mut buf = [0u8; 16];
        let mut w = SliceWriter::new(&mut buf);
        w.write_str("secret").unwrap();
        let dbg = format!("{w:?}");
        assert!(!dbg.contains("secret"));
        w.clear();
        assert!(w.is_empty());
        write!(w, "{}", 42).unwrap();
        assert_eq!(w.as_str(), "42");
    }
}
