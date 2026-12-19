//! `core::fmt::Write` adapter over a caller-provided byte buffer.

use core::fmt;

/// Writes formatted text into a `&mut [u8]` without allocation.
///
/// A `write_str` that does not fit writes nothing, sets
/// [`overflowed`](Self::overflowed) and returns `fmt::Error`, so the stored
/// prefix is always valid UTF-8.
#[derive(Debug)]
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflowed: bool,
}

impl<'a> SliceWriter<'a> {
    /// Wraps `buf`; writing starts at index 0.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            overflowed: false,
        }
    }

    /// Bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if nothing has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if a write was rejected for lack of space.
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// The written bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// The written text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only whole `&str` values are ever copied in, so this is UTF-8.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Some(end) = self.len.checked_add(s.len()) else {
            self.overflowed = true;
            return Err(fmt::Error);
        };
        let Some(dst) = self.buf.get_mut(self.len..end) else {
            self.overflowed = true;
            return Err(fmt::Error);
        };
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write;

    #[test]
    fn writes_and_overflows_atomically() {
        let mut buf = [0u8; 5];
        let mut w = SliceWriter::new(&mut buf);
        assert!(w.is_empty());
        w.write_str("abc").unwrap();
        assert!(w.write_str("def").is_err());
        assert!(w.overflowed());
        assert_eq!(w.as_str(), "abc");
        w.write_str("de").unwrap();
        assert_eq!(w.as_bytes(), b"abcde");
        assert_eq!(w.len(), 5);
        assert!(w.write_str("").is_ok());
    }

    #[test]
    fn zero_length_buffer() {
        let mut empty: [u8; 0] = [];
        let mut w = SliceWriter::new(&mut empty);
        assert!(w.write_str("").is_ok());
        assert!(write!(w, "{}", 1).is_err());
    }
}
