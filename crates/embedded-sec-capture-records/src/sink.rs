//! Minimal byte sinks used by [`PcapWriter`](crate::PcapWriter).

use core::fmt;

/// A destination for encoded bytes.
///
/// This is deliberately smaller than `std::io::Write` / `embedded_io::Write`:
/// writers only need "write everything or fail". Implementations that know their
/// free space should report it via [`ByteSink::remaining_capacity`]; the pcap
/// writer then guarantees that a header or record is written completely or not
/// at all.
pub trait ByteSink {
    /// Error reported by the sink.
    type Error: fmt::Debug;

    /// Writes all of `bytes` or returns an error.
    ///
    /// # Errors
    ///
    /// Implementation-defined; after an error the sink may hold a prefix of `bytes`.
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;

    /// Bytes that can still be written, if known. `None` means unknown or
    /// unbounded. The default implementation returns `None`.
    fn remaining_capacity(&self) -> Option<usize> {
        None
    }
}

impl<S: ByteSink + ?Sized> ByteSink for &mut S {
    type Error = S::Error;

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        (**self).write_all(bytes)
    }

    fn remaining_capacity(&self) -> Option<usize> {
        (**self).remaining_capacity()
    }
}

/// Error returned by [`SliceSink`] when the buffer has too little space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BufferFull;

impl fmt::Display for BufferFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sink buffer full")
    }
}

impl core::error::Error for BufferFull {}

/// A sink that fills a caller-owned buffer (one "chunk").
///
/// Typical streaming use: write records until the writer reports
/// [`WriteError::InsufficientCapacity`](crate::WriteError::InsufficientCapacity),
/// flush [`SliceSink::filled`] to flash/UART/USB, call [`SliceSink::clear`] and
/// retry the record.
pub struct SliceSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceSink<'a> {
    /// Wraps an empty buffer.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written since creation or the last [`clear`](Self::clear).
    #[must_use]
    pub fn filled(&self) -> &[u8] {
        self.buf.get(..self.pos).unwrap_or(&[])
    }

    /// Number of bytes written since creation or the last clear.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pos
    }

    /// Returns `true` if nothing has been written since the last clear.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }

    /// Total buffer size.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Forgets the written bytes so the buffer can hold the next chunk.
    /// The old contents are not erased.
    pub fn clear(&mut self) {
        self.pos = 0;
    }
}

impl fmt::Debug for SliceSink<'_> {
    // Contents may be packet data: print sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SliceSink")
            .field("len", &self.pos)
            .field("capacity", &self.buf.len())
            .finish()
    }
}

impl ByteSink for SliceSink<'_> {
    type Error = BufferFull;

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), BufferFull> {
        let end = self.pos.checked_add(bytes.len()).ok_or(BufferFull)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(BufferFull)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn remaining_capacity(&self) -> Option<usize> {
        Some(self.buf.len().saturating_sub(self.pos))
    }
}

#[cfg(feature = "alloc")]
impl ByteSink for alloc::vec::Vec<u8> {
    type Error = core::convert::Infallible;

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

/// Adapter from an `embedded_io::Write` (embedded-io 0.6) to [`ByteSink`].
///
/// Implements its own write loop: a `write` that returns `Ok(0)` for a non-empty
/// buffer is reported as [`EmbeddedIoSinkError::WriteZero`] instead of panicking.
/// The adapter does not call `flush`; use [`EmbeddedIoSink::inner_mut`].
#[cfg(feature = "embedded-io")]
#[derive(Debug)]
pub struct EmbeddedIoSink<W>(W);

#[cfg(feature = "embedded-io")]
impl<W> EmbeddedIoSink<W> {
    /// Wraps a writer.
    pub fn new(writer: W) -> Self {
        Self(writer)
    }

    /// Mutable access to the wrapped writer (e.g. to flush it).
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.0
    }

    /// Returns the wrapped writer.
    pub fn into_inner(self) -> W {
        self.0
    }
}

/// Error of [`EmbeddedIoSink`].
#[cfg(feature = "embedded-io")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EmbeddedIoSinkError<E> {
    /// The writer returned an error.
    Io(E),
    /// The writer accepted zero bytes, or reported more bytes than offered.
    WriteZero,
}

#[cfg(feature = "embedded-io")]
impl<E: fmt::Debug> fmt::Display for EmbeddedIoSinkError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "embedded-io write error: {e:?}"),
            Self::WriteZero => f.write_str("embedded-io writer made no progress"),
        }
    }
}

#[cfg(feature = "embedded-io")]
impl<E: fmt::Debug> core::error::Error for EmbeddedIoSinkError<E> {}

#[cfg(feature = "embedded-io")]
impl<W: embedded_io::Write> ByteSink for EmbeddedIoSink<W> {
    type Error = EmbeddedIoSinkError<W::Error>;

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        let mut rest = bytes;
        // Each iteration consumes at least one byte, so the loop runs at most
        // `bytes.len()` times.
        while !rest.is_empty() {
            let n = self.0.write(rest).map_err(EmbeddedIoSinkError::Io)?;
            if n == 0 {
                return Err(EmbeddedIoSinkError::WriteZero);
            }
            rest = rest.get(n..).ok_or(EmbeddedIoSinkError::WriteZero)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_sink_fills_and_rejects_overflow() {
        let mut buf = [0u8; 4];
        let mut s = SliceSink::new(&mut buf);
        assert_eq!(s.remaining_capacity(), Some(4));
        s.write_all(&[1, 2, 3]).unwrap();
        assert_eq!(s.filled(), &[1, 2, 3]);
        assert_eq!(s.write_all(&[4, 5]), Err(BufferFull));
        // Failed write leaves the sink unchanged.
        assert_eq!(s.len(), 3);
        s.write_all(&[4]).unwrap();
        assert_eq!(s.remaining_capacity(), Some(0));
        s.write_all(&[]).unwrap();
        s.clear();
        assert!(s.is_empty());
        assert_eq!(s.capacity(), 4);
    }

    #[test]
    fn zero_length_buffer() {
        let mut buf = [0u8; 0];
        let mut s = SliceSink::new(&mut buf);
        assert_eq!(s.write_all(&[1]), Err(BufferFull));
        assert!(s.write_all(&[]).is_ok());
        assert_eq!(s.filled(), &[] as &[u8]);
    }

    #[test]
    fn debug_does_not_print_contents() {
        let mut buf = [0xAAu8; 2];
        let mut s = SliceSink::new(&mut buf);
        s.write_all(&[0x5A]).unwrap();
        let text = std::format!("{s:?}");
        assert!(text.contains("len: 1"));
        assert!(!text.contains("90")); // 0x5A
    }
}
