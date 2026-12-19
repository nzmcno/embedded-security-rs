//! Events and counters shared by the binary frame decoders.

use core::fmt;

use crate::error::FrameError;

/// A decoded frame borrowed from the decoder's buffer; valid until the next call that mutates
/// the decoder.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Frame<'a> {
    /// Sequence number of this frame (counts emitted frames only, wrapping).
    pub seq: u64,
    /// Decoded payload.
    pub data: &'a [u8],
    /// SLIP: escape sequences with an invalid second byte, kept as data per RFC 1055's
    /// guidance (saturating). Always 0 for COBS.
    pub invalid_escapes: u16,
}

impl fmt::Debug for Frame<'_> {
    // Payloads may contain sensitive data: only the length is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("seq", &self.seq)
            .field("len", &self.data.len())
            .field("invalid_escapes", &self.invalid_escapes)
            .finish()
    }
}

/// Output of a frame decoder's `poll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameEvent<'a> {
    /// A complete frame.
    Frame(Frame<'a>),
    /// A framing error; the decoder has resynchronised.
    Error(FrameError),
}

/// Frame-decoder counters. All counters saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct FrameStats {
    /// Bytes consumed.
    pub bytes: u64,
    /// Frames emitted.
    pub frames: u64,
    /// Empty frames / repeated delimiters skipped.
    pub empty_frames: u64,
    /// Frames dropped for exceeding capacity.
    pub overflows: u32,
    /// SLIP frames aborted by ESC END.
    pub aborted: u32,
    /// SLIP invalid escape sequences.
    pub invalid_escapes: u32,
    /// COBS frames rejected as malformed.
    pub invalid_frames: u32,
    /// Bytes discarded before the first delimiter by an unsynchronised decoder.
    pub unsynced_bytes: u64,
}
