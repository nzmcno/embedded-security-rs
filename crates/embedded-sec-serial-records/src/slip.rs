//! Streaming SLIP (RFC 1055) frame decoder.
//!
//! Implemented independently from RFC 1055 (<https://www.rfc-editor.org/rfc/rfc1055>): END
//! (0xC0) ends a frame; ESC (0xDB) followed by ESC_END (0xDC) or ESC_ESC (0xDD) stands for a
//! literal END or ESC byte. Back-to-back ENDs produce empty frames, which are skipped. For an
//! ESC followed by any other byte, the RFC calls it a protocol violation and suggests keeping
//! the byte; this decoder keeps it and counts it in [`Frame::invalid_escapes`]. ESC followed by
//! END is treated as a frame abort ([`FrameError::AbortedEscape`]) — a diagnostic choice, as
//! the RFC's sample receiver would store the END byte instead.

use core::fmt;

use crate::error::{Error, FrameError};
use crate::frame::{Frame, FrameEvent, FrameStats};

/// SLIP frame end byte.
pub const SLIP_END: u8 = 0xC0;
/// SLIP escape byte.
pub const SLIP_ESC: u8 = 0xDB;
/// Escaped END.
pub const SLIP_ESC_END: u8 = 0xDC;
/// Escaped ESC.
pub const SLIP_ESC_ESC: u8 = 0xDD;

/// Streaming SLIP decoder with an `N`-byte frame buffer (RAM ≈ `N + 64` bytes, estimate).
///
/// Feed arbitrary chunks to [`SlipDecoder::poll`]. Frames longer than `N` are dropped and
/// reported as [`FrameError::Overflow`] when their END arrives.
pub struct SlipDecoder<const N: usize> {
    buf: [u8; N],
    len: usize,
    escaped: bool,
    overflow: bool,
    discarded: u32,
    invalid_escapes: u16,
    synced: bool,
    emitted: bool,
    seq: u64,
    stats: FrameStats,
}

impl<const N: usize> SlipDecoder<N> {
    /// Decoder that treats the first byte as the start of a frame.
    ///
    /// # Errors
    ///
    /// [`Error::ZeroCapacity`] if `N == 0`.
    pub fn new() -> Result<Self, Error> {
        Self::with_sync(true)
    }

    /// Decoder that discards bytes until the first END, for attaching to a stream mid-frame.
    ///
    /// # Errors
    ///
    /// [`Error::ZeroCapacity`] if `N == 0`.
    pub fn new_unsynced() -> Result<Self, Error> {
        Self::with_sync(false)
    }

    fn with_sync(synced: bool) -> Result<Self, Error> {
        if N == 0 {
            return Err(Error::ZeroCapacity);
        }
        Ok(Self {
            buf: [0; N],
            len: 0,
            escaped: false,
            overflow: false,
            discarded: 0,
            invalid_escapes: 0,
            synced,
            emitted: false,
            seq: 0,
            stats: FrameStats::default(),
        })
    }

    /// Consumes bytes from `input` until a frame or error is complete or `input` is exhausted.
    ///
    /// Returns the number of bytes consumed and the event, if any. Call again with the
    /// remaining input. A returned frame borrows the internal buffer.
    pub fn poll(&mut self, input: &[u8]) -> (usize, Option<FrameEvent<'_>>) {
        if self.emitted {
            self.emitted = false;
            self.len = 0;
        }
        let mut used = 0usize;
        while let Some(&b) = input.get(used) {
            used += 1;
            self.stats.bytes = self.stats.bytes.saturating_add(1);
            if !self.synced {
                if b == SLIP_END {
                    self.synced = true;
                } else {
                    self.stats.unsynced_bytes = self.stats.unsynced_bytes.saturating_add(1);
                }
                continue;
            }
            if self.escaped {
                self.escaped = false;
                match b {
                    SLIP_END => {
                        self.stats.aborted = self.stats.aborted.saturating_add(1);
                        self.clear_frame();
                        return (used, Some(FrameEvent::Error(FrameError::AbortedEscape)));
                    }
                    SLIP_ESC_END => self.push(SLIP_END),
                    SLIP_ESC_ESC => self.push(SLIP_ESC),
                    other => {
                        self.invalid_escapes = self.invalid_escapes.saturating_add(1);
                        self.stats.invalid_escapes = self.stats.invalid_escapes.saturating_add(1);
                        self.push(other);
                    }
                }
                continue;
            }
            match b {
                SLIP_END => {
                    if self.overflow {
                        let discarded = self.discarded;
                        self.stats.overflows = self.stats.overflows.saturating_add(1);
                        self.clear_frame();
                        return (
                            used,
                            Some(FrameEvent::Error(FrameError::Overflow { discarded })),
                        );
                    }
                    if self.len == 0 {
                        self.stats.empty_frames = self.stats.empty_frames.saturating_add(1);
                        self.clear_frame();
                        continue;
                    }
                    return (used, Some(self.emit_frame()));
                }
                SLIP_ESC => self.escaped = true,
                other => self.push(other),
            }
        }
        (used, None)
    }

    /// Bytes of the frame currently being received.
    #[must_use]
    pub const fn pending_len(&self) -> usize {
        if self.emitted {
            0
        } else {
            self.len
        }
    }

    /// Counters so far.
    #[must_use]
    pub const fn stats(&self) -> &FrameStats {
        &self.stats
    }

    /// Drops any partial frame and escape state. Counters, sequence and sync state are kept.
    pub fn reset(&mut self) {
        self.clear_frame();
        self.emitted = false;
    }

    fn push(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        } else {
            self.overflow = true;
            self.discarded = self.discarded.saturating_add(1);
        }
    }

    fn clear_frame(&mut self) {
        self.len = 0;
        self.escaped = false;
        self.overflow = false;
        self.discarded = 0;
        self.invalid_escapes = 0;
    }

    fn emit_frame(&mut self) -> FrameEvent<'_> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.stats.frames = self.stats.frames.saturating_add(1);
        let invalid_escapes = self.invalid_escapes;
        self.invalid_escapes = 0;
        self.emitted = true;
        FrameEvent::Frame(Frame {
            seq,
            data: self.buf.get(..self.len).unwrap_or(&[]),
            invalid_escapes,
        })
    }
}

impl<const N: usize> fmt::Debug for SlipDecoder<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlipDecoder")
            .field("capacity", &N)
            .field("pending_len", &self.pending_len())
            .field("synced", &self.synced)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Collects all events as owned values: `Ok(payload)` or `Err(error)`.
    fn decode_all<const N: usize>(
        d: &mut SlipDecoder<N>,
        input: &[u8],
    ) -> Vec<Result<(Vec<u8>, u16), FrameError>> {
        let mut out = Vec::new();
        let mut rest = input;
        while !rest.is_empty() {
            let (used, ev) = d.poll(rest);
            match ev {
                Some(FrameEvent::Frame(f)) => out.push(Ok((f.data.to_vec(), f.invalid_escapes))),
                Some(FrameEvent::Error(e)) => out.push(Err(e)),
                None => {}
            }
            rest = &rest[used..];
        }
        out
    }

    #[test]
    fn rfc1055_escapes() {
        let mut d = SlipDecoder::<16>::new().unwrap();
        // ESC ESC_END -> C0, ESC ESC_ESC -> DB.
        let ev = decode_all(&mut d, &[0xC0, 0x01, 0xDB, 0xDC, 0x03, 0xDB, 0xDD, 0xC0]);
        assert_eq!(ev, [Ok((std::vec![0x01, 0xC0, 0x03, 0xDB], 0))]);
        // Leading END produced one empty frame.
        assert_eq!(d.stats().empty_frames, 1);
        assert_eq!(d.stats().frames, 1);
    }

    #[test]
    fn invalid_escape_kept_and_flagged() {
        let mut d = SlipDecoder::<16>::new().unwrap();
        let ev = decode_all(&mut d, &[0x41, 0xDB, 0x42, 0xC0]);
        assert_eq!(ev, [Ok((std::vec![0x41, 0x42], 1))]);
        assert_eq!(d.stats().invalid_escapes, 1);
    }

    #[test]
    fn escape_then_end_aborts() {
        let mut d = SlipDecoder::<16>::new().unwrap();
        let ev = decode_all(&mut d, &[0x41, 0xDB, 0xC0, 0x42, 0xC0]);
        assert_eq!(
            ev,
            [Err(FrameError::AbortedEscape), Ok((std::vec![0x42], 0))]
        );
    }

    #[test]
    fn overflow_at_capacity_boundaries() {
        // N - 1, N, N + 1 payload bytes with N = 4.
        let mut d = SlipDecoder::<4>::new().unwrap();
        let ev = decode_all(
            &mut d,
            &[1, 2, 3, 0xC0, 1, 2, 3, 4, 0xC0, 1, 2, 3, 4, 5, 0xC0, 9, 0xC0],
        );
        assert_eq!(
            ev,
            [
                Ok((std::vec![1, 2, 3], 0)),
                Ok((std::vec![1, 2, 3, 4], 0)),
                Err(FrameError::Overflow { discarded: 1 }),
                Ok((std::vec![9], 0)),
            ]
        );
        assert_eq!(d.stats().overflows, 1);
    }

    #[test]
    fn unsynced_discards_until_end() {
        let mut d = SlipDecoder::<8>::new_unsynced().unwrap();
        let ev = decode_all(&mut d, &[0x55, 0x66, 0xC0, 0x01, 0xC0]);
        assert_eq!(ev, [Ok((std::vec![0x01], 0))]);
        assert_eq!(d.stats().unsynced_bytes, 2);
    }

    #[test]
    fn escape_split_across_chunks_and_reset() {
        let mut d = SlipDecoder::<8>::new().unwrap();
        assert!(d.poll(&[0x01, 0xDB]).1.is_none());
        let (used, ev) = d.poll(&[0xDC, 0xC0, 0x99]);
        assert_eq!(used, 2);
        match ev {
            Some(FrameEvent::Frame(f)) => assert_eq!(f.data, &[0x01, 0xC0]),
            other => panic!("unexpected {other:?}"),
        }
        assert!(d.poll(&[0x07]).1.is_none());
        assert_eq!(d.pending_len(), 1);
        d.reset();
        assert_eq!(d.pending_len(), 0);
    }

    #[test]
    fn zero_capacity_rejected() {
        assert_eq!(SlipDecoder::<0>::new().err(), Some(Error::ZeroCapacity));
    }
}
