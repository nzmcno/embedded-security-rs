//! Bounded streaming COBS decoder (feature `cobs`).
//!
//! COBS (Cheshire & Baker, IEEE/ACM ToN 7(2), 1999) is decoded by the established `cobs` crate
//! (`cobs::DecoderState::feed`, version 0.4). This module only adds what that state machine
//! leaves to the caller: a fixed `N`-byte frame buffer, overflow handling, resynchronisation,
//! sequence numbers and error counters. A 0x00 byte delimits frames.

use core::fmt;

use cobs::{DecodeResult, DecoderState};

use crate::error::{Error, FrameError};
use crate::frame::{Frame, FrameEvent, FrameStats};

/// Streaming COBS decoder with an `N`-byte frame buffer (RAM ≈ `N + 64` bytes, estimate).
pub struct CobsDecoder<const N: usize> {
    state: DecoderState,
    buf: [u8; N],
    len: usize,
    overflow: bool,
    discarded: u32,
    synced: bool,
    emitted: bool,
    seq: u64,
    stats: FrameStats,
}

impl<const N: usize> CobsDecoder<N> {
    /// Decoder that treats the first byte as the start of a frame.
    ///
    /// # Errors
    ///
    /// [`Error::ZeroCapacity`] if `N == 0`.
    pub fn new() -> Result<Self, Error> {
        Self::with_sync(true)
    }

    /// Decoder that discards bytes until the first 0x00, for attaching mid-stream.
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
            state: DecoderState::Idle,
            buf: [0; N],
            len: 0,
            overflow: false,
            discarded: 0,
            synced,
            emitted: false,
            seq: 0,
            stats: FrameStats::default(),
        })
    }

    /// Consumes bytes from `input` until a frame or error is complete or `input` is exhausted.
    ///
    /// Returns the number of bytes consumed and the event, if any. A returned frame borrows the
    /// internal buffer. Repeated 0x00 bytes are counted as empty frames.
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
                if b == 0 {
                    self.synced = true;
                } else {
                    self.stats.unsynced_bytes = self.stats.unsynced_bytes.saturating_add(1);
                }
                continue;
            }
            match self.state.feed(b) {
                Ok(DecodeResult::NoData) => {
                    if b == 0 {
                        self.stats.empty_frames = self.stats.empty_frames.saturating_add(1);
                    }
                }
                Ok(DecodeResult::DataStart) => self.clear_frame(),
                Ok(DecodeResult::DataContinue(x)) => self.push(x),
                Ok(DecodeResult::DataComplete) => {
                    if self.overflow {
                        let discarded = self.discarded;
                        self.stats.overflows = self.stats.overflows.saturating_add(1);
                        self.clear_frame();
                        return (
                            used,
                            Some(FrameEvent::Error(FrameError::Overflow { discarded })),
                        );
                    }
                    return (used, Some(self.emit_frame()));
                }
                Err(_) => {
                    // The `cobs` state machine has already returned to idle; the 0x00 that
                    // caused the error terminated the broken frame.
                    self.stats.invalid_frames = self.stats.invalid_frames.saturating_add(1);
                    self.clear_frame();
                    return (used, Some(FrameEvent::Error(FrameError::CobsInvalid)));
                }
            }
        }
        (used, None)
    }

    /// Counters so far.
    #[must_use]
    pub const fn stats(&self) -> &FrameStats {
        &self.stats
    }

    /// Drops any partial frame. Counters, sequence and sync state are kept.
    pub fn reset(&mut self) {
        self.state = DecoderState::Idle;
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
        self.overflow = false;
        self.discarded = 0;
    }

    fn emit_frame(&mut self) -> FrameEvent<'_> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.stats.frames = self.stats.frames.saturating_add(1);
        self.emitted = true;
        FrameEvent::Frame(Frame {
            seq,
            data: self.buf.get(..self.len).unwrap_or(&[]),
            invalid_escapes: 0,
        })
    }
}

impl<const N: usize> fmt::Debug for CobsDecoder<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CobsDecoder")
            .field("capacity", &N)
            .field("synced", &self.synced)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn decode_all<const N: usize>(
        d: &mut CobsDecoder<N>,
        input: &[u8],
    ) -> Vec<Result<Vec<u8>, FrameError>> {
        let mut out = Vec::new();
        let mut rest = input;
        while !rest.is_empty() {
            let (used, ev) = d.poll(rest);
            match ev {
                Some(FrameEvent::Frame(f)) => out.push(Ok(f.data.to_vec())),
                Some(FrameEvent::Error(e)) => out.push(Err(e)),
                None => {}
            }
            rest = &rest[used..];
        }
        out
    }

    // Vectors hand-derived from the COBS algorithm: each code byte k means k-1 data bytes
    // follow, then an implicit zero unless k == 0xFF or the frame ends.
    #[test]
    fn known_vectors() {
        let mut d = CobsDecoder::<300>::new().unwrap();
        // [] -> 01 00
        // [00] -> 01 01 00
        // [11 22 00 33] -> 03 11 22 02 33 00
        // [11 00 00 00] -> 02 11 01 01 01 00
        let input = [
            0x01, 0x00, //
            0x01, 0x01, 0x00, //
            0x03, 0x11, 0x22, 0x02, 0x33, 0x00, //
            0x02, 0x11, 0x01, 0x01, 0x01, 0x00,
        ];
        let ev = decode_all(&mut d, &input);
        assert_eq!(
            ev,
            [
                Ok(std::vec![]),
                Ok(std::vec![0x00]),
                Ok(std::vec![0x11, 0x22, 0x00, 0x33]),
                Ok(std::vec![0x11, 0x00, 0x00, 0x00]),
            ]
        );
    }

    #[test]
    fn code_ff_block() {
        // 254 non-zero bytes: FF, 254 data bytes, then the delimiter.
        let mut input = std::vec![0xFFu8];
        input.extend(1..=254u8);
        input.push(0x00);
        let mut d = CobsDecoder::<300>::new().unwrap();
        let ev = decode_all(&mut d, &input);
        let expected: Vec<u8> = (1..=254u8).collect();
        assert_eq!(ev, [Ok(expected)]);
    }

    #[test]
    fn invalid_and_overflow() {
        let mut d = CobsDecoder::<2>::new().unwrap();
        // Code 05 promises 4 data bytes but the delimiter arrives after 1: invalid.
        // Then a 3-byte frame overflows N = 2. Then a valid 1-byte frame.
        let ev = decode_all(
            &mut d,
            &[0x05, 0x11, 0x00, 0x04, 0x01, 0x02, 0x03, 0x00, 0x02, 0x09, 0x00],
        );
        assert_eq!(
            ev,
            [
                Err(FrameError::CobsInvalid),
                Err(FrameError::Overflow { discarded: 1 }),
                Ok(std::vec![0x09]),
            ]
        );
        assert_eq!(d.stats().invalid_frames, 1);
        assert_eq!(d.stats().overflows, 1);
    }

    #[test]
    fn unsynced_and_empty() {
        let mut d = CobsDecoder::<8>::new_unsynced().unwrap();
        let ev = decode_all(&mut d, &[0x33, 0x44, 0x00, 0x00, 0x02, 0x07, 0x00]);
        assert_eq!(ev, [Ok(std::vec![0x07])]);
        assert_eq!(d.stats().unsynced_bytes, 2);
        assert_eq!(d.stats().empty_frames, 1);
    }
}
