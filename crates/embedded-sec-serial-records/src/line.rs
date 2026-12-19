//! Streaming line framer.

use core::fmt;

use crate::diag::LineDiagnostics;
use crate::error::Error;
use crate::redact::Redaction;

/// Record delimiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Delimiter {
    /// `\n`.
    Lf,
    /// The two-byte sequence `\r\n`; a lone `\r` is data. A `\r` at the end of a chunk is held
    /// until the next byte decides.
    CrLf,
    /// `\r`.
    Cr,
    /// `0x00`.
    Nul,
    /// `\n`, `\r` or `\r\n` (the `\n` of a `\r\n` pair is swallowed, also across chunks).
    AnyNewline,
    /// A caller-chosen single byte.
    Byte(u8),
}

/// What happens when a line exceeds the buffer capacity `N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum OverflowPolicy {
    /// Keep the first `N` bytes, discard the rest up to the delimiter, flag the record
    /// `truncated`. Discarded bytes are never emitted.
    #[default]
    Truncate,
    /// Emit the `N` bytes as a record flagged `split` and continue the line in a new record
    /// flagged `continuation`.
    Split,
}

/// Framer configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LineConfig<'r> {
    /// Record delimiter.
    pub delimiter: Delimiter,
    /// Overflow handling.
    pub overflow: OverflowPolicy,
    /// Optional value masking applied before a record is returned.
    pub redaction: Option<Redaction<'r>>,
}

impl<'r> LineConfig<'r> {
    /// `delimiter`, [`OverflowPolicy::Truncate`], no redaction.
    #[must_use]
    pub const fn new(delimiter: Delimiter) -> Self {
        Self {
            delimiter,
            overflow: OverflowPolicy::Truncate,
            redaction: None,
        }
    }

    /// Sets the overflow policy.
    #[must_use]
    pub const fn with_overflow(self, overflow: OverflowPolicy) -> Self {
        Self { overflow, ..self }
    }

    /// Enables redaction.
    #[must_use]
    pub const fn with_redaction(self, redaction: Redaction<'r>) -> Self {
        Self {
            redaction: Some(redaction),
            ..self
        }
    }
}

impl Default for LineConfig<'_> {
    fn default() -> Self {
        Self::new(Delimiter::Lf)
    }
}

/// Per-record flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct RecordFlags {
    /// Bytes beyond capacity were discarded ([`OverflowPolicy::Truncate`]).
    pub truncated: bool,
    /// The record ended because capacity was reached; the line continues in the next record.
    pub split: bool,
    /// The record continues a line split by the previous record.
    pub continuation: bool,
    /// Emitted by [`LineFramer::flush`] without a delimiter.
    pub unterminated: bool,
    /// The record bytes (before redaction) are not valid UTF-8. A split or truncation can cut
    /// a multi-byte character and cause this.
    pub invalid_utf8: bool,
}

/// A framed record borrowed from the framer's buffer; valid until the next call that mutates
/// the framer. The delimiter is not included. `Debug` shows the length, not the content.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record<'a> {
    /// Sequence number (counts emitted records, wrapping).
    pub seq: u64,
    /// Timestamp of the chunk that delivered the record's first byte (or its delimiter).
    pub start_ms: u64,
    /// Timestamp of the chunk that completed the record.
    pub end_ms: u64,
    /// Record bytes after redaction.
    pub data: &'a [u8],
    /// Flags.
    pub flags: RecordFlags,
    /// Bytes discarded by truncation (saturating).
    pub discarded: u32,
    /// Values masked by redaction (saturating).
    pub redactions: u16,
}

impl<'a> Record<'a> {
    /// The record as `&str` if it is valid UTF-8 (after redaction).
    #[must_use]
    pub fn as_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.data).ok()
    }
}

impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("seq", &self.seq)
            .field("start_ms", &self.start_ms)
            .field("end_ms", &self.end_ms)
            .field("len", &self.data.len())
            .field("flags", &self.flags)
            .field("discarded", &self.discarded)
            .field("redactions", &self.redactions)
            .finish()
    }
}

enum Step {
    Consumed,
    Complete,
    SplitBefore,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Delimiter,
    Split,
    Flush,
}

/// Streaming line framer with an `N`-byte line buffer (RAM ≈ `N + 200` bytes, estimate).
///
/// Feed chunks with [`LineFramer::poll`] (pull) or [`LineFramer::feed`] (callback). The same
/// byte stream yields the same records (data and flags) however it is chunked; only the
/// timestamps follow the chunk times.
pub struct LineFramer<'r, const N: usize> {
    config: LineConfig<'r>,
    buf: [u8; N],
    len: usize,
    start_ms: Option<u64>,
    truncated: bool,
    discarded: u32,
    continuation: bool,
    pending_cr: bool,
    swallow_lf: bool,
    redact_open: bool,
    emitted: bool,
    seq: u64,
    diag: LineDiagnostics,
}

impl<'r, const N: usize> LineFramer<'r, N> {
    /// Creates a framer.
    ///
    /// # Errors
    ///
    /// [`Error::ZeroCapacity`] if `N == 0`.
    pub fn new(config: LineConfig<'r>) -> Result<Self, Error> {
        if N == 0 {
            return Err(Error::ZeroCapacity);
        }
        Ok(Self {
            config,
            buf: [0; N],
            len: 0,
            start_ms: None,
            truncated: false,
            discarded: 0,
            continuation: false,
            pending_cr: false,
            swallow_lf: false,
            redact_open: false,
            emitted: false,
            seq: 0,
            diag: LineDiagnostics::default(),
        })
    }

    /// Consumes bytes from `input` (received at `now_ms`) until a record completes or `input`
    /// is exhausted. Returns the bytes consumed and the record, if any; call again with the
    /// remaining input.
    ///
    /// With non-empty input the call always consumes at least one byte or returns a record
    /// (a [`OverflowPolicy::Split`] record is returned *before* consuming the byte that did
    /// not fit).
    pub fn poll(&mut self, input: &[u8], now_ms: u64) -> (usize, Option<Record<'_>>) {
        self.reset_if_emitted();
        let mut used = 0usize;
        while let Some(&b) = input.get(used) {
            match self.step(b, now_ms) {
                Step::Consumed => {
                    used += 1;
                    self.diag.bytes = self.diag.bytes.saturating_add(1);
                }
                Step::Complete => {
                    used += 1;
                    self.diag.bytes = self.diag.bytes.saturating_add(1);
                    return (used, Some(self.finish(End::Delimiter, now_ms)));
                }
                Step::SplitBefore => return (used, Some(self.finish(End::Split, now_ms))),
            }
        }
        (used, None)
    }

    /// Feeds a whole chunk, calling `on_record` for every completed record.
    pub fn feed<F: FnMut(Record<'_>)>(&mut self, input: &[u8], now_ms: u64, mut on_record: F) {
        let mut rest = input;
        // Each iteration consumes >= 1 byte or emits a non-empty record that frees the buffer,
        // so the loop runs at most 2 * input.len() + 1 times.
        while !rest.is_empty() {
            let (used, record) = self.poll(rest, now_ms);
            let emitted = record.is_some();
            if let Some(r) = record {
                on_record(r);
            }
            if used == 0 && !emitted {
                break;
            }
            rest = rest.get(used..).unwrap_or(&[]);
        }
    }

    /// Emits the partial line, if any, as an `unterminated` record (e.g. on an idle timeout or
    /// at the end of a capture). A held `\r` (CRLF mode) is emitted as data.
    pub fn flush(&mut self, now_ms: u64) -> Option<Record<'_>> {
        self.reset_if_emitted();
        if self.pending_cr {
            self.pending_cr = false;
            if !self.push_data(b'\r') {
                // Split policy with a full buffer: the held CR cannot be stored.
                self.discard_byte();
                self.diag.classify(b'\r');
            }
        }
        if self.len == 0 && !self.truncated && self.start_ms.is_none() {
            return None;
        }
        Some(self.finish(End::Flush, now_ms))
    }

    /// Counters so far.
    #[must_use]
    pub const fn diagnostics(&self) -> &LineDiagnostics {
        &self.diag
    }

    /// Configuration in use.
    #[must_use]
    pub const fn config(&self) -> &LineConfig<'r> {
        &self.config
    }

    /// Sequence number the next record will carry.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.seq
    }

    /// Bytes of the partial line currently buffered.
    #[must_use]
    pub const fn pending_len(&self) -> usize {
        if self.emitted {
            0
        } else {
            self.len
        }
    }

    /// Drops the partial line and all carry-over state. Counters and sequence are kept.
    pub fn reset(&mut self) {
        self.len = 0;
        self.start_ms = None;
        self.truncated = false;
        self.discarded = 0;
        self.continuation = false;
        self.pending_cr = false;
        self.swallow_lf = false;
        self.redact_open = false;
        self.emitted = false;
    }

    fn reset_if_emitted(&mut self) {
        if self.emitted {
            self.emitted = false;
            self.len = 0;
        }
    }

    fn mark_start(&mut self, now_ms: u64) {
        if self.start_ms.is_none() {
            self.start_ms = Some(now_ms);
        }
    }

    fn discard_byte(&mut self) {
        self.truncated = true;
        self.discarded = self.discarded.saturating_add(1);
        self.diag.discarded_bytes = self.diag.discarded_bytes.saturating_add(1);
    }

    /// Stores (or, when truncating, discards) a data byte. Returns `false` if the byte must
    /// wait for a split record to be emitted.
    fn push_data(&mut self, b: u8) -> bool {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        } else {
            match self.config.overflow {
                OverflowPolicy::Split => return false,
                OverflowPolicy::Truncate => self.discard_byte(),
            }
        }
        self.diag.classify(b);
        true
    }

    fn data_byte(&mut self, b: u8, now_ms: u64) -> Step {
        if !self.push_data(b) {
            return Step::SplitBefore;
        }
        self.mark_start(now_ms);
        Step::Consumed
    }

    fn delimiter_done(&mut self, bytes: u64, now_ms: u64) -> Step {
        self.diag.delimiter_bytes = self.diag.delimiter_bytes.saturating_add(bytes);
        self.mark_start(now_ms);
        Step::Complete
    }

    fn single(&mut self, b: u8, delimiter: u8, now_ms: u64) -> Step {
        if b == delimiter {
            self.delimiter_done(1, now_ms)
        } else {
            self.data_byte(b, now_ms)
        }
    }

    fn step(&mut self, b: u8, now_ms: u64) -> Step {
        match self.config.delimiter {
            Delimiter::Lf => self.single(b, b'\n', now_ms),
            Delimiter::Cr => self.single(b, b'\r', now_ms),
            Delimiter::Nul => self.single(b, 0, now_ms),
            Delimiter::Byte(d) => self.single(b, d, now_ms),
            Delimiter::CrLf => {
                if self.pending_cr {
                    if b == b'\n' {
                        self.pending_cr = false;
                        // The CR was counted in `bytes` when consumed; count both here.
                        return self.delimiter_done(2, now_ms);
                    }
                    // The held CR was data.
                    if !self.push_data(b'\r') {
                        return Step::SplitBefore;
                    }
                    self.mark_start(now_ms);
                    self.pending_cr = false;
                }
                if b == b'\r' {
                    self.pending_cr = true;
                    self.mark_start(now_ms);
                    return Step::Consumed;
                }
                self.data_byte(b, now_ms)
            }
            Delimiter::AnyNewline => {
                if self.swallow_lf {
                    self.swallow_lf = false;
                    if b == b'\n' {
                        self.diag.delimiter_bytes = self.diag.delimiter_bytes.saturating_add(1);
                        return Step::Consumed;
                    }
                }
                match b {
                    b'\r' => {
                        self.swallow_lf = true;
                        self.delimiter_done(1, now_ms)
                    }
                    b'\n' => self.delimiter_done(1, now_ms),
                    _ => self.data_byte(b, now_ms),
                }
            }
        }
    }

    fn finish(&mut self, end: End, now_ms: u64) -> Record<'_> {
        let len = self.len.min(N);
        let split = end == End::Split;
        let unterminated = end == End::Flush;
        let continuation = self.continuation;
        let truncated = self.truncated;
        let discarded = self.discarded;
        let start_ms = self.start_ms.unwrap_or(now_ms);
        let invalid_utf8 = self
            .buf
            .get(..len)
            .is_some_and(|d| core::str::from_utf8(d).is_err());

        let mut redactions = 0u16;
        let mut open = false;
        if let Some(redaction) = self.config.redaction {
            if let Some(data) = self.buf.get_mut(..len) {
                let outcome = redaction.apply(data, self.redact_open);
                redactions = outcome.values_masked;
                open = outcome.open_value;
            }
        }
        self.redact_open = split && open;

        let d = &mut self.diag;
        d.records = d.records.saturating_add(1);
        if truncated {
            d.overlong_records = d.overlong_records.saturating_add(1);
        }
        if split {
            d.split_records = d.split_records.saturating_add(1);
        }
        if unterminated {
            d.unterminated_records = d.unterminated_records.saturating_add(1);
        }
        if invalid_utf8 {
            d.invalid_utf8_records = d.invalid_utf8_records.saturating_add(1);
        }
        d.redacted_values = d.redacted_values.saturating_add(u32::from(redactions));

        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.continuation = split;
        self.truncated = false;
        self.discarded = 0;
        self.start_ms = None;
        self.emitted = true;

        Record {
            seq,
            start_ms,
            end_ms: now_ms,
            data: self.buf.get(..len).unwrap_or(&[]),
            flags: RecordFlags {
                truncated,
                split,
                continuation,
                unterminated,
                invalid_utf8,
            },
            discarded,
            redactions,
        }
    }
}

impl<const N: usize> fmt::Debug for LineFramer<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LineFramer")
            .field("capacity", &N)
            .field("config", &self.config)
            .field("pending_len", &self.pending_len())
            .field("next_seq", &self.seq)
            .field("diagnostics", &self.diag)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[derive(Debug, PartialEq, Eq)]
    struct Owned {
        data: Vec<u8>,
        flags: RecordFlags,
    }

    fn collect<const N: usize>(f: &mut LineFramer<'_, N>, chunks: &[&[u8]]) -> Vec<Owned> {
        let mut out = Vec::new();
        for (t, c) in chunks.iter().enumerate() {
            f.feed(c, t as u64, |r| {
                out.push(Owned {
                    data: r.data.to_vec(),
                    flags: r.flags,
                })
            });
        }
        out
    }

    fn data(v: &[Owned]) -> Vec<&[u8]> {
        v.iter().map(|o| o.data.as_slice()).collect()
    }

    #[test]
    fn zero_capacity_rejected() {
        assert_eq!(
            LineFramer::<0>::new(LineConfig::default()).err(),
            Some(Error::ZeroCapacity)
        );
    }

    #[test]
    fn lf_lines_and_partial_carry_over() {
        let mut f = LineFramer::<16>::new(LineConfig::default()).unwrap();
        let out = collect(&mut f, &[b"ab", b"c\nde", b"f\n\n"]);
        assert_eq!(data(&out), [&b"abc"[..], b"def", b""]);
        assert_eq!(f.diagnostics().records, 3);
        assert_eq!(f.diagnostics().delimiter_bytes, 3);
        assert_eq!(f.diagnostics().bytes, 9);
    }

    #[test]
    fn crlf_split_between_cr_and_lf() {
        let mut f = LineFramer::<16>::new(LineConfig::new(Delimiter::CrLf)).unwrap();
        let out = collect(&mut f, &[b"one\r", b"\ntwo\rx\r\n"]);
        assert_eq!(data(&out), [&b"one"[..], b"two\rx"]);
        assert_eq!(f.diagnostics().delimiter_bytes, 4);
    }

    #[test]
    fn any_newline_swallows_lf_across_chunks() {
        let mut f = LineFramer::<16>::new(LineConfig::new(Delimiter::AnyNewline)).unwrap();
        let out = collect(&mut f, &[b"a\r", b"\nb\nc\r\rd\n"]);
        // "\r\r" yields an empty record between "c" and "d".
        assert_eq!(data(&out), [&b"a"[..], b"b", b"c", b"", b"d"]);
    }

    #[test]
    fn nul_and_custom_byte() {
        let mut f = LineFramer::<8>::new(LineConfig::new(Delimiter::Nul)).unwrap();
        assert_eq!(data(&collect(&mut f, &[b"x\0yz\0"])), [&b"x"[..], b"yz"]);
        let mut f = LineFramer::<8>::new(LineConfig::new(Delimiter::Byte(b';'))).unwrap();
        assert_eq!(data(&collect(&mut f, &[b"a;b;"])), [&b"a"[..], b"b"]);
        let mut f = LineFramer::<8>::new(LineConfig::new(Delimiter::Cr)).unwrap();
        assert_eq!(data(&collect(&mut f, &[b"a\rb\r"])), [&b"a"[..], b"b"]);
    }

    #[test]
    fn truncate_at_boundaries() {
        // N = 4: lines of N - 1, N and N + 1 bytes.
        let mut f = LineFramer::<4>::new(LineConfig::default()).unwrap();
        let out = collect(&mut f, &[b"abc\nabcd\nabcde\n"]);
        assert_eq!(data(&out), [&b"abc"[..], b"abcd", b"abcd"]);
        assert!(!out[1].flags.truncated);
        assert!(out[2].flags.truncated);
        assert_eq!(f.diagnostics().overlong_records, 1);
        assert_eq!(f.diagnostics().discarded_bytes, 1);
    }

    #[test]
    fn split_at_boundaries() {
        let cfg = LineConfig::default().with_overflow(OverflowPolicy::Split);
        let mut f = LineFramer::<4>::new(cfg).unwrap();
        let out = collect(&mut f, &[b"abcd\nabcdefghij\n"]);
        assert_eq!(data(&out), [&b"abcd"[..], b"abcd", b"efgh", b"ij"]);
        assert!(!out[0].flags.split);
        assert!(out[1].flags.split && !out[1].flags.continuation);
        assert!(out[2].flags.split && out[2].flags.continuation);
        assert!(!out[3].flags.split && out[3].flags.continuation);
        assert_eq!(f.diagnostics().split_records, 2);
    }

    #[test]
    fn poll_contract_split_returns_before_consuming() {
        let cfg = LineConfig::default().with_overflow(OverflowPolicy::Split);
        let mut f = LineFramer::<2>::new(cfg).unwrap();
        let (used, r) = f.poll(b"abc", 7);
        assert_eq!(used, 2);
        assert_eq!(r.map(|r| r.data.len()), Some(2));
        let (used, r) = f.poll(b"c", 8);
        assert_eq!((used, r.is_none()), (1, true));
        assert_eq!(f.pending_len(), 1);
        assert_eq!(f.poll(b"", 9).0, 0);
    }

    #[test]
    fn flush_partial_and_held_cr() {
        let mut f = LineFramer::<8>::new(LineConfig::new(Delimiter::CrLf)).unwrap();
        assert!(f.flush(0).is_none());
        let (used, r) = f.poll(b"abc\r", 5);
        assert_eq!((used, r.is_none()), (4, true));
        let r = f.flush(9).unwrap();
        assert_eq!(r.data, b"abc\r");
        assert!(r.flags.unterminated);
        assert_eq!((r.start_ms, r.end_ms), (5, 9));
        assert!(f.flush(10).is_none());
    }

    #[test]
    fn sequence_timestamps_and_utf8() {
        let mut f = LineFramer::<16>::new(LineConfig::default()).unwrap();
        let mut seen = Vec::new();
        f.feed(b"h\xC3", 100, |r| seen.push((r.seq, r.start_ms, r.end_ms)));
        f.feed(b"\xA9\n\xFF\n", 200, |r| {
            seen.push((r.seq, r.start_ms, r.end_ms));
        });
        assert_eq!(seen, [(0, 100, 200), (1, 200, 200)]);
        // "h\u{e9}" is valid UTF-8; "\xFF" is not.
        assert_eq!(f.diagnostics().invalid_utf8_records, 1);
        assert_eq!(f.diagnostics().ff_bytes, 1);
        assert_eq!(f.next_seq(), 2);
    }

    #[test]
    fn redaction_before_emission_and_across_split() {
        const P: &[&[u8]] = &[b"password="];
        let r = Redaction::new(P).unwrap();
        let cfg = LineConfig::default()
            .with_overflow(OverflowPolicy::Split)
            .with_redaction(r);
        let mut f = LineFramer::<12>::new(cfg).unwrap();
        // "password=" (9) + "abcdefgh" (8) = 17 bytes > 12: the value continues in the split.
        let out = collect(&mut f, &[b"password=abcdefgh ok\n"]);
        assert_eq!(data(&out), [&b"password=***"[..], b"***** ok"]);
        assert_eq!(f.diagnostics().redacted_values, 1);
    }

    #[test]
    fn debug_hides_content() {
        let mut f = LineFramer::<16>::new(LineConfig::default()).unwrap();
        let (_, r) = f.poll(b"secret\n", 0);
        let s = std::format!("{:?}", r.unwrap());
        assert!(!s.contains("secret"));
        assert!(s.contains("len: 6"));
    }
}
