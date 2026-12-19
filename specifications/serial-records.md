# Specification: embedded-sec-serial-records

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE (line framer, diagnostics, redaction, SLIP decoder) + WRAP (`cobs` 0.4 streaming state machine, optional feature) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-17 |

## Problem

Serial consoles (UART, USB CDC) of devices under authorized assessment emit logs and framed
binary protocols. Analysts and on-device diagnostic firmware need to turn arbitrary byte chunks
(as delivered by a UART driver, split at arbitrary points) into bounded records with sequence
numbers and timestamps, mask obvious secrets (e.g. `password=` values) before records are stored
or exported, and get diagnostics that hint at link problems (overlong lines, binary garbage,
probable baud mismatch, idle gaps, burst rate). Binary protocols framed with SLIP (RFC 1055) or
COBS need streaming bounded decoders that report framing errors instead of silently dropping.

## Non-goals

- No UART/USB hardware access, baud configuration or flow control (adapter concern). The crate
  processes bytes; it is equally usable on the device (ESP32-S3 reading its own or a target's
  UART) or on a host analysing a capture. Host vs device role is the caller's.
- No regex engine, no general log parsing/normalisation (see `log-normalize` capability).
- No encoding/transmit side (SLIP/COBS encoders) — decode/analysis only.
- Redaction is a best-effort literal-prefix masker, not a DLP guarantee.

## Evidence of gap

Checked 2026-12-19 (crates.io API, GitHub raw sources). Negative results are not proof of
absence. Queries: `slip`, `cobs`, `line framing`, `serial framing`, `uart log`,
`line splitter no_std`.

| Crate | Version | URL | License | no_std | What it does | Missing / issue |
|---|---|---|---|---|---|---|
| cobs | 0.4.0 (2025-06-21) | https://github.com/jamesmunns/cobs.rs/blob/v0.4.0/src/dec.rs | MIT OR Apache-2.0 | yes (`#![no_std]`; `default = ["std"]`, use `default-features = false`) | COBS encode/decode incl. a byte-wise streaming `DecoderState::feed` state machine | Nothing missing for the decode state machine → **WRAP** behind feature `cobs`. Gap filled here: bounded frame buffer, overflow handling, resync, error counters |
| cobs | 0.5.1 (2026-03-03) | https://github.com/jamesmunns/cobs.rs | MIT OR Apache-2.0 | yes | same, adds `heapless` | `rust-version = 1.87`, edition 2024 → exceeds MSRV 1.81; hence the `0.4` pin |
| corncobs | 0.1.4 | https://github.com/cbiffle/corncobs/ | MPL-2.0 | yes | COBS | File-level copyleft → not used (BLOCKED_LICENSE without review) |
| serial-line-ip | 0.5.0 (2021-03-26) | https://github.com/mvertescher/serial-line-ip-rs/blob/master/src/decoder.rs | MIT OR Apache-2.0 | yes | SLIP encode/decode | Decoder *requires* a leading END (`BadHeaderDecode`, "TODO: decode partial headers"), errors on empty input, does not reset `header_found` between packets, no overflow/resync/error counters, unmaintained since 2021 → not suitable for streaming diagnostics |
| slip-codec | 0.4.0 | https://github.com/jmaygarden/slip-codec | MIT | no (`std::io::Read/Write`) | SLIP codec | Host-only |
| (line framers) | — | queries above | — | — | No no_std streaming line framer with overflow policy, redaction and diagnostics found | CREATE |

Decision: **CREATE** the line framer, redaction, byte/traffic diagnostics and the SLIP decoder
(RFC 1055 is a ~2-page algorithm; implemented independently). **WRAP** `cobs = "0.4"`
(`default-features = false`, optional feature `cobs`) for COBS.

Specifications consulted: RFC 1055 (SLIP, https://www.rfc-editor.org/rfc/rfc1055),
S. Cheshire and M. Baker, "Consistent Overhead Byte Stuffing", IEEE/ACM Transactions on
Networking 7(2), 1999 (http://www.stuartcheshire.org/papers/COBSforToN.pdf).

## Public API (sketch)

```rust,ignore
pub enum Delimiter { Lf, CrLf, Cr, Nul, AnyNewline, Byte(u8) }
pub enum OverflowPolicy { Truncate, Split }
pub struct Redaction<'r>;   // new(patterns) -> Result; with_terminators, with_mask, ascii_case_insensitive; apply()
pub struct LineConfig<'r>;  // new(delimiter).with_overflow(..).with_redaction(..)
pub struct LineFramer<'r, const N: usize>;
impl LineFramer {
    pub fn new(LineConfig) -> Result<Self, Error>;
    pub fn poll(&mut self, input: &[u8], now_ms: u64) -> (usize, Option<Record<'_>>); // pull API
    pub fn feed(&mut self, input: &[u8], now_ms: u64, f: impl FnMut(Record<'_>));    // callback API
    pub fn flush(&mut self, now_ms: u64) -> Option<Record<'_>>;
    pub fn diagnostics(&self) -> &LineDiagnostics;
}
pub struct Record<'a> { seq, start_ms, end_ms, data: &'a [u8], flags: RecordFlags, discarded, redactions }
pub struct TrafficMonitor;  // observe(len, now_ms) -> idle gaps, longest gap, burst window max, regressions
pub struct SlipDecoder<const N: usize>;      // poll(input) -> (usize, Option<FrameEvent<'_>>)
#[cfg(feature = "cobs")] pub struct CobsDecoder<const N: usize>; // same shape, wraps cobs::DecoderState
pub enum FrameEvent<'a> { Frame(Frame<'a>), Error(FrameError) }
```

## Input/output formats

Input: arbitrary byte chunks plus a caller-supplied monotonic timestamp in milliseconds per
chunk. Output: records/frames borrowed from the decoder's internal `[u8; N]` buffer, valid until
the next call that mutates the decoder.

## Invariants

- `poll` with non-empty input either consumes ≥ 1 byte or returns a record/frame; feeding the same
  stream with any chunking yields the same sequence of records (data and flags; timestamps follow
  the chunk times).
- A record never exceeds `N` bytes; `N == 0` is rejected at construction.
- Redaction runs before a record is returned; masked bytes never leave the framer unmasked
  (except for documented split-boundary limitation below).
- Counters saturate; no panics; bounded work per byte (redaction: O(N · Σ|pattern|) per record).

## Redaction semantics

For each caller pattern (literal bytes, optional ASCII case-insensitivity), every occurrence in
a record has the following value — bytes up to the next terminator (default space or tab) or the
end of the record — replaced by the mask byte (default `*`). With `OverflowPolicy::Split`, a value
that runs to the end of a split record continues to be masked at the start of the next record.
**Limitation:** a *pattern* that itself straddles a split boundary is not detected; use
`OverflowPolicy::Truncate` (discarded bytes are never emitted) when redaction must be reliable.

## Diagnostics

Byte classes counted over data bytes: NUL, 0xFF, other ASCII control (excluding TAB/CR/LF,
including DEL), bytes ≥ 0x80. Records failing `core::str::from_utf8` are counted. The
**baud-mismatch heuristic** reports the permille of NUL+0xFF bytes; a high ratio *suggests* a
wrong baud rate or line idle/break conditions — it is a heuristic, not a detection.
`TrafficMonitor` counts idle gaps ≥ threshold, the longest gap, clock regressions and the maximum
byte count in tumbling windows (burst rate).

## SLIP decoding rules (RFC 1055)

END 0xC0, ESC 0xDB, ESC_END 0xDC, ESC_ESC 0xDD. END terminates a frame; empty frames (END END)
are counted and skipped. ESC ESC_END → 0xC0, ESC ESC_ESC → 0xDB. ESC followed by another byte is a
protocol violation: per RFC 1055's guidance the byte is kept and the frame flags
`invalid_escapes`. ESC followed by END aborts the frame (`FrameError::AbortedEscape`) — a
diagnostic choice, documented. Overflow discards until the next END and reports
`FrameError::Overflow{discarded}`. `new_unsynced()` discards bytes until the first END (attach
mid-stream).

## Resource limits (estimates)

`LineFramer<N>` ≈ N + ~150 bytes; `SlipDecoder<N>`/`CobsDecoder<N>` ≈ N + ~64 bytes;
`TrafficMonitor` ≈ 96 bytes.

## Error model

`Error` (construction): `ZeroCapacity`, `EmptyPattern`, `TooManyPatterns`, `PatternTooLong`,
`InvalidWindow`. `FrameError` (stream events): `Overflow{discarded}`, `AbortedEscape`,
`CobsInvalid`. All `#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`.

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved |
| `std` | no | implies `alloc` |
| `cobs` | no | enables `CobsDecoder` via `cobs = "0.4"`, `default-features = false` (pulls `thiserror` 2, no_std) |

## Licensing rationale

Own code MIT OR Apache-2.0. `cobs` is MIT OR Apache-2.0 (checked at v0.4.0 Cargo.toml).
`thiserror` (transitive) MIT OR Apache-2.0. MPL-2.0 `corncobs` deliberately not used.

## Threat model

Adversarial byte streams (devices under test may be hostile): panics, unbounded buffering,
counter overflow, secret leakage via logs/`Debug`. Mitigations: fixed buffers, saturating counters,
redacting `Debug` for records/frames/decoders, redaction before emission.

## Synthetic examples

- `b"boot ok\r\nuser=admin password=hunter2 x\r\n"` split at every possible point.
- SLIP `C0 01 DB DC 03 C0` → frame `01 C0 03`.
- COBS `03 11 22 02 33 00` → frame `11 22 00 33` (hand-derived from the algorithm).

## Acceptance cases

Chunk-split invariance; CRLF split between CR and LF; truncate vs split at N-1/N/N+1; flush of a
partial line; redaction at record start/end/after split; SLIP escape errors, aborts, overflow,
unsynced start; COBS invalid frames and overflow; baud heuristic on all-0xFF input; traffic idle
gap and clock regression.

## Validation status

NOT_RUN.
