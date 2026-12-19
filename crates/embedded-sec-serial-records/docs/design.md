# Design

## Problem

Bounded framing of serial byte streams into records with sequence numbers and timestamps,
secret masking before emission, link diagnostics, and streaming SLIP/COBS decoding with error
reporting. See `../../specifications/serial-records.md`.

## Non-goals

UART/USB drivers, baud detection by sampling, regex, log normalisation, SLIP/COBS encoding.

## Evidence of gap (links, date checked)

2026-12-19: `cobs` 0.4.0 covers the COBS state machine (WRAP); `cobs` 0.5.x exceeds MSRV;
`corncobs` is MPL-2.0; `serial-line-ip` 0.5.0 requires a leading END and has no resync/counters;
`slip-codec` is std-only; no no_std line framer with overflow policy/redaction/diagnostics found.

## Public API

- `LineFramer<'r, N>`: `new`, `poll` (pull), `feed` (callback), `flush`, `diagnostics`,
  `config`, `next_seq`, `pending_len`, `reset`. `LineConfig`, `Delimiter`, `OverflowPolicy`,
  `Record`, `RecordFlags`.
- `Redaction<'r>`: `new`, `with_terminators`, `with_mask`, `ascii_case_insensitive`, `apply`;
  `RedactOutcome`.
- `LineDiagnostics` (`garbage_permille`, `baud_mismatch_suspected`), `TrafficMonitor`,
  `TrafficStats`.
- `SlipDecoder<N>` / `CobsDecoder<N>`: `new`, `new_unsynced`, `poll`, `stats`, `reset`;
  `FrameEvent`, `Frame`, `FrameStats`, `FrameError`.

The pull API is the primitive; `feed` is a loop over `poll`. Returned records/frames borrow the
internal buffer, which is cleared lazily at the next call (an `emitted` flag), so no copy is
needed and the borrow checker enforces validity.

## Input/output formats

Byte chunks + caller ms timestamp. Records exclude delimiters. `Record`/`Frame` `Debug` print
lengths only.

## Invariants

- Chunk invariance: records (data + flags) depend only on the byte sequence.
- `poll` progress: non-empty input → ≥ 1 byte consumed or an event returned; a split record is
  returned before consuming the byte that did not fit, and is never empty (N ≥ 1 enforced).
- Each data byte is classified exactly once (held CRLF `\r` is classified when its role is known).
- No panics: all buffer access via `get`/`get_mut`; counters saturate; sequence numbers wrap.

## Resource limits (estimates)

See README. Redaction limits: 16 patterns, 64 bytes each.

## Error model

`Error` for construction (`ZeroCapacity`, `EmptyPattern`, `TooManyPatterns`, `PatternTooLong`,
`InvalidWindow`). `FrameError` in-band for frame decoders (`Overflow`, `AbortedEscape`,
`CobsInvalid`); decoders have already resynchronised when they report one.

## Dependencies and features

Optional `cobs` 0.4 (feature `cobs`, `default-features = false`; transitive `thiserror` 2,
no_std). Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Threat model

The device under test may be hostile: arbitrary/oversized lines, escape storms, NUL floods,
non-monotonic clocks from a faulty adapter. Mitigations: fixed buffers, bounded per-byte work,
saturating counters, regression counting, redaction before emission, redacting `Debug`.
Residual risk: secrets not introduced by a configured pattern, and patterns straddling a split
boundary, are not masked.

## Open questions

- `embedded-io`/`embedded-io-async` adapter feature (`Read` → `feed`) — deferred to an adapter
  package to keep this crate dependency-free.
- Sliding-window burst rate with a small ring buffer.
- Optional multi-byte custom delimiters.
