# embedded-sec-serial-records

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free processing of serial (UART / USB CDC) byte streams for authorized
device assessment and diagnostics: a streaming line framer that turns arbitrarily split chunks
into sequenced, timestamped records; best-effort masking of obvious secrets (e.g. the value
after `password=`) *before* a record leaves the framer; link diagnostics (overlong lines,
binary garbage, a labelled baud-mismatch heuristic, idle gaps, burst rate); and streaming SLIP
(RFC 1055) and COBS frame decoders that report framing errors instead of dropping data silently.

The crate processes bytes, not hardware. Baud rate, parity, flow control and the UART/USB
peripheral are adapter concerns. It runs the same on a device (e.g. ESP32-S3 reading a lab
target's console) or on a host replaying a capture; the host/device role is the caller's.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc` |
| `cobs` | no | `CobsDecoder<N>` via `cobs = "0.4"` (`default-features = false`, no_std) |

## Example

```rust,ignore
use embedded_sec_serial_records::{Delimiter, LineConfig, LineFramer, Redaction, TrafficMonitor};

const SECRETS: &[&[u8]] = &[b"password=", b"psk="];
let config = LineConfig::new(Delimiter::CrLf).with_redaction(Redaction::new(SECRETS)?);
let mut framer = LineFramer::<256>::new(config)?;
let mut traffic = TrafficMonitor::new(1_000, 1_000)?;

// For each chunk delivered by the UART adapter:
traffic.observe(chunk.len(), now_ms);
framer.feed(chunk, now_ms, |record| {
    // record.seq, record.start_ms, record.end_ms, record.data (masked), record.flags
});

// Pull style, no closure:
let (used, maybe_record) = framer.poll(chunk, now_ms);

let d = framer.diagnostics();
if d.baud_mismatch_suspected(64, 300) { /* heuristic: check link settings */ }
```

SLIP / COBS:

```rust,ignore
let mut slip = SlipDecoder::<512>::new_unsynced()?;   // discard until first END
let mut rest = chunk;
while !rest.is_empty() {
    let (used, event) = slip.poll(rest);
    match event {
        Some(FrameEvent::Frame(f)) => { /* f.data, f.seq, f.invalid_escapes */ }
        Some(FrameEvent::Error(e)) => { /* FrameError::Overflow / AbortedEscape / CobsInvalid */ }
        _ => {}
    }
    rest = &rest[used..];
}
```

See `examples/uart_log.rs`.

## Resource use (estimates, not measurements)

- `LineFramer<N>` ≈ N + ~200 bytes; `SlipDecoder<N>` / `CobsDecoder<N>` ≈ N + ~64 bytes;
  `TrafficMonitor` ≈ 112 bytes. No heap.
- Work: O(1) per byte for framing/decoding; redaction O(record length × Σ pattern lengths) per
  record, bounded by 16 patterns × 64 bytes.

## Limitations and unsupported cases

- Redaction is literal-prefix only (no regex), best effort. With `OverflowPolicy::Split`, a
  *pattern* straddling a split boundary is not detected (an already-open value is continued
  correctly). Use `Truncate` when masking must be reliable — discarded bytes are never emitted.
- The baud-mismatch signal is a heuristic over 0x00/0xFF ratios; binary protocols trigger it.
- Burst rate uses tumbling windows (can under-report a sliding-window peak).
- Records are borrowed from the framer buffer and valid until the next mutating call.
- No SLIP/COBS encoders (receive/analysis only). SLIP `ESC END` is treated as an abort.
- Multi-byte delimiters other than CRLF are not supported.

## Reused crates vs. new code

- COBS decoding: **reused** — `cobs` 0.4 (`DecoderState::feed`); this crate adds the bounded
  buffer, overflow, resync and counters.
- SLIP: new, from RFC 1055 (`serial-line-ip` requires a leading END and lacks resync/error
  counters; `slip-codec` is std-only).
- Line framing, redaction, diagnostics: new (no no_std candidate found; see
  `../../specifications/serial-records.md`).

## License

Licensed under either of MIT or Apache-2.0 at your option.
