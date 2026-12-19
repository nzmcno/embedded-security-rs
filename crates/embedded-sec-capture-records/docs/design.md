# Design

## Problem

Bounded capture metadata logging and classic pcap export/import on `no_std`
targets without heap or `std::io`. See `../../../specifications/capture-records.md`.

## Non-goals

pcapng; live capture; packet dissection; repairing malformed files; pre-2.4
or vendor pcap variants.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (details and URLs in the specification):

- `pcap-file` 3.0.0 (MIT): no `#![no_std]` in `lib.rs`; `PcapWriter<W: Write>` on `std::io::Write`; MSRV 1.85.
- `pcap-parser` 0.17.0 (MIT/Apache-2.0): no `#![no_std]` declaration; `nom`-based reader; writing only via experimental allocating `serialize` feature.
- `pcap` 2.5.0: libpcap bindings for hosted OSes.
- Negative search on crates.io for an allocation-free no_std pcap writer; absence not proven.

Decision: CREATE.

## Public API

| Item | Purpose |
|---|---|
| `LinkType`, `LinkTypeField` | registry values with `Other(u16)` (decoding is canonical; `PartialEq`/`Eq`/`Hash` compare the registry value, so a hand-built `Other(1)` equals `Ethernet`; `canonical()` normalises before `match`); 32-bit field codec with FCS length |
| `Timestamp` | u32 seconds + nanoseconds, caller-supplied |
| `Endianness`, `TimestampResolution` | file byte order; µs/ns magic |
| `PcapHeader`, `RecordHeader` | 24/16-byte codecs |
| `ByteSink`, `SliceSink`, `BufferFull`, `EmbeddedIoSink` | output seam (dependency inversion at the adapter boundary) |
| `PcapWriter<S>` | streaming writer: `new`, `resume`, `write_packet`, `write_record` |
| `PcapReader<'a>`, `PcapRecord<'a>`, `ReadLimits` | lazy fused iterator |
| `validate_pcap`, `PcapSummary` | whole-slice validation and counters |
| `CaptureRecordMeta`, `Direction` | metadata-only record with 28-byte codec |
| `Error`, `WriteError<E>` | typed errors |

`ByteSink` is an in-crate trait rather than `embedded_io::Write` so the core has
no dependencies and the "write all or fail + optional capacity" contract that
makes record writes atomic is explicit. `embedded-io` is supported through an
adapter that loops over `write` itself (0.6.1's provided `write_all` panics on
`Ok(0)`).

## Input/output formats

- File header (draft-ietf-opsawg-pcap §4): magic, 2, 4, reserved×2 (written 0,
  ignored on read), SnapLen (≠ 0), LinkType field (low 16 bits link type,
  bit 26 FCS-present, bits 28..31 FCS words, bits 16..25 and 27 reserved).
- Record header (§5): seconds, sub-second (µs or ns per magic), captured length,
  original length. No padding between records.
- Metadata record: 28 bytes LE, documented in `src/meta.rs`.

## Invariants

- Writer: `captured_len = min(data.len(), snaplen)`, `original_len >= data.len()`
  (else `OriginalBelowCaptured`), so `original_len >= captured_len`.
- Writer: capacity checked before writing when the sink reports it; counters
  update only after a fully successful record.
- Reader: never indexes outside the input; `captured_len <= snaplen` and
  `<= max_caplen`; at most `max_records` items; fused after an error;
  `offset()` points at the failing record.
- Metadata decode accepts only canonical encodings (encode(decode(b)) == b).

## Resource limits (estimates)

See README. No allocation, constant stack, loops bounded by input length and
`max_records`.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, implements `Display` and
`core::error::Error`; no payload bytes. `WriteError<E>` wraps sink errors and
distinguishes "nothing written" (capacity/format) from sink failures.

## Dependencies and features

Default: none. `alloc` (Vec sink), `std` (implies alloc), `embedded-io`
(optional `embedded-io = "0.6.1"`, no default features). No dependency on other
packages in this repository.

## Threat model

Adversarial files: oversize caplen, truncated tails, record floods, odd magic
numbers, reserved bits. Mitigated by checked arithmetic, `get`-based slicing,
limits, and fusing. Debug output of records, readers, writers and sinks prints
lengths only, never packet bytes. Metadata records exclude payloads and
addresses; RSSI/channel/timing can still be sensitive in some contexts.

## Open questions

- Should a lenient reader mode accept 2.2/2.3 files or non-zero reserved bits?
- Should `PcapWriter` offer a `flush` passthrough for sinks that need it?
- Upgrade the adapter to embedded-io 0.7 (MSRV 1.81) once its API is checked.
