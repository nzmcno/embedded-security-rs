# embedded-sec-pcapng-stream

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Allocation-free, bounded reading and minimal writing of **pcapng** capture
files for `no_std` targets. It lets authorized diagnostic firmware (e.g. on
an ESP32-S3) export received frames in a format Wireshark and other desktop
tools open directly, and lets device or host tools validate and inspect a
supplied pcapng file without a heap and without panicking on crafted input.
Receive-only / supplied-data analysis; no capture, injection or decryption.

Classic libpcap (`.pcap`) is not handled here (see
`crates/embedded-sec-capture-records`).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Format reference | IETF `draft-ietf-opsawg-pcapng-06` (Sept. 2026) |
| Runtime dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no effect in 0.1.0 |
| `std` | no | implies `alloc`; links `std`, no API change in 0.1.0 |

## What it does

- **`SliceReader<'a, MAX_IF>`**: lazy iterator over a complete `&[u8]`,
  yielding `Result<Block<'a>, Error>`; stops after the first error.
- **`StreamParser<MAX_IF>`**: incremental parser over a caller-managed
  buffer. `parse_next(&buf)` returns `Parsed::Block { block, consumed }` or
  `Parsed::NeedMore(n)` where `n` is the minimum *total* buffer length
  needed. It never copies input; state changes only on success.
- Typed views: Section Header (byte-order detection for both endiannesses,
  version, Section Length incl. -1), Interface Description (link type,
  snaplen, `if_tsresol`, `if_tsoffset`), Enhanced Packet (interface ID,
  64-bit timestamp, captured/original length, data, options, `epb_flags`),
  Simple Packet, Name Resolution (bounded record iteration, names),
  Interface Statistics, Decryption Secrets (**type and lengths only**), and
  `Unknown` for custom/obsolete/experimental/local-use blocks (type, length,
  body).
- Validation: total length >= 12, multiple of 4, <= `Limits::max_block_len`,
  trailing length equals leading length, payload + padding fits the block,
  option TLVs bounded by `Limits::max_options`, `opt_endofopt` rules,
  NRB records bounded by `Limits::max_name_records`, interface IDs checked
  against a fixed-capacity per-section interface table.
- Timestamps: `if_tsresol` (power of 10 or 2) and `if_tsoffset` converted to
  nanoseconds since 1970 with overflow checks (`Error::TimestampOverflow`).
- **`writer`**: little-endian SHB (v1.0, Section Length -1), IDB (optional
  `if_tsresol`) and EPB (no options) into `&mut [u8]`, returning octets
  written; zero padding; `BufferTooSmall { needed }` without partial writes.

## Example

```rust,ignore
use embedded_sec_pcapng_stream::{writer, Block, Parsed, SliceReader, StreamParser, TsResolution};

// Write.
let mut buf = [0u8; 256];
let mut n = writer::write_section_header(&mut buf)?;
n += writer::write_interface_description(&mut buf[n..], 1 /* Ethernet */, 0, Some(TsResolution::NANOSECONDS))?;
n += writer::write_enhanced_packet(&mut buf[n..], 0, 1_000, 60, &frame)?;

// Read a complete slice.
for block in SliceReader::<4>::new(&buf[..n]) {
    if let Block::EnhancedPacket(p) = block? {
        let _ns = p.timestamp_ns()?;
    }
}

// Read incrementally from a UART/USB receive buffer.
let mut parser = StreamParser::<4>::new();
match parser.parse_next(&rx[..filled])? {
    Parsed::Block { block, consumed } => { /* use block, then drop `consumed` octets */ }
    Parsed::NeedMore(total) => { /* receive until `filled >= total` */ }
}
```

See `examples/summarize.rs`.

## Resource use (estimates, not measurements)

- No heap. `StreamParser<MAX_IF>`: `MAX_IF * size_of::<InterfaceInfo>()`
  (about 16 octets each) + about 16 octets; `MAX_IF = 8` is roughly
  150 octets. `SliceReader` adds a slice and two words.
- Stack: small, constant; no recursion.
- Work: O(block length) per block, bounded by `max_block_len`
  (default 256 KiB), `max_options` (default 64) and `max_name_records`
  (default 256). The streaming caller's buffer must hold one whole block;
  choose `max_block_len` no larger than that buffer.

## Limitations and unsupported cases

- Strict option parsing: bytes after `opt_endofopt`, unpadded options and
  custom options shorter than 4 octets are errors (some real-world writers
  may be rejected). A missing `opt_endofopt` is accepted (draft 3.5).
- SHB major version other than 1, or minor other than 0/2, is an error;
  skipping such sections is not supported. No error recovery.
- Section Length is parsed but not checked against the actual section.
- Padding octets are not required to be zero on input.
- Duplicate `if_tsresol`/`if_tsoffset`: the first occurrence is used.
- SPB data length is `min(original, snaplen)`; extra octets before the
  trailer are ignored.
- Original length smaller than captured length is reported, not rejected.
- Writer: little endian only; no options other than `if_tsresol`; no NRB,
  ISB, DSB, SPB or custom blocks; interface IDs are not cross-checked.
- Packet data is exposed as a borrowed slice by design; apply redaction
  (e.g. a capture-redaction package) before exporting captures.

## Reused crates vs. new code

All parsing and writing code is new and dependency-free, written from the
IETF draft. Existing crates were evaluated (2026-12-19): `pcap-parser`
0.17.0 (MIT/Apache-2.0, nom-based, std + `Vec` options, recommended on
hosts), `pcap-file` 3.0.0 (std I/O), `pcapng` 1.0.0, `pcapng-writer` 0.1.0,
`pcarp` 2.0.0, `pcapng-lib` 0.1.1 — none are `no_std`/allocation-free. See
`docs/design.md` and `specifications/pcapng-stream.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
