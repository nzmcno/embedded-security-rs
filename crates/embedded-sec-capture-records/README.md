# embedded-sec-capture-records

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded capture records for embedded, authorized assessment and diagnostics
firmware: a metadata-only record type for logs that must not keep packet bytes,
and an allocation-free classic pcap (libpcap 2.4) streaming writer plus a
bounded, zero-copy reader/validator. Output goes into caller-owned buffers
(chunked streaming), a `Vec<u8>`, or an `embedded_io::Write`, so frames captured
on a microcontroller can be opened later in standard offline tools.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, unverified) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | `ByteSink` for `alloc::vec::Vec<u8>` |
| `std` | no | implies `alloc` |
| `embedded-io` | no | `EmbeddedIoSink<W: embedded_io::Write>` adapter (embedded-io 0.6.1) |

## Example

```rust,ignore
use embedded_sec_capture_records::{
    LinkType, PcapHeader, PcapWriter, SliceSink, Timestamp, WriteError,
};

let mut chunk = [0u8; 2048];
let header = PcapHeader::new(LinkType::Ieee80211Radiotap, 512)?; // snaplen 512
let mut writer = PcapWriter::new(SliceSink::new(&mut chunk), header)?;

let ts = Timestamp::from_unix_micros(now_us)?;          // caller supplies time
match writer.write_record(ts, &frame, frame_len_on_air) {
    Ok(_) => {}
    Err(WriteError::InsufficientCapacity { .. }) => {
        flush(writer.sink().filled());                   // to flash / UART / USB
        writer.sink_mut().clear();                       // then retry the record
    }
    Err(e) => return Err(e.into()),
}
```

Reading untrusted input:

```rust,ignore
use embedded_sec_capture_records::{PcapReader, ReadLimits};

let reader = PcapReader::new(bytes, ReadLimits::new(4096, 10_000))?;
for record in reader {
    let record = record?;            // stops at the first error
    inspect(record.header, record.data);
}
```

See `examples/chunked_pcap.rs` for a complete host example.

## Resource use (estimates, not measurements)

- No heap anywhere in the default build. Stack: a 24-byte or 16-byte header
  array per call.
- `PcapWriter<SliceSink>`: ~48 bytes on a 32-bit target plus the caller's chunk
  buffer. Choose a chunk of at least `16 + snaplen` bytes so every record fits an
  empty chunk.
- `PcapReader`: ~48 bytes on a 32-bit target. Work is O(input length), bounded
  by `ReadLimits::max_records`.
- `CaptureRecordMeta`: 28 bytes encoded, ~32 bytes in memory.

## Limitations and unsupported cases

- Classic pcap 2.4 only. No pcapng, no pre-2.4 files, no vendor magic variants
  (e.g. 0xA1B2CD34).
- Reader rejects (does not repair) files with non-zero reserved LinkType bits or
  an FCS length without its "present" bit; draft-ietf-opsawg-pcap says readers
  SHOULD treat reserved bits as errors.
- Records with original length < captured length are tolerated by the reader and
  counted in `PcapSummary::original_below_captured`; the writer never produces them.
- Microsecond files truncate the nanosecond part of `Timestamp`.
- 32-bit unsigned seconds: timestamps after 2106-02-07 are rejected.
- With sinks that do not report capacity (e.g. `EmbeddedIoSink`), a sink error
  in the middle of a record leaves a partial record in the destination.
- `EmbeddedIoSink` does not flush; call `inner_mut().flush()` yourself.
- The library does not decide what may be captured; only process traffic you are
  authorized to capture, and consider `embedded-sec-capture-redaction` before export.

## Reused crates vs. new code

- Reused: `embedded-io` (optional trait only).
- New: pcap codecs, writer, reader, metadata record. Existing crates
  (`pcap-file` 3.0.0, `pcap-parser` 0.17.0, `pcap` 2.5.0) are std/alloc-based
  or live-capture bindings; see `docs/design.md` and
  `../../specifications/capture-records.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
