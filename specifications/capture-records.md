# Specification: embedded-sec-capture-records

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-04 |
| Date | 2026-12-19 |

## Problem

Embedded assessment firmware (ESP32-S3 first) needs to (a) log bounded capture
*metadata* (timestamp, link type, captured/original length, direction, radio
channel, RSSI) without storing payloads, and (b) export selected frames in the
classic libpcap file format so that offline tools can open them. Neither may use
a heap, `std::io`, or a filesystem: output goes into caller-owned RAM chunks that
firmware later flushes to flash, UART or USB, or into an `embedded-io` writer.
Offline tooling (and on-device self-checks) also needs a bounded, panic-free
reader/validator for classic pcap byte slices.

## Non-goals

- pcapng (backlog item `pcapng-stream`, P1).
- Capturing packets, driving radios or interfaces (adapters live elsewhere).
- Dissecting packet contents (see `capture-redaction` for header-aware redaction).
- Rewriting or "fixing" malformed input files.
- Old pcap versions before 2.4 (swapped length fields) and vendor variants
  (Kuznetzov/"modified" pcap magic 0xA1B2CD34, Navtel, etc.).

## Evidence of gap

Checked 2026-12-19 via the crates.io API (`/api/v1/crates/<name>/<version>` and
`/dependencies`) and docs.rs source views. Negative results are not proof of
absence.

| Crate | Version | URL | License | no_std | Notes / what is missing |
|---|---|---|---|---|---|
| `pcap-file` | 3.0.0 | https://crates.io/crates/pcap-file , https://docs.rs/crate/pcap-file/3.0.0/source/src/lib.rs | MIT | No: `src/lib.rs` has no `#![no_std]`; deps `thiserror 2`, `once_cell`, `byteorder_slice`, `derive-into-owned`; rust-version 1.85 (> our 1.81 floor) | Reader + writer, but `PcapWriter<W: Write>` uses `std::io::Write` (https://docs.rs/pcap-file/3.0.0/pcap_file/pcap/struct.PcapWriter.html). No caller-buffer, allocation-free writer. |
| `pcap-parser` | 0.17.0 | https://crates.io/crates/pcap-parser , https://docs.rs/crate/pcap-parser/0.17.0/source/src/lib.rs | MIT/Apache-2.0 | No `#![no_std]` declaration in `lib.rs`; deps `nom 8`, `circular`, `rusticata-macros` | Zero-copy reader (good design). Writing only via experimental `serialize` feature (`ToVec::to_vec`, allocating, `cookie-factory`). |
| `pcap` | 2.5.0 | https://crates.io/crates/pcap | MIT OR Apache-2.0 | No: binds libpcap via `libc`/`libloading` | Live capture library for hosted OSes. Not applicable. |
| `rpcap` | 1.0.0 | https://crates.io/crates/rpcap | MIT/Apache-2.0 | Not verified (depends on `bytepack`) | Reader/writer over std I/O; not evaluated further. |
| `embedded-io` | 0.6.1 / 0.7.1 | https://docs.rs/embedded-io/0.6.1/embedded_io/trait.Write.html | MIT OR Apache-2.0 | Yes | Only the I/O trait; used as an optional sink adapter. 0.6.1 `write_all` panics if `write` returns `Ok(0)`, so the adapter implements its own loop. |

Search `https://crates.io/api/v1/crates?q=pcap%20no_std` returned no crate that
declares an allocation-free no_std classic-pcap writer into caller buffers.

Format references (cited, paraphrased, not copied):

- draft-ietf-opsawg-pcap (latest -09, 2026-09-19, not yet an RFC;
  https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/ ,
  https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.html): §4 file header
  (24 octets: magic, major 2, minor 4, two reserved words, SnapLen != 0,
  LinkType + FCS info), §5 record header (16 octets: seconds, micro/nanoseconds,
  captured length = min(original, SnapLen), original length >= captured length).
- tcpdump.org LINKTYPE registry (https://www.tcpdump.org/linktypes.html):
  ETHERNET=1, RAW=101, IEEE802_11=105, LINUX_SLL=113, IEEE802_11_RADIOTAP=127,
  USER0..15=147..162 (private use), BLUETOOTH_HCI_H4=187, PPI=192,
  IEEE802_15_4_WITHFCS=195, BLUETOOTH_HCI_H4_WITH_PHDR=201, IPV4=228,
  IPV6=229, IEEE802_15_4_NOFCS=230, BLUETOOTH_LE_LL=251,
  BLUETOOTH_LE_LL_WITH_PHDR=256, NORDIC_BLE=272.

Decision: **CREATE** a small, dependency-free crate. Reuse `embedded-io` only as
an optional adapter trait.

## Public API (sketch)

```rust,ignore
pub enum LinkType { Null, Ethernet, Raw, Ieee80211, Ieee80211Radiotap, ..., Other(u16) }
pub struct LinkTypeField { link_type: LinkType, fcs_words: Option<u8> }   // 32-bit field codec
pub struct Timestamp { secs: u32, nanos: u32 }
pub enum Direction { Unknown, Inbound, Outbound }
pub struct CaptureRecordMeta { .. }            // metadata-only record, 28-byte LE codec
pub enum Endianness { Little, Big }
pub enum TimestampResolution { Micro, Nano }
pub struct PcapHeader { .. }                    // encode() -> [u8; 24], parse(&[u8])
pub struct RecordHeader { timestamp, captured_len, original_len }
pub trait ByteSink { type Error; fn write_all(..); fn remaining_capacity(&self) -> Option<usize> }
pub struct SliceSink<'a>                        // caller buffer, chunk reset
pub struct EmbeddedIoSink<W>                    // feature "embedded-io"
pub struct PcapWriter<S: ByteSink>              // new(sink, header), write_record(..)
pub struct PcapReader<'a>                       // lazy Iterator<Item = Result<PcapRecord<'a>, Error>>
pub fn validate_pcap(input, ReadLimits) -> Result<PcapSummary, Error>
```

## Input/output formats

- Classic pcap 2.4, both byte orders, magic 0xA1B2C3D4 (µs) and 0xA1B23C4D (ns).
- Writer: chosen byte order (default little-endian), reserved words written as 0.
- `CaptureRecordMeta` binary form: 28 bytes little-endian, version byte 1
  (layout in `docs/design.md`).

## Invariants

- Writer never emits a record with `captured_len > snaplen` or
  `original_len < captured_len`; truncation to SnapLen records the caller's
  original length.
- Writer emits each record header + data atomically with respect to sinks that
  report capacity (`SliceSink`): either the whole record is written or nothing.
- Reader yields at most `ReadLimits::max_records` records, never reads past the
  input slice, stops (fuses) after the first error.
- Reader rejects: unknown magic, version != 2.4, SnapLen 0, non-zero reserved
  LinkType bits, `caplen > snaplen`, `caplen > max_caplen`, sub-second field out
  of range, truncated record header/data.

## Resource limits

- No heap. `PcapReader` ~ 48 bytes on 32-bit targets (estimate). `PcapWriter`
  = sink + ~40 bytes (estimate). Stack use is constant (24/16-byte headers).
- Loops are bounded by input length and `max_records`.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `Truncated`, `BadMagic`,
`UnsupportedVersion{major,minor}`, `ZeroSnaplen`, `ReservedLinkTypeBits`,
`InvalidFcsLength`, `CapturedExceedsSnaplen`, `CapturedExceedsLimit`,
`InvalidSubsecond`, `TooManyRecords`, `LengthOverflow`,
`OriginalBelowCaptured`, `UnsupportedMetaVersion`, `InvalidMetaFlags`,
`BufferTooSmall`. Writer errors: `WriteError<E>` = `Sink(E)`,
`InsufficientCapacity{needed, available}`, `Format(Error)`.

## Dependencies / features

| Feature | Effect |
|---|---|
| `alloc` | `ByteSink` for `alloc::vec::Vec<u8>` |
| `std` | implies `alloc` |
| `embedded-io` | `EmbeddedIoSink<W: embedded_io::Write>` (embedded-io 0.6) |

## Licensing rationale

Independently written from the IETF draft and tcpdump.org registry; no code
copied from libpcap/tcpdump/Wireshark. MIT OR Apache-2.0.

## Threat model

Input files are adversarial: forged lengths, huge caplen, truncated tails, odd
magics. Mitigations: checked arithmetic, `get`-based slicing, record limits,
fused iterator. Metadata records carry no payload bytes by design.

## Synthetic examples

Global header for Ethernet, µs, LE, snaplen 65535:
`D4 C3 B2 A1 02 00 04 00 00 00 00 00 00 00 00 00 FF FF 00 00 01 00 00 00`.

## Acceptance cases

Header round trip (4 combos endianness × resolution); hand-derived header bytes;
snaplen truncation keeps original length; `SliceSink` capacity atomicity and
chunk reset; reader rejects every invalid case listed above; reader handles BE
files; nanosecond/microsecond conversion; metadata codec round trip and
rejections; proptest "reader never panics" and writer→reader round trip.

## Validation status

NOT_RUN.
