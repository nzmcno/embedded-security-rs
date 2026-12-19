# Specification: embedded-sec-pcapng-stream

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (then AUTHORED, STATIC_REVIEWED) |
| Validation | NOT_RUN |
| Owner | agent-10 |

## Problem

Embedded diagnostic firmware and offline analysis tools need to read and
write pcapng capture files (the format produced by Wireshark/dumpcap and
most modern capture tools) without a heap, with explicit resource bounds and
without panicking on adversarial input. Typical uses: exporting a bounded set
of received frames from an ESP32-S3 over UART/USB in a format desktop tools
open directly, and validating/inspecting a pcapng file supplied to a device
or host tool before further analysis.

Classic libpcap (`.pcap`) is **out of scope** for this package: it is owned by
agent-04 in `crates/embedded-sec-capture-records`. This package is pcapng only.

## Non-goals

- Classic pcap (see above).
- Live capture, radio access, network I/O, files or `std::io` readers.
- Decoding packet payloads (link layers are reported as raw `LinkType` codes).
- Exposing Decryption Secrets Block contents (only type and lengths).
- Writing options other than `if_tsresol`; writing NRB/ISB/DSB/SPB/custom blocks.
- Skipping sections with an unsupported major version (reported as an error).
- Backward (reverse) navigation using the trailing length.
- Obsolete Packet Block (type 2) decoding: it is returned as an unknown block.
- Validating the SHB Section Length against the actual section size.

## Evidence of gap

Checked 2026-12-19 (crates.io API search `q=pcapng`, crate sources downloaded
from crates.io and inspected; negative results are not proof of absence).

| Crate | Version | URL | License | no_std? | What it does | What is missing |
|---|---|---|---|---|---|---|
| pcap-parser (rusticata) | 0.17.0 | https://crates.io/crates/pcap-parser , https://github.com/rusticata/pcap-parser | MIT/Apache-2.0 | No: no `#![no_std]`; `src/pcapng/option.rs` uses `std::borrow::Cow`; every block struct stores `options: Vec<PcapNGOption>`; NRB stores `Vec<NameRecord>`; the streaming `PcapNGReader` uses `std::io::Read` + `circular::Buffer` (heap) | Full pcap + pcapng parser built on nom 8; slice parsers `parse_block_le/be` return nom `Incomplete` | Heap allocation in every block parse, std-only, no bounded option count, no interface-table validation, `DecryptionSecretsBlock` derives `Debug` over `data: &[u8]` (secrets printable). Writing only via optional `cookie-factory` serializer. |
| pcap-file | 3.0.0 | https://crates.io/crates/pcap-file , https://github.com/courvoif/pcap-file | MIT | No: `std::io` readers/writers, `thiserror`, `once_cell`, `byteorder_slice` | Read/write pcap and pcapng with std I/O | std only; owned/`Cow` blocks |
| pcapng | 1.0.0 (2017) | https://crates.io/crates/pcapng , https://github.com/richo/pcapng-rs | MIT | No (`Vec<Opt>`, nom 2) | Old reader | Unmaintained, allocating, no writer |
| pcapng-writer | 0.1.0 (2021) | https://crates.io/crates/pcapng-writer | MIT | No (`std::io::Write`, byteorder) | Writer | std only |
| pcarp | 2.0.0 | https://crates.io/crates/pcarp , https://github.com/asayers/pcarp | (not reviewed; std crate) | No (`bytes`, `tracing`, std I/O) | Streaming pcapng reader | std only |
| pcapng-lib | 0.1.1 | https://crates.io/crates/pcapng-lib | MIT | No (`libc`, `CString`, `Vec<u8>`) | Writer via FFI-style API | std only |
| libpcapng / pcapng-sys | 0.20.0 | https://crates.io/crates/pcapng-sys | not reviewed | No (C bindings) | C library bindings | not portable no_std |

Decision: **CREATE** a small, dependency-free, `no_std`, allocation-free
pcapng block reader (slice iterator + incremental feed parser) and minimal
writer. pcap-parser remains the recommended choice on hosts with `std`.

## Format reference

IETF Internet-Draft `draft-ietf-opsawg-pcapng-06` ("PCAP Now Generic (pcapng)
Capture File Format", dated 19 September 2026, expires 23 March 2027),
https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt , datatracker
https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/ (revision 06 was the
current revision on 2026-12-19). Sections used (paraphrased, not copied):
3.1 general block structure, 3.4 physical layout, 3.5/3.5.1 options and custom
options, 3.6 endianness/alignment, 4.1 SHB, 4.2 IDB (incl. `if_tsresol`,
`if_tsoffset`), 4.3 EPB, 4.4 SPB, 4.5 NRB, 4.6 ISB, 4.7 DSB, 4.8 Custom Block,
10.1 block type codes. The draft is informational and still has open issues
(e.g. empty NRB names, NRB/IANA registries, Security Considerations "TBD").

## Public API (sketch)

```rust,ignore
pub enum Endianness { Little, Big }
pub struct Limits { pub max_block_len: u32, pub max_options: u16, pub max_name_records: u16 } // #[non_exhaustive], Limits::DEFAULT
pub enum TsResolution { DecimalExponent(u8), BinaryExponent(u8) } // from_byte/to_byte/to_nanos
pub struct InterfaceInfo { pub link_type: u16, pub snap_len: u32, pub ts_resolution: TsResolution, pub ts_offset_s: i64 } // timestamp_ns()

pub enum Block<'a> { SectionHeader(..), InterfaceDescription(..), EnhancedPacket(..),
    SimplePacket(..), NameResolution(..), InterfaceStatistics(..),
    DecryptionSecrets(..), Unknown(..) } // #[non_exhaustive]
pub enum BlockType { .., Other(u32) }

pub struct StreamParser<const MAX_IF: usize>;            // incremental, caller-owned buffer
impl StreamParser<MAX_IF> { fn parse_next<'b>(&mut self, buf: &'b [u8]) -> Result<Parsed<'b>, Error> }
pub enum Parsed<'b> { Block { block: Block<'b>, consumed: usize }, NeedMore(usize) }

pub struct SliceReader<'a, const MAX_IF: usize>;          // Iterator<Item = Result<Block<'a>, Error>>, fused after error

pub struct Options<'a>; pub struct OptionIter<'a>; pub struct PcapngOption<'a> { pub code: u16, pub value: &'a [u8] }
pub struct NameRecords<'a>; pub struct NameRecord<'a>; pub enum NameRecordType; NameIter<'a>
pub enum SecretsType { SshKeyLog, TlsKeyLog, OpcUaKeyLog, WireGuardKeyLog, ZigbeeNwkKey, ZigbeeApsKey, EspSaKeys, Unknown(u32) }

pub mod writer {
    pub fn write_section_header(out: &mut [u8]) -> Result<usize, Error>;
    pub fn write_interface_description(out: &mut [u8], link_type: u16, snap_len: u32, ts: Option<TsResolution>) -> Result<usize, Error>;
    pub fn write_enhanced_packet(out: &mut [u8], interface_id: u32, timestamp: u64, original_len: u32, data: &[u8]) -> Result<usize, Error>;
    pub fn enhanced_packet_len(data_len: usize) -> Option<usize>; // + SECTION_HEADER_LEN, interface_description_len()
}
```

## Input/output formats

- Input: pcapng byte stream; each section's endianness is taken from its SHB
  byte-order magic (`0x1A2B3C4D`, stored `4D 3C 2B 1A` = little endian,
  `1A 2B 3C 4D` = big endian). Multiple sections with different endianness
  are supported; a new SHB resets the interface table.
- `NeedMore(n)`: `n` is the minimum **total** number of bytes `buf` must hold,
  counted from the start of `buf`, before the next call can make progress.
  The parser copies nothing; on `Block { consumed }` the caller discards
  `consumed` bytes from the front of its buffer.
- Output (writer): little-endian sections only (documented choice), SHB
  version 1.0 with Section Length -1 and no options; IDB with optional
  `if_tsresol` + `opt_endofopt`; EPB without options. All padding octets are
  written as zero.

## Invariants

- Block Total Length >= 12, multiple of 4, <= `Limits::max_block_len`, equal
  to the trailing copy. SHB additionally needs a 16-octet fixed body.
- The first block of the stream must be an SHB (`MissingSectionHeader`).
- SHB major version 1 and minor version 0 or 2 (draft 4.1: readers treat
  minor 2 as 0); otherwise `UnsupportedVersion`.
- SHB Section Length is -1 (unspecified) or a non-negative multiple of 4.
- EPB captured length plus its padding fits inside the block body; SPB data
  length = min(original length, IDB snaplen if non-zero) fits; DSB secrets
  length plus padding fits.
- Options: 4-octet TLV header, value padded to 4; at most `max_options`
  non-terminator options; `opt_endofopt` has length 0 and nothing follows it;
  a missing `opt_endofopt` at the end of the block is accepted (draft 3.5);
  custom option codes (2988, 2989, 19372, 19373) have length >= 4; IDB
  `if_tsresol` length 1, `if_tsoffset` length 8 (first occurrence used).
  Unknown option codes are preserved and iterable.
- NRB records: TLV like options; `nrb_record_end` must exist with length 0;
  known record types (IPv4/IPv6/EUI-48/EUI-64) carry the address plus at
  least one octet and end with a zero octet; unknown record types are
  preserved; at most `max_name_records` records.
- EPB/ISB interface ID < number of IDBs seen in the current section; SPB
  requires at least one IDB. At most `MAX_IF` IDBs per section.
- Parser state (section, interface table) is only modified after a block was
  fully validated. On error the state is unchanged.
- Timestamp conversion: `if_tsresol` MSB 0 = 10^-n s, MSB 1 = 2^-n s,
  default 10^-6. Conversion to nanoseconds uses checked arithmetic
  (`u128` for the binary case) and returns `TimestampOverflow` instead of
  wrapping. Finer-than-nanosecond resolutions are truncated toward zero.
  `if_tsoffset` (seconds) is added; results before 1970 or beyond `u64` ns
  are `TimestampOverflow`.

## Resource limits

- No heap. `StreamParser<MAX_IF>` holds `MAX_IF` `InterfaceInfo` entries
  (estimate 16 octets each) + `Limits` + ~8 octets of state.
  `MAX_IF = 8` → roughly 150 octets (estimate, not measured).
- Work per block is O(block length) bounded by `max_block_len`
  (default 262 144 octets), with at most `max_options` options and
  `max_name_records` records visited per validation pass.
- No recursion. Every loop consumes at least 4 input octets per iteration.

## Error model

Single `#[non_exhaustive]` `Error` enum (`Debug, Clone, Copy, PartialEq, Eq,
Hash`, `Display`, `core::error::Error`) with variants for truncation, missing
SHB, bad byte-order magic, unsupported version, invalid section length,
too-short/unaligned/too-large blocks, trailing length mismatch, payload
exceeding block, option/record errors, interface table full, unknown
interface, timestamp overflow, and writer errors (`BufferTooSmall { needed }`,
`LengthOverflow`, `InvalidArgument`). No strings in errors.

## Dependencies / features

None at runtime. Features `alloc`, `std` exist for convention only (no
behaviour change in 0.1.0). Dev-dependency `proptest = "1"`. Fuzz crate uses
`libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently authored from the IETF draft text (paraphrased). No code was
copied from pcap-parser, pcap-file, Wireshark or libpcap. `MIT OR Apache-2.0`.

## Threat model

Inputs are untrusted capture files (possibly crafted). Threats: panics,
out-of-bounds reads, integer overflow in length arithmetic, unbounded loops
from absurd lengths/options, memory exhaustion, and leakage of sensitive data
through logs. Mitigations: checked slicing (`get`, `split_at_checked`,
`split_first_chunk`), checked/u128 arithmetic, explicit limits, redacting
`Debug` for packet data, option values, NRB records (addresses/names are
personal data) and unknown bodies; DSB secrets are never stored or exposed.
Packet data is exposed as a borrowed slice by design (callers must apply
redaction, e.g. via a capture-redaction package, before export).

## Synthetic examples

Hand-derived little-endian SHB (draft 4.1): `0A 0D 0D 0A | 1C 00 00 00 |
4D 3C 2B 1A | 01 00 | 00 00 | FF FF FF FF FF FF FF FF | 1C 00 00 00` (28 octets).
Big-endian equivalent: `0A 0D 0D 0A | 00 00 00 1C | 1A 2B 3C 4D | 00 01 |
00 00 | FF.. | 00 00 00 1C`. Link type 1 (Ethernet) and synthetic payload
bytes only; MAC addresses in fixtures are locally administered
(`02:00:00:00:00:01`).

## Acceptance cases

1. Writer → reader round trip of SHB, IDB (with and without `if_tsresol`),
   EPB with 0, 1, 3, 4, 5 octets of data.
2. Big-endian hand-built section parses with identical semantics.
3. Malformed: bad trailing length, length not multiple of 4, length < 12,
   absurd length (`BlockTooLarge`), truncated input in the slice reader
   (`Truncated`), first block not SHB, bad byte-order magic, unsupported
   version, EPB referencing undefined interface, captured length beyond the
   block, interface table full, too many options, truncated option, data
   after `opt_endofopt`, NRB without record end.
4. Unknown block types (including local-use MSB set and Custom Block) are
   yielded as `Unknown` with type and length.
5. DSB yields only secrets type and length; `Debug` contains no secret bytes.
6. Streaming: byte-at-a-time feeding yields the same blocks as the slice
   reader; `NeedMore` values 8 → 12 → 28 for an SHB.
7. `if_tsresol` 6, 9, 0x8A conversions; overflow and offset cases.
8. Writer `BufferTooSmall` at needed-1 and success at needed.
9. proptest: arbitrary bytes never panic (slice + stream, also after a valid
   SHB/IDB prefix); random payload round trip.
10. Fuzz target `parse_blocks`.

## Validation status

NOT_RUN. Nothing has been compiled or executed.
