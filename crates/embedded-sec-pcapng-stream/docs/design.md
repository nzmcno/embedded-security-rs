# Design

## Problem

Read and write pcapng (draft-ietf-opsawg-pcapng-06) on `no_std` targets
without a heap, with explicit bounds and no panics on adversarial input.
Full specification: `../../specifications/pcapng-stream.md`.

## Non-goals

Classic pcap (owned by `embedded-sec-capture-records`), live capture, I/O
traits, payload decoding, secrets exposure, section skipping on unsupported
versions, reverse navigation, obsolete Packet Block decoding, writing
blocks other than SHB/IDB/EPB.

## Evidence of gap (links, date checked)

Checked 2026-12-19 against crates.io (`q=pcapng`) and downloaded sources:

- pcap-parser 0.17.0 — https://github.com/rusticata/pcap-parser — std
  (`std::borrow::Cow`, `std::io::Read`), `Vec` options per block,
  `circular::Buffer` streaming reader; DSB `Debug` includes secrets bytes.
- pcap-file 3.0.0 — https://github.com/courvoif/pcap-file — std I/O.
- pcapng 1.0.0 (2017), pcapng-writer 0.1.0, pcarp 2.0.0, pcapng-lib 0.1.1 —
  all std/allocating.

Negative search results are not proof that no suitable crate exists.

## Public API

```text
Endianness, BYTE_ORDER_MAGIC
Limits { max_block_len, max_options, max_name_records }  (#[non_exhaustive], DEFAULT, with_*)
StreamParser<const MAX_IF>::{new, with_limits, parse_next, limits, endianness, interface_count, interface}
Parsed<'b>::{Block { block, consumed }, NeedMore(usize)}
SliceReader<'a, const MAX_IF>: Iterator<Item = Result<Block<'a>, Error>> + FusedIterator
Block<'a>::{SectionHeader, InterfaceDescription, EnhancedPacket, SimplePacket,
            NameResolution, InterfaceStatistics, DecryptionSecrets, Unknown}
BlockType, SectionLength, SecretsType, InterfaceInfo, TsResolution
Options / OptionIter / PcapngOption, NameRecords / NameRecordIter / NameRecord / NameIter
writer::{write_section_header, write_interface_description, write_enhanced_packet,
         SECTION_HEADER_LEN, interface_description_len, enhanced_packet_len}
Error (#[non_exhaustive], Copy, Display, core::error::Error)
```

### Module layout

| Module | Responsibility |
|---|---|
| `endian` | `Endianness`, `pad4`, `split_tlv`, bounds-checked `Cursor` |
| `options` | option validation (`validate_options`) and iteration |
| `nrb` | NRB record validation and iteration |
| `time` | `TsResolution`, `InterfaceInfo`, nanosecond conversion |
| `blocks` | typed views and pure body parsers |
| `parser` | framing, section/interface state, `StreamParser`, `SliceReader` |
| `writer` | little-endian block encoders |

### Key decisions

- **One core, two front ends.** `SliceReader` wraps `StreamParser`; a
  `NeedMore` at the end of a slice becomes `Error::Truncated`. This keeps
  validation identical for both.
- **`NeedMore(total)`** reports the minimum total buffer length (not the
  missing delta), so callers with ring/linear buffers can compare directly.
  Sequence: 8 (header) → 12 (SHB magic, SHB only) → Block Total Length.
- **Absurd lengths are rejected before buffering** (`BlockTooLarge`) so a
  streaming caller never waits for gigabytes.
- **Validate eagerly, iterate infallibly.** Options and NRB records are
  validated once when the block is parsed (bounded by `Limits`); the
  returned iterators cannot fail and stop defensively on inconsistency.
- **Pure body parsers + commit.** Body parsers do not touch state; the
  parser updates byte order / interface table only after success, so errors
  are repeatable and side-effect free.
- **Interface table** is a const-generic array of `InterfaceInfo` reset by
  each SHB. EPB/ISB IDs and the implicit SPB interface 0 are checked.
- **Privacy.** Manual `Debug` impls print lengths instead of bytes for
  packet data, options, NRB records and unknown bodies. `DecryptionSecrets`
  stores no reference to the secrets or its options at all.
- **Writer endianness** is fixed little endian (dominant on capture hosts
  and on ESP32-S3/ARM/RISC-V targets); readers handle both.

## Input/output formats

See the specification. Little-endian writer output, e.g. SHB:
`0A0D0D0A 1C000000 4D3C2B1A 0100 0000 FFFFFFFFFFFFFFFF 1C000000`.

## Invariants

- Yielded blocks always satisfy: total length >= 12, % 4 == 0,
  <= `max_block_len`, trailing == leading; `consumed == total_len`.
- `EnhancedPacket::data.len() == captured_len`.
- `UnknownBlock::body.len() + 12 == total_len`.
- Option iteration yields exactly `Options::len()` items.
- Every loop over input consumes >= 4 octets per iteration or terminates.

## Resource limits (estimates)

| Item | Estimate |
|---|---|
| `InterfaceInfo` | 16 octets (i64 + u32 + u16 + 2-octet enum) |
| `StreamParser<8>` | ~16 + 8 * 16 ≈ 150 octets |
| `SliceReader<8>` | parser + slice (2 words) + 2 words |
| Stack per call | < 256 octets, no recursion (not measured) |

## Error model

Single `Error` enum, `Copy`, no payload bytes. Framing errors carry the
block type/lengths; option/record errors carry codes and lengths only.

## Dependencies and features

No runtime dependencies. `alloc`/`std` features reserved. Dev: `proptest`.
Fuzz: `libfuzzer-sys` in the separate `fuzz/` crate.

## Threat model

Untrusted capture files: crafted lengths (overflow, absurd, unaligned),
mismatched trailers, option/record floods, references to undefined
interfaces, timestamp overflow, byte-order confusion, secrets leakage via
logs. Mitigated by checked arithmetic (`checked_*`, `u128`/`i128` for time),
`get`/`split_at_checked`/`split_first_chunk` slicing, explicit `Limits`,
const-generic tables, and redacting `Debug`.

## Open questions

- Should a lenient mode accept data after `opt_endofopt` and unpadded
  final options seen in some real-world files?
- Should the reader offer "skip to next SHB" recovery for unsupported
  versions (draft 3.4)?
- Should the writer support EPB options (`epb_flags`, comments) and SPB?
- Draft open issue: whether empty NRB names are valid (accepted here).
