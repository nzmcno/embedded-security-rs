# Report agent-10

Date: 2026-12-19. Phase: authoring only. Validation: NOT_RUN (no cargo/rustc executed).

## Capability: pcapng-stream (P1)

- Decision: **CREATE** → `crates/embedded-sec-pcapng-stream` (PORTABLE_NO_STD, DESIGNED_NOT_VERIFIED).
- Scope: pcapng only. Classic libpcap is owned by agent-04 (`embedded-sec-capture-records`); not touched or duplicated.
- Spec: `specifications/pcapng-stream.md` (written before code). Task: `tasks/pcapng-stream.md`.

### Research (2026-12-19)

| Crate | Version | License | no_std / alloc-free? | Evidence |
|---|---|---|---|---|
| pcap-parser | 0.17.0 | MIT/Apache-2.0 | No: no `#![no_std]`; `std::borrow::Cow` in `pcapng/option.rs`; `Vec<PcapNGOption>` in every block; `PcapNGReader` = `std::io::Read` + `circular::Buffer`; slice parsers `parse_block_le/be` exist (nom `Incomplete`) but allocate options; DSB derives `Debug` over secrets data | crate source from crates.io; https://github.com/rusticata/pcap-parser |
| pcap-file | 3.0.0 | MIT | No (std I/O, thiserror, once_cell) | https://github.com/courvoif/pcap-file |
| pcapng | 1.0.0 | MIT | No (nom 2, Vec) | https://github.com/richo/pcapng-rs |
| pcapng-writer | 0.1.0 | MIT | No (std::io::Write) | https://crates.io/crates/pcapng-writer |
| pcarp | 2.0.0 | not reviewed | No (bytes, tracing, std) | https://github.com/asayers/pcarp |
| pcapng-lib | 0.1.1 | MIT | No (libc, CString, Vec) | https://crates.io/crates/pcapng-lib |

Format source: draft-ietf-opsawg-pcapng-06 (19 Sept 2026), https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt (current revision on datatracker at research time). Paraphrased only.

### Delivered

- `StreamParser<MAX_IF>` (incremental, caller-owned buffer, `Parsed::NeedMore(total_len)`, zero copy, state committed only on success) and `SliceReader<'a, MAX_IF>` (lazy, fused, `Truncated` at end of slice, `position()`).
- Views: SHB (both byte orders via magic, version 1.0/1.2, Section Length incl. -1), IDB (`if_tsresol`, `if_tsoffset`), EPB (64-bit ts, lengths, data, options, `flags()`), SPB, NRB (bounded records, names), ISB, DSB (type + lengths only, nothing retained), Unknown (custom/obsolete/experimental/local-use: type, length, body).
- Validation: length >= 12, % 4, <= `max_block_len`, trailing == leading, payload + padding within body, bounded options (`opt_endofopt` rules, unknown codes preserved, custom option min length, `max_options`), NRB records (`max_name_records`, terminators), interface IDs vs. const-generic table, SPB requires IDB 0.
- Timestamps: `if_tsresol` 10^-n / 2^-n to ns with checked/u128/i128 arithmetic and `if_tsoffset`.
- Writer: little-endian SHB, IDB (optional `if_tsresol`), EPB into `&mut [u8]`, returns octets written, zero padding, `BufferTooSmall { needed }` with no partial write.
- Redacting `Debug` for packet data, options, option/record iterators, NRB records, unknown bodies, `SliceReader`.

### Static self-review findings (all fixed)

1. `parse_shb`, `parse_idb`, `parse_nrb` returned `View<'_>` with two reference parameters (`body`, `limits`) — ambiguous lifetime elision (compile error). Added explicit `'a` tied to `body`.
2. `OptionIter`, `NameRecordIter` and `SliceReader` derived `Debug` over raw `&[u8]` — would print option values / addresses / whole remaining capture. Replaced with manual length-only `Debug`.
3. `EnhancedPacket::flags` called a non-existent `Options::endianness`; added the accessor and removed an unused `Options::empty` constructor (dead code).
4. Test helper `first_error` called `reader.next()` inside `for item in reader.by_ref()` (double mutable borrow) — rewritten as `while let`.
5. Streaming test expected `NeedMore(28)` from 8 SHB octets; the parser correctly asks for 12 first (magic). Test now feeds 12 octets.
6. Streaming helper mutated `buf` inside the `match` on a value borrowing it; restructured into parse-then-act steps.
7. Malformed-option vector `[9, 9]` padded to `[9, 9, 0, 0]` is a *valid* zero-length option; changed to `[9, 9, 9, 9]` (claims 2313 octets → `TruncatedOption`).
8. Accidentally created a stray file at the repository root during authoring; removed immediately (no other paths outside owned ones touched).
9. Spec RAM estimate aligned with README/design (~16 octets per interface, ~150 octets for `MAX_IF = 8`).

Checked items: MSRV 1.81 APIs only (`first_chunk`/`split_first_chunk`/`split_last_chunk` 1.77, `split_at_checked` 1.80, `core::error::Error` 1.81, let-else); no let-chains/`is_none_or`; no unwrap/expect/unchecked slicing in library paths (grep); every input loop consumes >= 4 octets per iteration or returns; `missing_docs` for all public items; README/examples/tests names match the API.

### Unresolved issues / assumptions

- Strict option parsing (data after `opt_endofopt`, unpadded trailing option = error) may reject some real-world files; lenient mode is an open question.
- Unsupported SHB versions are errors; no "skip to next SHB" recovery; Section Length not cross-checked.
- `libfuzzer-sys` license taken from crates.io metadata (license files not inspected).
- `proptest` default-features=false + `std` per template; not verified to build.
- RAM/stack numbers are estimates; nothing compiled.
