# embedded-sec-file-signatures

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free file type identification from leading bytes for
authorized offline artifact triage (firmware bundles, captures, files
retrieved from devices you are permitted to analyse). Each match carries a
confidence level; callers can add their own rules; anything unmatched is
reported as `Unknown` rather than guessed. The built-in table covers common
archive/image/document formats plus embedded-relevant ones (ESP app image,
UF2, Intel HEX, pcap, pcapng, CBOR, ELF, PE, Mach-O). It is written
independently from public specifications (cited in `docs/design.md`), **not**
derived from libmagic or shared-mime-info data.

A match is a claim made by the bytes, not proof of a valid file.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |
| MSRV | 1.81 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API change today |
| `std` | no | implies `alloc`; reserved; no API change today |

## Example

```rust,ignore
use embedded_sec_file_signatures::{
    identify, Confidence, Format, Identification, Identifier, Pattern, Rule,
};

// Built-in rules, default 1024-byte inspection limit.
if let Identification::Identified(m) = identify(bytes) {
    println!("{} ({} confidence)", m.format, m.confidence);
}

// Caller rules (evaluated first, win ties), masks and a custom limit.
const FW: &[Pattern<'static>] = &[Pattern::new(0, b"SYNFW"), Pattern::masked(5, b"\x10", b"\xF0")];
const MINE: &[Rule<'static>] = &[Rule::new(Format::Custom(1), Confidence::High, FW)];
let id = Identifier::new().with_rules(MINE).with_max_inspect(256);
let all_matches = id.matches(bytes);          // lazy iterator over every match
```

See `examples/triage.rs`.

## Built-in formats

| Format | Confidence |
|---|---|
| PNG, GIF, 7z, xz, ELF (+ e_ident checks), PE (MZ + `PE\0\0` at `e_lfanew`), pcapng (+ byte-order magic), SQLite 3, UF2 (start + end magic) | High |
| JPEG, PDF, ZIP, gzip (CM + reserved flags), Zstandard, Mach-O, pcap, CBOR self-describe | Medium |
| empty ZIP, bare MZ, ESP app image (0xE9 + header plausibility), Intel HEX (heuristic) | Low |

## Resource use (estimates, not measurements)

- No heap, no recursion. `Identifier`: 3 words. `Match`: ~12 bytes on 32-bit targets.
- Built-in table in read-only memory: 29 rules, roughly 1 KiB including
  pattern bytes (estimate).
- Work per call: at most Σ pattern lengths over all rules (~150 byte
  comparisons for the built-ins) plus validators reading ≤ 24 bytes each
  (PE: 4 + 4 bytes at a bounds-checked offset). Only
  `min(len, max_inspect)` bytes are ever read.

## Limitations and unsupported cases

- Leading-bytes identification only; no container introspection (ZIP vs
  JAR/APK/OOXML), no text/charset detection, no MIME types.
- Mach-O fat (`CA FE BA BE`) is deliberately omitted (collides with Java
  class files). PDF headers not at offset 0 are not found.
- ESP app image and Intel HEX rules are weak (Low) by design; the ESP header
  check follows `esp_app_format.h` and may need updating for new IDF versions.
- Signatures beyond `max_inspect` cannot match (e.g. UF2 needs ≥ 512).

## Reused crates vs. new code

All code is new (CREATE). `infer` 0.22.0 (MIT, `no_std`) was evaluated: it
lacks confidence levels, needs `alloc` for custom matchers, has no
pcap/pcapng/UF2/Intel HEX/ESP/CBOR rules, checks only `MZ` for executables
and has no inspection bound. `file-format` and `tree_magic_mini` require
`std` (the latter also uses GPL data). See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
