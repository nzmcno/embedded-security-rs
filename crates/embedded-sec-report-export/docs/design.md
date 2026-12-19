# Design

See also `../../../specifications/report-export.md` (authoritative specification).

## Problem
Allocation-free, panic-free export of already-redacted report data as JSON, CBOR or
aligned text, with output validity enforced by the writer rather than by caller discipline.

## Non-goals
Parsing, serde integration, floats, pretty-printing, CBOR tags/indefinite lengths/floats,
terminal display-width computation, deciding what is sensitive.

## Evidence of gap (links, date checked 2026-12-19)
- serde-json-core 0.7.0 (MIT OR Apache-2.0, MSRV 1.87): `to_slice<T: Serialize>` — needs serde, whole value in memory. https://crates.io/crates/serde-json-core
- emjson 0.1.1 (MIT, MSRV 1.89): streaming writer, docs state it does not check nesting. https://crates.io/crates/emjson
- ser-write-json 0.4.0, json-escape 0.3.1 (MSRV 1.87): serde / escaping only.
- minicbor 2.3.1: license BlueOak-1.0.0 (not on the pre-approved list), edition 2024. https://crates.io/crates/minicbor
- ufmt 0.2.0: formatting only. https://crates.io/crates/ufmt

## Public API
`JsonWriter`, `write_json_string`, `CborEncoder`, `cbor::encode_head`, `TableWriter`,
`Column`, `Align`, `Scalar`, `write_hex`, `SliceWriter`, `Error`.

## Input/output formats
- JSON per RFC 8259 §2–§7, compact. Escapes: `\" \\ \b \f \n \r \t`, `\u00XX` (lowercase) for the rest of U+0000–U+001F.
- CBOR per RFC 8949 §3 (heads, major types 0–5, 7 simple values 20–23), §4.1 preferred (shortest) argument encoding. Several top-level items form a CBOR sequence (RFC 8742).
- Text: fixed-width columns, two-space separator, `~` truncation marker, `?` for unsafe characters.

## Invariants
- JSON state machine: `stack[0..depth]` holds open container kinds; `first` = no element yet in the innermost container; `key_pending` only true inside an object; `top_done` set when depth returns to 0 after a value. All checks precede any write, so misuse never emits bytes.
- Poisoning after a sink error: output is truncated; every later call reports `Error::Write`.
- CBOR: `remaining[0..depth]` all > 0; `complete_item` decrements the innermost count and pops every container reaching 0 (each popped container counts as one item of its parent). Item writes are atomic (bounds checked before copying).
- No `unsafe`, no panicking index on input-derived offsets (`get`/`get_mut`/`split_at_mut_checked`); fixed-size head array indexing uses constant ranges only.

## Resource limits (estimates)
See README. `DEPTH`/`COLS` are const generics; there is no other capacity.

## Error model
One `#[non_exhaustive]` `Error` enum, `Copy + Eq + Hash + Display + core::error::Error`, `From<fmt::Error>`.

## Dependencies and features
None at runtime. Dev: `proptest` 1 (host only, MSRV 1.88 accepted for host tests per coordinator rule), `serde_json` 1 (host-only independent JSON parser for round-trip checks).

## Threat model
Attacker-controlled strings (SSIDs, BLE names, DNS names) must not break JSON structure
(escaping), inject terminal escapes into console tables (sanitisation), or exhaust memory
(bounded depth, caller buffers). Identifiers must be redacted upstream.

## Open questions
- Should a `pretty` JSON mode be added for console use? (Not needed yet.)
- Adopt minicbor (WRAP) if its license is approved and full CBOR decoding is ever needed.
- A `ufmt`-based variant could reduce code size on very small targets; not evaluated on hardware.
