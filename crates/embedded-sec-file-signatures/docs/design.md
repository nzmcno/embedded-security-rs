# Design

Authoritative specification: `../../../specifications/file-signatures.md`
(includes the full per-entry source table).

## Problem

Bounded, heap-free "what do these leading bytes claim to be?" with explicit
confidence, embedded-specific formats, caller rules, and `Unknown` instead of
guesses.

## Non-goals

libmagic compatibility, MIME types, text/charset detection, whole-file
validation, container introspection.

## Evidence of gap (links, date checked 2026-12-19)

- `infer` 0.22.0 (MIT) — https://crates.io/crates/infer — `no_std`; ~100
  boolean matchers; custom matchers need `alloc`; no confidence; no
  pcap/pcapng/UF2/Intel HEX/ESP/CBOR; `is_exe` = `MZ` only.
- `file-format` 0.29.0 (MIT/Apache-2.0) — https://crates.io/crates/file-format — `std` only, MSRV 1.85.
- `tree_magic_mini` 3.2.2 (MIT code, GPL data) — https://crates.io/crates/tree_magic_mini — `std` only.

Negative search results are not proof of absence. Decision: CREATE (wrapping
`infer` would still require re-implementing everything this package adds).

## Public API

- `Confidence` (`Low < Medium < High`), `Format` (`#[non_exhaustive]`, with
  `Custom(u16)`), `Pattern` (`new`, `masked`, accessors, `matches`), `Rule`
  (`new`, `with_validator`, accessors, `matches`), `Validator =
  fn(&[u8]) -> bool`.
- `BUILTIN_RULES: &[Rule<'static>]` (29 rules).
- `Identifier` builder (`new`, `with_rules`, `without_builtin`,
  `with_max_inspect`, `identify`, `matches`), `Matches` iterator,
  `Identification::{Identified(Match), Unknown}`, `Match { format,
  confidence, source, index }`, `RuleSource`.
- `identify(data)`, `validate_rules(rules, max_inspect)`,
  `DEFAULT_MAX_INSPECT = 1024`.

All constructors are `const fn` so rule tables are `const`/`static` data in
flash.

## Matching semantics

1. `window = data[..min(len, max_inspect)]`.
2. A rule matches if it has ≥ 1 pattern, all patterns match in `window`
   (`(b & mask) == (expected & mask)`), and its validator (if any) accepts
   `window`.
3. Evaluation order: caller rules, then built-ins, each in table order.
4. Best = highest confidence; first wins ties; evaluation stops at the first
   `High` match. No match → `Unknown`.

## Built-in validators

- ELF: `EI_CLASS ∈ {1, 2}`, `EI_DATA ∈ {1, 2}` (plus pattern `EI_VERSION = 1`).
- PE: read u32-LE `e_lfanew` at 0x3C with `get`, `checked_add(4)`, compare
  `PE\0\0`. Out of window → falls back to the Low `MzExecutable` rule.
- ESP app image: 24-byte packed header; `segment_count ∈ 1..=16`,
  `spi_mode ≤ 5`, `hash_appended ≤ 1` (offset 23).
- Intel HEX: 8 hex digits after ':' and record type `00`..`05`.

## Confidence policy

High = ≥ 6 distinctive bytes or a structural cross-check; Medium = 3–5
bytes; Low = 1–2 bytes or a heuristic. Qualitative, not probabilities.

## Invariants

No panics; never reads beyond the window; result for `data` equals result
for `data[..max_inspect]`; best match's confidence ≥ every match's.

## Resource limits (estimates)

No heap. Work ≤ Σ pattern lengths + validator reads. Stack: a few words.

## Error model

Identification is infallible. `validate_rules` → `Error::{NoPatterns,
EmptyPattern, MaskLengthMismatch, PatternBeyondLimit}` with the rule index.

## Dependencies and features

None at runtime; `alloc`/`std` reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`
(separate `fuzz/` package with empty `[workspace]`).

## Threat model

Adversary-controlled bytes. All offsets checked; caller validators are
trusted code and must themselves be panic-free. Results are claims for
triage, not trust decisions (polyglots exist).

## Open questions

- Whether to add container-aware sub-identification (e.g. APK/JAR) as a
  separate layer.
- Whether ESP-IDF header plausibility checks should include `chip_id`
  (offset 12, u16 LE) against a caller-supplied chip list.
- Re-verify citations for the pcap/pcapng IETF drafts once published as RFCs.
