# Design

## Problem

Defensive review needs "does this authorized artifact contain these known
benign markers?" on streamed data with bounded RAM and time, on stable Rust
and `no_std`.

## Non-goals

YARA compatibility (explicitly not), regex, text-string modifiers, rule-file
parsing, malware detection claims, unpacking, evasion resistance.

## Evidence of gap (links, date checked)

2026-12-19, see `../../../specifications/signature-match.md`: yara-x 1.25.0
(std/wasmtime/regex, rust_version 1.95), patterns 0.3.2
(`#![feature(portable_simd)]`, nightly), procmod-scan 1.0.2 (no `no_std`,
`Vec` results), memchr 2.8.4 (no wildcards). Negative search results are not
proof of absence.

## Public API

`PatternByte` (value/mask), `PatternBuf<N>::parse` (const fn),
`parse_hex_into`, `OffsetConstraint`, `Pattern<'r>` (`new`, `at`, `within`),
`Condition`, `Rule<'r>`, `Scanner<'r, MAX_PATTERNS, CARRY>` (`new`, `feed`,
`finish`, `scan_all`, `verdict`, `first_match`, `results`), `FeedStatus`,
`Verdict`, `ScanSummary`, `RuleResult`, `RuleResults`; errors `ParseError`,
`Error`.

## Algorithm

For each fed chunk the scanner considers the virtual window
`carry ++ chunk` starting at absolute offset `position - carry_len`. For every
pattern still unmatched (length `m`), it tests each candidate whose **end**
`e = s + m` lies in `(position, position + chunk_len]`, intersected with the
end range implied by the offset constraint. Each absolute candidate has
exactly one end, which lies in exactly one chunk, so each candidate is tested
exactly once and results are chunking-independent. `s >= window_start`
because `m - 1 <= CARRY` (validated) and the carry holds the last
`min(CARRY, position)` bytes. Candidates are tested in increasing order, so
the first hit is the minimal start offset; the pattern is then retired.

Matching is naive byte-by-byte with masks: O(m) per candidate, O(n · Σm)
worst case. Boyer–Moore–Horspool was deliberately not implemented in 0.1.0
(wildcards complicate shift tables; correctness first).

## Budget

`budget` caps inspected bytes. A chunk crossing the budget is scanned up to
the budget, the remainder is skipped, `FeedStatus::BudgetExhausted` is
returned, and unsatisfied rules become `Verdict::Inconclusive` (never
`NotMatched`). Consuming exactly the budget is not exhaustion.

## Invariants

- `PatternByte.value & !mask == 0`.
- `carry_len == min(CARRY, position)`; `position <= budget`.
- Verdict `Matched` is monotonic; `NotMatched` only after `finish` without
  exhaustion.

## Resource limits (estimates)

See README.

## Error model

`ParseError` with byte indices; `Error` with rule/pattern indices; both
`Copy`, `Display`, `core::error::Error`, `#[non_exhaustive]`.

The public value enums `Condition`, `OffsetConstraint`, `Verdict` and
`FeedStatus` are also `#[non_exhaustive]` (followup-03), so new conditions,
constraints or outcomes can be added without a breaking change. Code outside
the crate that matches on them needs a wildcard arm; constructing variants is
unaffected.

## Threat model

Untrusted data: bounded work (budget, pattern length bound, retire on match),
no panics (checked indexing via `get`, checked offsets; constraints whose end
would overflow `u64` simply never match). `Debug` for `Scanner` omits the carry
(scanned artifact bytes). Rules are trusted but validated.

## Open questions

- Optional BMH fast path for wildcard-free patterns.
- Match counting / all-matches output into a caller buffer.
