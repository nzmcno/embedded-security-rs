# Specification: embedded-sec-signature-match

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-18 |

## Problem

Defensive review of authorized artifacts often asks "does this image contain
known benign markers?" — a vendor magic, a license header, a configuration
block signature, a build-id prefix. On a microcontroller or in a streaming
pipeline the artifact arrives in chunks (flash reads, UART, network), so the
matcher must find patterns that straddle chunk boundaries, keep bounded state,
and stop on a work budget. Desktop engines (YARA, YARA-X) are far too large
for this and are not `no_std`.

## Non-goals

- **Not YARA-compatible.** A tiny YARA-*inspired* subset only: hex byte
  patterns with `??` and nibble wildcards, offset constraints, and
  all/any/at-least-N conditions. No strings, regex, jumps `[n-m]`,
  alternatives `( | )`, modules, rule file parsing, or arithmetic conditions.
- No malware detection claims, no evasion-resistant matching, no unpacking.
- No regex engine; no rule-file language beyond the hex byte syntax.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`yara`, `byte pattern wildcard`, `pattern scan no_std`, `signature scan`) and
the repositories below. Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| yara-x | 1.25.0 | https://crates.io/crates/yara-x , https://github.com/VirusTotal/yara-x | Full YARA in Rust | std, wasmtime, regex (lib/Cargo.toml); crates.io `rust_version` 1.95 | BSD-3-Clause |
| yara | 0.32.0 | https://crates.io/crates/yara | libyara bindings | C library, std | not inspected |
| patterns | 0.3.2 | https://crates.io/crates/patterns , https://github.com/greaka/patterns | no_std SIMD wildcard pattern scan | `#![feature(portable_simd)]` (src/lib.rs, master) → nightly only; single pattern, no streaming carry, no rule conditions or budgets | MIT/Apache-2.0 |
| procmod-scan | 1.0.2 | https://crates.io/crates/procmod-scan , https://github.com/procmod/procmod-scan | IDA-style signature scan of slices | No `no_std` attribute in src/lib.rs; `Vec<Token>` / `Vec<usize>` results (src/pattern.rs); no streaming, no rules | MIT |
| memchr | 2.8.4 | https://crates.io/crates/memchr | Fast substring search (`memmem`) | No wildcards/masks, no rule model | Unlicense OR MIT |

Gap: no crate found offering stable-Rust, `no_std`, allocation-free streaming
matching of wildcard byte patterns with cross-chunk matches, offset
constraints, rule conditions and an explicit work budget.

## Public API (sketch)

```rust,ignore
pub struct PatternByte;              // value + mask (nibble granularity)
impl PatternByte { pub const ANY; pub const fn exact(u8); pub const fn masked(v, m); pub const fn matches(self, u8) -> bool }
pub struct PatternBuf<const N: usize>;
impl<const N: usize> PatternBuf<N> { pub const fn parse(&str) -> Result<Self, ParseError>; pub const fn as_slice(&self) -> &[PatternByte] }
pub fn parse_hex_into(text: &str, out: &mut [PatternByte]) -> Result<usize, ParseError>;
pub enum OffsetConstraint { Anywhere, At(u64), Within { start: u64, end: u64 } }
pub struct Pattern<'r>;  pub const fn new(&'r [PatternByte]); pub const fn at(u64); pub const fn within(u64, u64)
pub enum Condition { All, Any, AtLeast(u16) }
pub struct Rule<'r>;     pub const fn new(id: u32, &'r [Pattern<'r>], Condition)
pub struct Scanner<'r, const MAX_PATTERNS: usize, const CARRY: usize>;
impl Scanner { new(&'r [Rule<'r>], budget: u64) -> Result<Self, Error>;
               feed(&[u8]) -> Result<FeedStatus, Error>; finish() -> ScanSummary;
               verdict(rule_index) -> Option<Verdict>; first_match(rule, pattern) -> Option<u64>;
               results() -> RuleResults }
pub enum FeedStatus { Continue, BudgetExhausted }
pub enum Verdict { Matched, NotMatched, Pending, Inconclusive }
```

## Input/output formats

Hex pattern text (strict): one or more 2-character tokens separated by exactly
one ASCII space; each character is a hex digit (either case) or `?`. `??` = any
byte, `4?` = high nibble 4, `?D` = low nibble D. No leading/trailing/double
spaces, no `0x` prefixes, no tabs. At least one non-`??` token.

Offset constraints use absolute stream offsets (bytes since scanner start):
`At(x)` — match starts exactly at `x`; `Within { start, end }` — the whole match
lies in `[start, end)`.

## Invariants

- Every absolute start offset is tested for every unmatched pattern exactly
  once, at the moment its last byte arrives; therefore results are identical
  regardless of how the stream is chunked (property-tested).
- The carry buffer holds the last `min(CARRY, bytes_scanned)` bytes; patterns
  longer than `CARRY + 1` are rejected at construction.
- `first_match` is the smallest matching start offset of that pattern.
- Bytes beyond the budget are never inspected; `BudgetExhausted` is reported
  only when data was actually skipped.

## Resource limits

`Scanner` RAM ≈ `16 * MAX_PATTERNS + CARRY + 48` bytes (estimate). Time: naive
O(n · Σm) for n stream bytes and Σm total pattern length (each pattern
retired after its first match). `At` constraints reduce work to O(m) per pattern.

## Error model

`ParseError` (`Empty`, `InvalidCharacter{index}`, `InvalidSeparator{index}`,
`TruncatedByte{index}`, `TooLong`, `AllWildcards`). `Error` (`NoPatterns`,
`InvalidCondition`, `EmptyPattern`, `AllWildcards`, `PatternLongerThanCarry`,
`InvalidOffsetRange`, `TooManyPatterns`, `ScanFinished`) with rule/pattern indices.

## Dependencies / features

None. Dev: `proptest = "1"`.

## Licensing rationale

Independently authored; YARA's hex-string syntax is cited as inspiration
(https://yara.readthedocs.io/en/stable/writingrules.html#hexadecimal-strings),
no code or grammar copied.

## Threat model

Scanned data is untrusted; rules are trusted caller configuration but still
validated. Risks: unbounded work (mitigated by budget and pattern-length
bounds), chunk-boundary misses (carry), offset overflow near `u64::MAX`
(checked; constraints that overflow can never match), false sense of security
(documented: benign-marker detection only).

## Synthetic examples

Rule 1: `4D 5A ?? 00` at offset 0 (DOS-style magic used only as a synthetic
marker). Rule 2: any of `"LICENSE"` ASCII bytes, `E9 ?? ?? 00`. Rule 3:
at-least-2 of three synthetic config magics.

## Acceptance cases

- Parser: valid nibble wildcards; rejects empty, odd length, double space,
  trailing space, `0x`, non-hex, all `??`, too long.
- Match spanning chunk boundary with 1-byte chunks; wildcard at boundary.
- `At`/`Within` boundaries including `u64::MAX` overflow.
- Conditions all/any/at-least-N; budget exhaustion mid-chunk → Inconclusive.
- Chunked results equal one-shot results equal a naive reference (proptest).

## Validation status

NOT_RUN.
