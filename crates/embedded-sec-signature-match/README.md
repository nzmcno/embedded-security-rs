# embedded-sec-signature-match

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, streaming matching of wildcard byte patterns against caller-supplied
**benign** rules, for **authorized** defensive review: detecting known vendor
magics, license headers or configuration block signatures in firmware images,
flash dumps or captures delivered in chunks (flash reads, UART, network).

**Not YARA-compatible.** A tiny YARA-*inspired* subset only: hex patterns with
`??` and nibble wildcards (`4?`, `?D`), per-pattern `at` / `within` offset
constraints, and `All` / `Any` / `AtLeast(n)` conditions. No text strings,
regex, jumps, alternatives, modules, rule files or condition expressions. No
malware-detection claims.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no additional API in 0.1.0 |
| `std` | no | Reserved; implies `alloc` |

## Example

```rust,ignore
use embedded_sec_signature_match::*;

static HDR: [PatternByte; 4] = [PatternByte::exact(0xE9), PatternByte::ANY,
                                PatternByte::masked(0x00, 0xF0), PatternByte::exact(0x02)];
static PATS: [Pattern<'static>; 1] = [Pattern::new(&HDR).at(0)];
static RULES: [Rule<'static>; 1] = [Rule::new(1, &PATS, Condition::All)];

// Or at runtime / compile time from hex text:
let marker = PatternBuf::<8>::parse("4C 49 43 ?? 4E 53 45")?;

let mut scanner = Scanner::<8, 15>::new(&RULES, 4 * 1024 * 1024)?; // 8 patterns, 15-byte carry, 4 MiB budget
for chunk in flash_reads {
    if scanner.feed(chunk)? == FeedStatus::BudgetExhausted { break; }
}
scanner.finish();
for r in scanner.results() { /* r.rule_id, r.verdict: Matched | NotMatched | Inconclusive */ }
```

Hex syntax (strict): two-character tokens separated by exactly one space,
each character a hex digit (either case) or `?`; at least one token not `??`.

## Resource use (estimates, not measurements)

| Item | Estimate |
|---|---|
| `Scanner<P, C>` | `16 * P + C + 48` bytes |
| `PatternBuf<N>` | `2 * N + 8` bytes |
| Time | naive O(n · Σm) comparisons worst case; `at(x)` patterns test one candidate; matched patterns retire |

No heap, no recursion, no `unsafe`.

## Limitations and unsupported cases

- Naive matching (no Boyer–Moore–Horspool / Aho–Corasick): fine for a handful
  of short patterns, slow for many long ones. Use the budget.
- Patterns are limited to `CARRY + 1` bytes; only the first match offset per
  pattern is recorded (no match counts or lists).
- Offsets are absolute stream offsets from scanner creation.
- Rules are trusted configuration; data is untrusted.

## Reused crates vs. new code

All new code, no runtime dependencies. Evaluated: yara-x (std, wasmtime,
MSRV 1.95), patterns (nightly `portable_simd`), procmod-scan (`Vec`-based, no
streaming), memchr (no wildcards). See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
