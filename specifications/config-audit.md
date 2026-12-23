# Specification: embedded-sec-config-audit

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-22 |

## Problem

Embedded products ship build-time and run-time configuration (ESP-IDF `sdkconfig`,
NVS-backed settings, provisioning blobs). Security reviews repeatedly ask the same
questions: is secure boot on, is flash encryption in release mode, is JTAG left open,
is a default password still configured? This crate is a small, generic, table-driven
rule engine that evaluates caller-supplied typed key/value configuration against
caller-supplied static rules and emits value-free findings into a bounded sink, plus a
bounded `sdkconfig` line parser to produce the typed entries.

## Non-goals

- No Kconfig language parsing (dependencies, `depends on`, `select`): only the
  generated `sdkconfig` `KEY=value` output.
- No built-in policy: rule sets are data supplied by the caller. The ESP-IDF rule set
  shipped in `examples/` is illustrative.
- No reading of eFuses, flash or NVS (adapters belong elsewhere).
- No password strength estimation beyond length / non-empty / known-default checks.
- No storing, printing or exporting of secret values.

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `sdkconfig`,
`kconfig`, `config audit`, `configuration policy`) and per-crate API records.
Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| nom-kconfig | 0.13.0 | https://crates.io/crates/nom-kconfig | Parses Kconfig *language* files | Not `sdkconfig` values; no policy engine; std/nom | MIT |
| kconfirm-lib | 0.9.1 | https://crates.io/crates/kconfirm-lib | Static analysis of Kconfig language | GPL-2.0-only (BLOCKED_LICENSE for reuse); Kconfig language not values | GPL-2.0-only |
| kconfig | 0.1.0 | https://crates.io/crates/kconfig | KDE KConfig bindings | Unrelated domain | — |
| config-lib | 1.5.0 | https://crates.io/crates/config-lib | Multi-format config loading | std; loading not policy evaluation | not checked |
| sequoia-policy-config | 0.8.2 | https://crates.io/crates/sequoia-policy-config | Crypto policy config for Sequoia | Domain-specific | not checked |

No no_std, allocation-free, table-driven configuration *policy* evaluator with
secret-safe findings was found. Decision **CREATE**. Constant-time comparison reuses
`subtle` (no custom crypto).

## Public API (sketch)

```rust,ignore
pub enum ConfigValue<'a> { Bool(bool), Int(i64), UInt(u64), Str(&'a [u8]), Bytes(&'a [u8]),
    Unquoted(&'a [u8]) } // redacting Debug
pub struct ConfigEntry<'a> { key, value, sensitive }  // ConfigEntry::new(key, value) -> Result; .sensitive()
pub struct ConfigTable<'a, const N: usize>;           // push, entries(), lookup(key)
pub enum Severity { Info, Low, Medium, High, Critical }
pub enum Check<'r> { Required, Forbidden, Equals(ConfigValue<'r>), NotEquals(ConfigValue<'r>),
    IntRange { min: i64, max: i64 }, OneOf(&'r [&'r [u8]]), MinLength(usize), MaxLength(usize),
    Prefix(&'r [u8]), BoolMust(bool), Secret(SecretPolicy<'r>) }
pub struct SecretPolicy<'r> { min_len: usize, known_defaults: &'r [&'r [u8]] }
pub enum OnMissing { Ignore, Violation }
pub struct Rule<'r>;  // const fn new(id, severity, key, check, description); const fn on_missing(self, OnMissing)
pub enum FindingKind { Missing, ForbiddenPresent, TypeMismatch, NotEqual, EqualToForbidden, OutOfRange,
    NotInSet, TooShort, TooLong, PrefixMismatch, BoolMismatch, SecretEmpty, SecretTooShort, SecretKnownDefault }
pub struct Finding<'r> { rule_id, severity, key, kind }   // references rule data only
pub trait FindingSink<'r> { fn record(&mut self, f: Finding<'r>); }
pub struct FindingBuffer<'r, const N: usize>;               // bounded, counts dropped
pub fn validate_rules(rules: &[Rule<'_>]) -> Result<(), RuleError>;
pub fn evaluate<'r, S: FindingSink<'r>>(cfg: &[ConfigEntry<'_>], rules: &[Rule<'r>], sink: &mut S) -> Summary;
pub fn parse_sdkconfig_line(line: &[u8]) -> Result<Option<SdkconfigLine<'_>>, SdkconfigErrorKind>;
pub fn parse_sdkconfig<'a, const N: usize>(text: &'a [u8], scratch: &'a mut [u8],
    opts: &SdkconfigOptions<'_>, table: &mut ConfigTable<'a, N>) -> Result<SdkconfigStats, SdkconfigError>;
pub fn write_finding_json<W: core::fmt::Write>(f: &Finding<'_>, w: &mut W) -> core::fmt::Result;
pub fn write_entry_json<W: core::fmt::Write>(e: &ConfigEntry<'_>, w: &mut W) -> core::fmt::Result;
```

## Input/output formats

- Keys: 1..=128 bytes of ASCII `[A-Za-z0-9_.-]`.
- `sdkconfig` (format produced by ESP-IDF's kconfgen / kconfiglib, observed in public
  ESP-IDF projects): `KEY=y` → `Bool(true)`, `KEY=n` → `Bool(false)`,
  `# KEY is not set`, also with text behind it → `Bool(false)`, decimal → `Int` (or `UInt` if > i64::MAX),
  `0x`/`0X` hex → `UInt`, `"..."` → `Str` with `\"` and `\\` unescaped (escaped strings are
  copied into a caller scratch buffer, plain ones are borrowed), other unquoted values
  (e.g. `1.5`, empty, or a decimal with a leading zero) → `Unquoted(raw)`. Other `#` lines and blank lines are skipped. CRLF
  accepted.
- The reader that decides what a build uses is `esp-idf-kconfig` (`esp_kconfiglib/core.py` v3.15.0, checked
  2026-12-23; ESP-IDF v6.1.1 requires `>=3.11.1,<4.0.0`). It opens the file in Python text mode, so a lone CR
  ends a line (`_open_config`); it matches `CONFIG_…=` and `# CONFIG_… is not set` only at the start of a line
  and ignores what follows `is not set` (`_set_match`, `_unset_match`); it skips the lines between
  `# Deprecated options for backward compatibility` and `# End of deprecated options` (`_load_config`).
  It takes a value for a string option only in quotes, and it copies the text of an int option into the C
  header, where a leading zero means octal. `kconfgen` strips every line of `sdkconfig.defaults` first.
  Consequences here: a CR inside a line → `StrayCarriageReturn`; an indented assignment or indented
  `# KEY is not set` → `IndentedAssignment`; an assignment in the deprecated block is stored only if its key is
  not in the table yet; the two marker lines match after stripping white space as Python does; a repeated key
  outside the block is stored and counted in `SdkconfigStats::repeated`.
- Export: JSON object per finding: `{"rule":"..","severity":"high","key":"..","kind":".."}`;
  entry export writes `"value":"[REDACTED]"` for sensitive entries.

## Semantics

- Lookup: last occurrence of a key wins (matches `sdkconfig` override semantics).
- Missing key: `Required` → `Missing`; `Forbidden` passes; other checks follow the
  rule's `OnMissing` (default `Violation` → `Missing` finding).
- Type rules: `Int`/`UInt` compare numerically across both; `Str`/`Bytes` compare as
  bytes; `Unquoted` compares only with `Unquoted`; any other combination → `TypeMismatch`.
- `Secret`: value must be `Str`/`Bytes`; empty → `SecretEmpty`; shorter than `min_len` →
  `SecretTooShort`; equal to any known default → `SecretKnownDefault` using
  `subtle::ConstantTimeEq` over *all* defaults without early exit (length mismatch
  short-circuits per subtle's documentation; lengths are not treated as secret).

## Invariants

Findings never contain configuration values (only rule id, severity, rule key, kind).
`ConfigValue` Debug prints `Str(len=N)` / `Bytes(len=N)` / `Unquoted(len=N)`; sensitive entries print
`<redacted>`. Evaluation is O(rules × entries), no allocation, no recursion, no panics.

## Resource limits

`ConfigEntry` ≈ 28 bytes on 32-bit (key slice 8, value 16+tag, flag; estimate).
`ConfigTable<N>` ≈ N × 28 + 4. `FindingBuffer<N>` ≈ N × 32 + 8 (estimate).
`parse_sdkconfig` max lines 10 000 (configurable), max line 512 bytes.

## Error model

`ConfigError` (`InvalidKey`, `CapacityExceeded`), `RuleError { index, kind: RuleErrorKind }`
(`InvalidKey`, `EmptyId`, `InvalidRange`, `InvalidLengths`, `EmptySet`),
`SdkconfigError { line, kind: SdkconfigErrorKind }` (`LineTooLong`, `InvalidKey`,
`MissingEquals`, `UnterminatedString`, `TrailingData`, `StrayCarriageReturn`,
`IndentedAssignment`, `ScratchExhausted`, `TableFull`, `TooManyLines`). All `#[non_exhaustive]`, Copy, Display, `core::error::Error`.

## Dependencies / features

`subtle = { version = "2.6.1", default-features = false }` (BSD-3-Clause, no_std,
verified in local source `subtle-2.6.1/Cargo.toml` and `src/lib.rs`). Features `alloc`,
`std` reserved. Dev: `proptest = "1"`.

## Licensing rationale

MIT OR Apache-2.0, independently written. ESP-IDF option names are factual identifiers
cited from Espressif's public Kconfig reference; no Espressif text copied beyond names.

## Threat model

Configuration may contain credentials. The engine reads values but never copies them
into findings, Debug or export. Adversarial `sdkconfig` text: bounded lines, bounded
scratch, no panics, and no line that an ESP-IDF build reads differently may pass silently, except where the
difference depends on the Kconfig files (README, Limitations). A rule set is trusted caller data, but `validate_rules` rejects
malformed rules (inverted ranges, empty ids/keys).

## Synthetic examples

```text
CONFIG_SECURE_BOOT=y
# CONFIG_SECURE_FLASH_ENC_ENABLED is not set
CONFIG_BOOTLOADER_LOG_LEVEL=3
CONFIG_EXAMPLE_WIFI_PASSWORD="changeme"
```

ESP-IDF option names verified 2026-12-19 against
https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32s3/api-reference/kconfig.html
and https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/kconfig-reference.html
(v6.1.1). `CONFIG_ESP_SYSTEM_MEMPROT_FEATURE` / `_LOCK` exist in v5.3 and are not
present under that name in v6.1.1 (renamed to `CONFIG_ESP_SYSTEM_MEMPROT*`); the example
rule set is therefore marked illustrative and version-specific.

## Acceptance cases

1. Each `Check` variant: pass, violation, type mismatch, missing (both `OnMissing`).
2. Secret: empty, short, equal to default, equal to default with different length.
3. Findings buffer full → `dropped` counter, no panic.
4. Debug of sensitive entry/value does not contain the secret bytes.
5. `sdkconfig`: `y`/`n`/not-set/int/negative/hex/quoted/escaped/unterminated/CRLF/
   comment/blank/line too long/scratch exhausted/table full/CR inside a line/indented/
   text after `is not set`/deprecated block/unquoted text/leading zero/repeated key.
6. `validate_rules` rejects inverted range and empty id.
7. proptest/fuzz: arbitrary text never panics in `parse_sdkconfig`.

## Validation status

NOT_RUN.
