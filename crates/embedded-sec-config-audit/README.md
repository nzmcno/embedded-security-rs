# embedded-sec-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

A small, table-driven, allocation-free rule engine for **authorized** configuration
security reviews. Callers supply typed key/value configuration (`Bool`, `Int`, `UInt`,
`Str`, `Bytes`, `Unquoted`) and static rule tables; evaluation emits findings into a bounded sink.
Findings reference only the rule id and key — never configuration values — and
sensitive entries are redacted in `Debug` and export. Secret-quality checks compare
against caller-supplied known defaults in constant time (`subtle`). A bounded ESP-IDF
`sdkconfig` parser produces the typed entries.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API difference today |
| `std` | no | implies `alloc`; reserved |

## Example

```rust,ignore
use embedded_sec_config_audit::*;

static RULES: &[Rule<'static>] = &[
    Rule::new("SB", Severity::High, b"CONFIG_SECURE_BOOT", Check::BoolMust(true), "secure boot"),
    Rule::new("JTAG", Severity::Critical, b"CONFIG_SECURE_BOOT_ALLOW_JTAG", Check::BoolMust(false), "jtag")
        .on_missing(OnMissing::Ignore),
];

let mut scratch = [0u8; 256];
let mut table: ConfigTable<'_, 64> = ConfigTable::new();
parse_sdkconfig(sdkconfig_bytes, &mut scratch, &SdkconfigOptions::new(&[]), &mut table)?;
let mut findings: FindingBuffer<'static, 16> = FindingBuffer::new();
let summary = evaluate(table.entries(), RULES, &mut findings);
```

`examples/esp_idf_sdkconfig_audit.rs` contains an **illustrative** ESP-IDF rule set
(secure boot, flash encryption release mode, JTAG, UART bootloader encryption/cache
access, ROM download mode, memory protection, bootloader log level, GDBStub, default
Wi-Fi password) with option names checked against Espressif's public Kconfig reference
(v5.3 and v6.1.1) — see the file header for version caveats.

## Checks

`Required`, `Forbidden`, `Equals`, `NotEquals`, `IntRange { min, max }`, `OneOf`,
`MinLength`, `MaxLength`, `Prefix`, `BoolMust`, `Secret(SecretPolicy { min_len, known_defaults })`.
Missing keys: `OnMissing::Violation` (default) or `OnMissing::Ignore`. Last occurrence
of a key wins.

## Resource use (estimates, not measurements)

- `ConfigEntry` ≈ 28 bytes, `Finding` ≈ 24 bytes on 32-bit targets.
- `ConfigTable<N>` ≈ 28·N + 4 bytes; `FindingBuffer<N>` ≈ 24·N + 8 bytes.
- `evaluate` is O(rules × entries), constant stack.
- `parse_sdkconfig`: lines ≤ 512 bytes, ≤ 10 000 lines by default; escaped strings use caller scratch.

## Limitations and unsupported cases

- No Kconfig language (dependencies/choices); only generated `sdkconfig` values.
- No combinators (`any of these rules`), no cross-key conditions (e.g. "JTAG only matters if secure boot is on").
- Equality and set checks on non-secret values are not constant time; use `Check::Secret` for secrets.
- `subtle`'s slice comparison returns early on length mismatch: secret lengths are not hidden.
- Repeated keys give no finding; the last occurrence wins. `SdkconfigStats::repeated` counts them. If it is not
  zero, do not rely on the result: ESP-IDF keeps the earlier value if the later one does not fit the type of
  the option, and a choice member set to `y` stays selected after a later `is not set`.
- `parse_sdkconfig` follows Espressif's own reader (`esp-idf-kconfig` v3.15.0) for line endings, indentation,
  `is not set` and the block of deprecated options. A carriage return inside a line and an indented assignment
  or `is not set` are errors: ESP-IDF ignores such indented lines in `sdkconfig` and reads them in
  `sdkconfig.defaults`.
- An unquoted value that is not `y`, `n` or an integer is `Unquoted`, and checks on text report a type mismatch.
  ESP-IDF ignores such a value for a string option and uses the default. A decimal number with a leading zero is
  `Unquoted` too, because the C compiler reads it as octal. `Required` only checks that the key is present.
- The parser does not know the type, range, dependencies or choice of an option. It cannot see that ESP-IDF
  - reads a hex option without `0x` as hex (`10` is 16, the parser says 10),
  - ignores `0x10` for an int option, and values that are out of range or not visible,
  - keeps only the last member of a choice that is set to `y`,
  - treats the line after `# default:` as a default, which the Kconfig default may replace,
  - reads an empty assignment in `sdkconfig.defaults` as `n` (a type mismatch here).

  Audit the `sdkconfig` that the build wrote, not `sdkconfig.defaults` or a file edited by hand.
- ESP-IDF does not read the block of deprecated options. Values in it are kept only for keys that appear
  nowhere else, so rules may use old names; in a file edited by hand they prove nothing. Check
  `SdkconfigStats::deprecated` if that matters.
- Comments behind an unquoted value (`CONFIG_A=y # note`) are read as part of the value, which gives a type
  mismatch rather than a pass. Renamed options are not mapped to their new names; some are inverted when
  renamed, so check the new name as well.

## Reused crates vs. new code

- Reused: [`subtle`](https://crates.io/crates/subtle) (BSD-3-Clause) for constant-time equality.
- New: rule engine, findings, sdkconfig parser, JSON export.

## License

Licensed under either of MIT or Apache-2.0 at your option.
