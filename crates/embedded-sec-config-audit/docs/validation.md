# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example esp_idf_sdkconfig_audit
cd fuzz && cargo +nightly fuzz run sdkconfig_evaluate
```

## Hardware validation plan

Embed a real project's `sdkconfig` (non-secret) as a byte array in a test firmware,
parse and evaluate on ESP32-S3, record stack high-water mark and binary size impact of
`subtle` + engine. Cross-check the illustrative rule names against the exact IDF version
in use.

## Authored tests

- Unit tests: key validation boundaries, redacting Debug, table capacity/last-wins,
  every `Check` variant (pass/violation/type mismatch/missing), int range extremes,
  secret empty/default/short/exact-min, buffer overflow counting, rule validation,
  sdkconfig line forms, integer/hex overflow boundaries, quoted escapes, scratch/table/
  line-count limits, JSON export escaping and redaction.
- `tests/integration.rs`: synthetic ESP-IDF sdkconfig end-to-end audit with expected
  findings; programmatic config; no secret in any export or Debug output.
- `tests/proptest_never_panics.rs`: never-panic over arbitrary text, int/hex round
  trips, IntRange vs reference predicate, constant-time default detection vs reference.
- `fuzz/fuzz_targets/sdkconfig_evaluate.rs`.

## Static review (independent)

- Reviewer: reviewer-22, 2026-12-19. Static reading only; nothing compiled or run.
  Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README,
  docs. `subtle` API against local source subtle-2.6.1 (`impl<T: ConstantTimeEq>
  ConstantTimeEq for [T]` not feature-gated; `From<u8> for Choice`, `BitOrAssign`,
  `From<Choice> for bool`; its docs state the slice comparison short-circuits on length
  mismatch, and README, design.md and `engine.rs` say lengths are not hidden). `const fn`
  struct-update builders (no drop glue: OK), `[CONST; N]` initialisers, static rule
  tables with `&[b"x", b"yy"]` coercions, `parse_sdkconfig` lifetimes (`mem::take` +
  `split_at_mut_checked` on `&'a mut [u8]`), the `err` closure (`Copy`, captures `&u32`),
  MSRV-1.81 APIs (`trim_ascii` 1.80, `split_at_mut_checked` 1.80, `utf8_chunks` 1.79).
- Findings are value-free by construction (`Finding<'r>` borrows rule data only).
- ESP-IDF option names in `examples/esp_idf_sdkconfig_audit.rs` (labelled ILLUSTRATIVE)
  checked against the ESP-IDF `release/v5.3` Kconfig sources
  (`components/bootloader/Kconfig.projbuild`, `components/esp_system/Kconfig`):
  `SECURE_BOOT`, `SECURE_BOOT_V2_ENABLED`, `SECURE_FLASH_ENC_ENABLED`,
  `SECURE_FLASH_ENCRYPTION_MODE_RELEASE`, `SECURE_BOOT_ALLOW_JTAG`,
  `SECURE_FLASH_UART_BOOTLOADER_ALLOW_ENC`, `SECURE_FLASH_UART_BOOTLOADER_ALLOW_CACHE`,
  `SECURE_BOOT_INSECURE`, `SECURE_INSECURE_ALLOW_DL_MODE`, `BOOTLOADER_LOG_LEVEL`
  (int: NONE=0 … VERBOSE=5), `BOOTLOADER_LOG_LEVEL_INFO`, `ESP_SYSTEM_MEMPROT_FEATURE`,
  `ESP_SYSTEM_PANIC_GDBSTUB`: all present. On `master`, `ESP_SYSTEM_MEMPROT_FEATURE` is
  absent (now `ESP_SYSTEM_MEMPROT*`), matching the example's version note.
- Changes: the example comment called the `BOOTLOADER_LOG_LEVEL` mapping an unverified
  assumption; it now cites the v5.3 Kconfig check. `SdkconfigStats::skipped` now uses a
  saturating increment (a theoretical overflow when `max_lines == u32::MAX`).
- Open: the `SECURE_FLASH_UART_BOOTLOADER_ALLOW_*` and `SECURE_BOOT_ALLOW_JTAG` options
  exist only under development-mode / insecure dependencies (rules use
  `OnMissing::Ignore`, consistent). `ESP-SEC-003` reports `Missing` when flash encryption is
  off (choice symbol not written). Both are acceptable for an illustrative set.
- Compile confidence (estimate, not a compilation result): high.

## Change after the review (coordinator, 2026-12-23)

A comparison with Espressif's reader (`esp-idf-kconfig` v3.15.0, `esp_kconfiglib/core.py`) showed four cases in
which this parser reported a value that the build does not use, so an insecure option could pass the audit:

- `# note<CR>CONFIG_X=y`: ESP-IDF reads the assignment, this parser skipped it as a comment.
- An indented `CONFIG_X=y`: ESP-IDF ignores it in `sdkconfig`, this parser stored it.
- `# CONFIG_X is not set (note)`: ESP-IDF unsets the option, this parser skipped the line.
- An assignment in the block of deprecated options replaced the value above it.

Fixed as described in the specification, with two unit tests. The earlier review (reviewer-22) and the
coordinator had missed this. Independently reviewed by reviewer-39 on 2026-12-23 (next section); nothing was
compiled or executed.

## Parser differential review (reviewer-39, 2026-12-23)

Method: reading only; nothing was compiled or executed. `parse_sdkconfig` and `parse_sdkconfig_line`, including the
change above, were compared with `esp-idf-kconfig` v3.15.0 (`esp_kconfiglib/core.py`, `kconfgen/core.py`).

The change above: no compile error found by reading, and the expected test values match a calculation by hand. Two
gaps in it, both fixed:

- An indented `# CONFIG_X is not set` was a comment. `kconfgen` strips every line of `sdkconfig.defaults` and unsets
  the option, so `CONFIG_SECURE_BOOT=y` above it passed. It is now `IndentedAssignment`.
- The two marker lines of the deprecated block were recognised only without other white space, such as a no-break
  space, at the end. ESP-IDF strips it, so values inside the block replaced live ones.

Also fixed:

- `CONFIG_PASSWORD=text` without quotes was `Str` and could pass `Secret`, `Prefix`, `MinLength` and `OneOf`. ESP-IDF
  ignores it for a string option and uses the default. New type `ConfigValue::Unquoted`.
- `010` was 10. ESP-IDF copies it into the C header, where it is 8. Now `Unquoted`.
- New counter `SdkconfigStats::repeated`, because the last assignment is not always the one the build uses.

Open, because it needs the Kconfig files: option types, ranges, choices, `# default:` lines and renamed options
(README, Limitations). Details: `reports/reviewer-39.md`.

New tests: `unquoted_text_is_not_a_string`, `unquoted_text_keeps_its_own_type`,
`deprecated_markers_end_with_any_python_white_space`; four existing tests extended.

Compile confidence (estimate, not a compilation result): high.

## Review of later changes (independent)

Reviewer: reviewer-46. Date: 2026-12-23. Commit: d06b87c6. Method: reading only; nothing was compiled or run.
Validation stays **NOT_RUN**.

Compared again with `esp-idf-kconfig` v3.15.0 (`esp_kconfiglib/core.py`, `esp_kconfiglib/constants.py`,
`kconfgen/core.py`): line and marker stripping, the two line patterns, inline comments, quoted and unquoted values,
booleans, integers, and the block of deprecated options, which a build skips. Expected test values and counters were
traced by hand.

No error found and nothing changed. No input found that passes silently although the build reads it differently, except
the cases that need the Kconfig files (README, Limitations). Input such as a byte order mark or a no-break space before
a line gives an error, and `1_000`, `+5` or `yes` do not pass as a number or a boolean.

Open: `# CONFIG_X is not set` for an option that is not boolean is ignored by ESP-IDF, while the crate stores
`Bool(false)`. The type is not in the file.

Compile confidence (estimate, not a compilation result): high.
