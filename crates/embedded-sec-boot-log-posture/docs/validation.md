# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example assess_log
cd fuzz && cargo +nightly fuzz run analyze_log -- -max_total_time=600
```

## Source cross-check

For every entry of `citations()` with basis `Source`, confirm that the format string stands
at the cited line of the ESP-IDF v6.1.1 tree.

## Hardware validation plan

On an ESP32-S3 development board owned by the assessor, with test firmware and no production
keys: capture from before reset with bootloader log level Info, Warning and None, with colours
on and off, and with each timestamp source. Compare stages, facts and `BLP-001`/`BLP-002`
confidence with the known configuration. Use eFuse emulation for the Secure Boot and flash
encryption messages; do not burn eFuses. Record the text printed in ROM download mode to
settle the one assumed pattern. Do not commit the captures.

## Authored tests

- Unit (`src/`): text bounds and sanitizing; number scanners; escape removal, orphan colour
  codes, noise threshold, length boundary; every timestamp form, tag length boundary; stage
  and confidence order; reset codes 0..=255; finding codes; rule table self-match and citation
  completeness; reset line, partition row and crash line parsers; configuration clamping.
- `tests/facts.rs`: every tagged pattern on, and off under another tag, without prefix and with
  extra text; ROM lines; partition rows; cut and out-of-range values; stored text bounds;
  record metadata.
- `tests/stages.rs`: stage walk; confidence for known and unknown capture start; application
  imitation of Secure Boot and flash-encryption lines; faked reboot; banner without ROM output;
  capture starting mid-run; boots interrupted at different stages.
- `tests/findings.rs`: every finding on and off; "not reported" confidence rules; repeated
  reset window boundaries; ANSI and CRLF; truncated, overlong and garbage lines; statistics;
  fact capacity 0, 2 and duplicates.
- `tests/robustness.rs` (proptest): arbitrary bytes, shuffled and truncated lines, a log cut at
  any byte, line-wise and buffer input agree.
- `fuzz/fuzz_targets/analyze_log.rs`.

## Static review (independent)

- Reviewer: reviewer-36. Date: 2026-12-23. Static reading only; nothing compiled or run.
  Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`,
  THIRD_PARTY_NOTICES, CHANGELOG and the specification; message meaning and emitting image
  against ESP-IDF v6.1.1 source; proptest 1.12.0 source for the strategy types.
- Definite compile errors found: none. No panic path found in `clean`, `prefix`, `scan`, `text`
  or `rules`.
- Fixed (behaviour, with tests):
  - A genuine boot with silent bootloader and start-up logs escaped `BLP-001`/`BLP-002` when the
    application imitated a reset straight after the ROM output.
  - With ROM output off, a claim printed before a reset counted for the next genuine boot.
  - `Flash encryption completed` followed by a failure message raised no finding; three failure
    patterns added (`FlashEncryptionMessage::EnableFailed`).
- Corrected documentation: the residual forgery cases, the meaning of "0 plaintext flashes
  left", and the precondition of `CaptureStart::BeforeReset`.
- Open:
  - A hostile application without start-up logs can state a protection as enabled at medium
    confidence and clear `BLP-001`/`BLP-002` in the genuine boot. Text alone cannot prevent this.
  - The ROM's Secure Boot verdict and the un-revoked key digest slot warnings
    (`secure_boot_v2/secure_boot.c`, `secure_boot.c`) are not recognised.

## Change after the review (coordinator, 2026-12-23)

The reviewer listed as open that the warnings about un-revoked Secure Boot key digest slots were not
recognised. Both messages (`secure_boot_v2/secure_boot.c:354`, bootloader; `secure_boot.c:141`, application) now
give `ControlLeftOpen(UnusedDigestSlot)` and `BLP-008`; the cited lines were compared with the ESP-IDF v6.1.1
files. Two cases added to `tests/facts.rs`. Independently reviewed afterwards, see below; nothing was compiled
or executed.

## Review of the change after the review (reviewer-38, 2026-12-23)

Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**. No error found.

- Both patterns match ESP-IDF v6.1.1 in tag, text and line (354 and 141). `secure_boot_v2/secure_boot.c` is
  compiled only into the ESP32-S3 bootloader (`CMakeLists.txt`); the code in `secure_boot.c` stands inside
  `#ifndef BOOTLOADER_BUILD`, so only the application prints it.
- Stage logic: the application pattern moves the stage to `AppStartup` although the bootloader also uses the
  tag `secure_boot`. Its confidence is therefore low, and it does not raise `BLP-009`. The bootloader pattern
  keeps `Handoff` and medium confidence.
- Neither message counts as a statement that Secure Boot is enabled, so neither clears `BLP-001`.
- Count: 77 rules, 72 entries in `tagged_cases` plus 5 tested elsewhere.
- Added: test `unused_digest_slot_warnings_show_which_image_runs` in `tests/stages.rs`.
