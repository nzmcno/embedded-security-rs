# Report agent-37 - boot-log-posture

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git operations. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| boot-log-posture (P2) | CREATE `embedded-sec-boot-log-posture` | crate (30 files) + `specifications/boot-log-posture.md` + `tasks/boot-log-posture.md` |

## Research evidence (2026-12-23)

- ESP-IDF tag v6.1.1 (Apache-2.0): bootloader_support, bootloader_start, esp_app_desc, esp_efuse_startup, esp_ota_ops, panic, log format, `rom/rtc.h`. Each pattern in `src/rules.rs` carries file, line, format string, emitting image and basis. All cited lines were printed again during review and compared with the table by eye.
- ROM text has no public source. Its line forms come from `docs/en/security/esp32s3_log.inc` and the esptool page "Boot Mode Selection" (read from the esptool repository). **The ESP32-S3 TRM was not consulted.**
- crates.io: `bootintel-detectors` 0.13.0 (std + regex, identification only; source read), `espmonitor` 0.10.0 and `esp-monitor` 0.3.1 (crate descriptions only), `distill-strip-ansi` 0.7.1 (MSRV 1.85). Two GitHub repository searches returned zero results. Not proof of absence.

## Design summary

72 patterns (63 read in source, 8 from documentation, 1 assumption). Stages `Unknown < Rom < Bootloader < Handoff < AppStartup < AppMain`. Confidence is the minimum of a stage cap, a boot cap and a pattern-basis cap; no security claim is ever High. "Not reported" is judged per boot, is at most Medium, and cannot be cleared by a Low-confidence claim. 16 finding codes `BLP-001`..`BLP-016`. Findings do not depend on the fact store.

`Handoff` exists because the bootloader prints its Secure Boot and flash-encryption state after "Loaded app from partition", where an application with silent start-up looks the same.

## Static self-review (as reviewer and compiler)

Read all of `src/` and re-derived the expected values in `tests/` (line numbers, stages, counters) by hand. Checked imports, const initializers, borrow scopes, `Option<T>: Copy` array repeats, `#[non_exhaustive]` use from integration tests, MSRV 1.81 APIs, and that no library path indexes, unwraps or panics.

Fixes made during review:

1. Specification threat model named `BLP-012` (download mode) for forged bootloader messages; the code is `BLP-009`.
2. Specification said about 60 rule comparisons; the table has 72 rules.
3. `src/rules.rs` claimed every format string is verbatim; the "is not bootable" entries and the crash line are joined from pieces. Documented.
4. `src/rules.rs` test used a redundant closure around `reset`; removed.
5. `tests/findings.rs`: empty-array comparisons without an inferable element type replaced by `is_empty()`; constant-size `vec!` replaced by arrays.

## Tests authored (not run)

81 test functions: 36 unit, 45 integration (facts 8, stages 13, findings 20, properties 4), plus one fuzz target.

## Deviation to disclose

The brief forbids running any script. Two kinds of inline Python were run: one-liners that parsed crates.io JSON, and one snippet that read `src/rules.rs` and measured string lengths and four test strings. Nothing from the package was executed.

## Unresolved issues / assumptions

- `waiting for download` has no source; it is marked `ObservedAssumption` and capped at Medium.
- An application that prints a complete fake ROM and bootloader sequence gets Medium for that fake boot. The genuine earlier boot is still judged separately.
- An application with silent start-up that prints a bootloader-style line right after the hand-off gets Medium.
- A number cut at the end of a line is only detected when the caller marks the line as truncated.
- Defaults (3 boot starts in 200 lines, noise threshold of one quarter) are own choices.
- RAM and stack figures are estimates. Licenses of `proptest` and `libfuzzer-sys` are UNVERIFIED at an exact version.
- Highest compile risk: const evaluation of the `RULES` table (const fns that move `Rule` fields and hold function pointers), proptest strategy types in `tests/robustness.rs`.
