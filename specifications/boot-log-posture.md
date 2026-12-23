# Specification: embedded-sec-boot-log-posture

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-37 |

## Problem

An authorized assessor often has a console capture of an ESP32-S3 before anything else.
The ROM, the ESP-IDF second-stage bootloader and the application start-up code print
facts that matter for security: reset reason, boot mode, versions, partition table, Secure
Boot and flash-encryption messages, OTA state. Reading them by eye invites two mistakes:

1. treating a missing message as proof (log levels can suppress any of them), and
2. trusting a line because it looks like a bootloader line (the application can print
   any text it likes, including a complete fake boot).

This crate extracts bounded facts from supplied lines, records the boot stage and a
confidence for each, and raises findings that are worded accordingly.

## Non-goals

- No proof of any security state. eFuse contents are the authority
  (`embedded-sec-efuse-posture` interprets supplied eFuse words).
- No serial port access, line framing from chunks (`embedded-sec-serial-records`) or
  general log normalization (`embedded-sec-log-normalize`).
- No reset, no download-mode interaction, no writing to a device.
- No other chips. Classic ESP32, C-series and P4 print different ROM and Secure Boot V1 text.
- No storage or export of line text beyond the bounded fields listed below.

## Evidence of gap

Checked 2026-12-23 through `https://crates.io/api/v1/crates?q=<terms>`: `esp-idf log`,
`boot log parser`, `esp32 boot log`, `esp log parser`, `esp32 monitor`,
`serial log analysis`, `bootloader log`, `ansi strip no_std`; and the GitHub repository
search API: `esp32 boot log parser`, `esp-idf log security analyzer` (zero results each).
Negative results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| bootintel-detectors | 0.13.0 | https://crates.io/crates/bootintel-detectors | Regex detectors for bootloader, kernel and SoC identity in boot logs, including the ESP ROM id and the ESP-IDF banner version (`src/lib.rs` read) | `std` + `regex`, MSRV 1.90, `String` output; no ESP Secure Boot, flash-encryption, partition or OTA facts; no boot stage or spoofing model | Apache-2.0 (crates.io metadata) |
| espmonitor, esp-monitor | 0.10.0, 0.3.1 | https://crates.io/crates/espmonitor, https://crates.io/crates/esp-monitor | Host serial monitors | Judged from crate descriptions only; monitors, not analysis | not checked |
| distill-strip-ansi | 0.7.1 | https://crates.io/crates/distill-strip-ansi | ANSI stripping, `no_std` without `std` feature (`src/lib.rs` read) | MSRV 1.85, above our 1.81; only the escape step | MIT OR Apache-2.0 |
| embedded-sec-log-normalize | this repo | ../crates/embedded-sec-log-normalize | Parses one ESP-IDF line into level, time, tag, message | No multi-line state, no boot facts | MIT OR Apache-2.0 |

Decision **CREATE**: an analysis layer. ANSI and prefix handling (about 100 lines) is
repeated locally so that the package stays independent, as the architecture standard allows.

## Format facts

All ESP-IDF citations are tag v6.1.1 (Apache-2.0), read 2026-12-23. Every pattern in
`src/rules.rs` carries its file, line, format string, emitting image and basis:

- `Source`: format string read in ESP-IDF source.
- `Documentation`: line form read in a log printed in ESP-IDF documentation. Used for ROM
  text, because the ROM source is not public, and for older ESP-IDF line forms.
- `ObservedAssumption`: no source found. One pattern: `waiting for download`.

Line prefix (`components/log/include/esp_log_format.h:16-19`,
`components/log/src/log_format_text.c:63-70`): optional colour `ESC [ 0 ; 3x m`, level
letter `E W I D V`, optional `(timestamp)`, tag, `: `, message, optional `ESC [ 0 m`.
Timestamps may be milliseconds, `HH:MM:SS.sss` or `YY-MM-DD HH:MM:SS.sss`
(`components/log/Kconfig.format`). The DRAM form has no timestamp.

Which image can print a message comes from
`components/bootloader_support/CMakeLists.txt`: `flash_encryption/flash_encrypt.c`,
`secure_boot_v2/secure_boot.c` and `secure_boot_signatures_bootloader.c` are compiled only
under `BOOTLOADER_BUILD` (the TEE build does not apply to ESP32-S3), `esp_image_format.c`
also into default applications.

Remaining plaintext flashes: `left = (bits - count) / 2`, forced to 0 when the counter is
write-protected (`flash_encryption/flash_encrypt.c:92-96`). ESP32-S3 has a 3-bit
`SPI_BOOT_CRYPT_CNT` (`components/efuse/esp32s3/esp_efuse_table.csv:150`), so the value is
1 only while one bit is set and the counter is writable, and 0 otherwise. One means
development mode. Zero does not prove release mode: a development-mode device that was
re-flashed once in plaintext has three bits set, and release mode also needs the eFuses that
disable manual encryption and the caches in download mode
(`components/bootloader_support/src/flash_encrypt.c`, `esp_get_flash_encryption_mode`).

`Flash encryption completed` is printed even when the eFuse write failed
(`flash_encryption/flash_encrypt.c:535`); the bootloader then prints `Enabling of Flash
encryption failed` (`bootloader_utility.c:755`).

Order of messages: the bootloader prints `Loaded app from partition` *before* the Secure
Boot and flash-encryption steps (`bootloader_utility.c:477`, then `load_image`).

Reset codes: `components/esp_rom/esp32s3/include/esp32s3/rom/rtc.h:73-92`. The numeric code
is used; the ROM's name string is ignored (it prints `POWERON`, the header says
`POWERON_RESET`).

Boot-mode strings: esptool documentation, "Boot Mode Selection",
https://docs.espressif.com/projects/esptool/en/latest/esp32s3/advanced-topics/boot-mode-selection.html
(read as reStructuredText from the esptool repository). The ESP32-S3 TRM was not consulted.

## Public API (sketch)

```rust,ignore
pub struct BootLogAnalyzer<const FACTS: usize>;
impl BootLogAnalyzer<FACTS> {
    pub const fn new(config: AnalyzerConfig) -> Self;
    pub fn push_line(&mut self, line: &[u8]);            // one line, terminator optional
    pub fn push_truncated_line(&mut self, line: &[u8]);  // framer said it is incomplete
    pub fn push_log(&mut self, log: &[u8]);              // whole lines, split at LF
    pub fn facts(&self) -> impl Iterator<Item = &FactRecord>;
    pub const fn stats(&self) -> &LineStats;
    pub const fn boots(&self) -> u16;
    pub const fn stage(&self) -> Stage;
    pub fn report(&self) -> Report;                      // findings so far
}
```

## Input/output formats

Input: bytes of console lines in order, from **one** console. Output: `FactRecord`
(fact, `&'static Citation`, stage, confidence, boot number, first line number,
occurrences), `Report` (at most one `Finding` per code, with count and strongest
evidence) and `LineStats`.

Text kept: ROM id (24 bytes), ESP-IDF, app and project strings (32), compile time (32),
partition label (16), ELF SHA-256 prefix (16). Non-printable bytes become `?`.

## Stage model

`Unknown < Rom < Bootloader < Handoff < AppStartup < AppMain`; within a boot the stage only
moves forward.

| Evidence | Effect |
|---|---|
| `ESP-ROM:` line; `rst:` line not belonging to the current ROM output | new boot, `Rom` |
| ESP-IDF bootloader banner when this boot already had one, already stated Secure Boot or flash encryption, or already left `Bootloader`, or no boot is open | new boot, `Bootloader` |
| log line with a tag used by the bootloader | `Rom` to `Bootloader` |
| `Loaded app from partition`, `Fast booting app` | `Handoff` after that line |
| log line with any other tag; message only the app image contains; plain text after the ROM's `entry` line | `AppStartup` |
| tag `main_task` | `AppMain` |
| lines dominated by non-printable bytes | none |

`Handoff` exists because the last bootloader messages and the first output of an
application whose start-up logs are off cannot be told apart.

## Confidence

The minimum of these caps:

| Cap | Value |
|---|---|
| Stage | `Rom` High; `Bootloader`, `Handoff` Medium; `AppStartup` Medium, but Low for security claims; `AppMain`, `Unknown` Low |
| Boot | High only for the first boot, when the caller states the capture began with the device off or held in reset and no readable text came first. Otherwise Medium for a boot opened by a ROM line and Low for one opened by a bootloader banner alone |
| Basis | `Source`, `Documentation` High; `ObservedAssumption` Medium |

So no security claim is ever High: console text is not authenticated.

## Findings

`BLP-001`..`BLP-016`, see `src/finding.rs` and the README. "Not reported" findings are
computed per boot, at most Medium, and Medium only if Info-level bootloader output was
seen in a boot that reached the application. A boot is judged when the next one starts, if it
got past the ROM output (`entry` line or any later stage), and at the end of the capture if it
left `Rom` or no boot was judged before. A claim counts as reported only with confidence
Medium or better, so an application that visibly started cannot clear the finding by printing
one line. The threat model lists the cases where it can.
Default repeated-reset rule: 3 boot starts within 200 lines (own choice, configurable).

## Invariants

- `total == blank + log + plain + noisy`.
- Stored facts never exceed `FACTS`; the excess is counted and raises `BLP-016`.
  Findings do not depend on the fact store.
- Truncated lines can move the stage but never yield facts.
- No panics; no recursion; work per line is bounded.

## Resource limits

Cleaned line buffer 256 bytes on the stack; longer lines are treated as truncated. Work per
line: O(min(length, bytes needed to fill 256)) plus about 70 rule comparisons plus
O(`FACTS`) for duplicate detection. RAM estimate: about 60 to 70 bytes per fact slot plus
about 500 bytes.

## Error model

None. Every byte sequence is acceptable input, so no operation is fallible; degraded input is
visible in `LineStats` and `BLP-016`. Configuration values are clamped to documented ranges.

## Dependencies / features

No runtime dependencies. `alloc` and `std` exist for template parity only. Dev: `proptest`.
Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independently written, MIT OR Apache-2.0. Short format strings are quoted from Apache-2.0
ESP-IDF sources because interoperating with them requires the literal text; each is cited.

## Threat model

- Hostile application: prints imitations. Countered by stage tracking, confidence caps and
  `BLP-009`. Not countered:
  1. Imitated reset. A forged `rst:` or `ESP-ROM:` line followed by a claim gives Medium for
     that fake boot; no complete sequence is needed. The earlier genuine boot is still judged
     on its own.
  2. Silent start-up. An application chooses its own log level. If it speaks right after the
     bootloader (`Handoff`), or right after the ROM when the bootloader is silent too, its
     claims get Medium **within the genuine boot** and clear `BLP-001` and `BLP-002` for it.
     Text alone cannot separate these cases, so an absent finding proves nothing.
  3. With ROM output and the bootloader banner both off, a reset leaves no trace and the
     following boot is not judged on its own.
- Hostile bootloader: every bootloader line may be false. Out of scope.
- Hostile bytes: no panic, bounded work and memory, sanitized text.

## Synthetic examples

All fixtures are generated in the tests from the cited format strings with invented values.

## Acceptance cases

Each fact and each finding on and off; ANSI, CRLF, truncated, garbage and overlong lines;
several boots with resets at different stages; app-printed Secure Boot line; fake reboot;
capacity 0 and full; repeated-reset window boundaries; property test for panics.

## Validation status

NOT_RUN.
