# reviewer-36 — independent static review (wave 6)

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run;
no state-changing git commands. Compile statements are **estimates**.

Assigned crate: `embedded-sec-boot-log-posture`.

## Errors fixed: 3 (behaviour), 0 compile errors

| File | Issue | Fix |
|---|---|---|
| `src/analyzer.rs`, `start_boot` and `report` | A boot was judged only from `Handoff` on. With bootloader and start-up logs off, an application that imitated a reset straight after the ROM's `entry` line removed the genuine boot from `BLP-001`/`BLP-002`. | Every boot that got past the ROM output is judged when the next one starts; the last boot is judged once it left `Rom`. Such boots give Low confidence. |
| `src/analyzer.rs`, `track_stage` (banner) | With ROM output off, an application could print `ESP-ROM:x` and a claim, then reset. The genuine banner joined that fake boot, so the claim counted for the genuine boot. | A banner opens a new boot if a protection was already stated. ESP-IDF prints the banner before any state message. |
| `src/rules.rs`, `src/fact.rs` | `flash_encrypt.c:535` prints "Flash encryption completed" even if the eFuse write failed; `bootloader_utility.c:755` then prints a failure that was not recognised. Result: reported as completed, no `BLP-004`. | `FlashEncryptionMessage::EnableFailed`; patterns for `bootloader_utility.c` lines 729, 749 and 755. |

Tests added: three in `tests/stages.rs`, one in `tests/findings.rs`; cases added to three existing tests.

Documentation corrected:

- **Forgery limits.** A "complete fake ROM and bootloader sequence" is not needed: one forged `rst:` or
  `ESP-ROM:` line plus the claim gives Medium. The silent start-up case also clears `BLP-001`/`BLP-002` for
  the **genuine** boot; neither the README nor the specification said so.
- **`CaptureStart::BeforeReset`** gave High to a ROM line printed by an application that ran between the start
  of the capture and the reset. Now documented as "device off or held in reset". Code unchanged.
- **"0 plaintext flashes left".** The specification said 1 in development mode and 0 otherwise. A development
  device re-flashed once in plaintext has three bits set and prints 0, while
  `esp_get_flash_encryption_mode` still returns development. Raising no finding for 0 is right, because the
  mode is unknown.
- `BLP-003` is raised on a normal first boot with Secure Boot ("not enabled yet"); now a README limitation.

## Checked without a finding

- **Emitters**: compared with `CMakeLists.txt` and the `BOOTLOADER_BUILD` guards. `bootloader_utility.c` is also
  compiled into default applications, but the security messages are in a static function that is reached only
  through `bootloader_utility_load_boot_image`; I found no caller in the application files that I read.
- **Security claims are never High**: every rule that makes a claim has a tag that moves the stage out of `Rom`
  before the line is recorded.
- **Hiding a finding**: raised findings are never removed. A later line can replace the evidence only with
  stronger evidence.
- **Compile risks**: `const fn` rule builders copy fields and `Rule` has no drop glue; function pointers are
  `Sync`; range and slice patterns, `impl Iterator` captures and library calls fit Rust 1.81. Strategy types
  were checked in the proptest 1.12.0 source.
- **Bounds**: `clean`, `prefix`, `scan`, `text`: all offsets are checked or proven in range.
- **Expected values in `tests/`**: line numbers, boot numbers, stages, counters and window limits recomputed by
  hand; all match. The table has 75 rules; `tagged_cases` has 70 plus the 5 tested elsewhere.

## Open

- **The central promise does not hold for every application.** One built without start-up logs can state a
  protection as enabled at Medium and clear `BLP-001`/`BLP-002` in the genuine boot. The bootloader prints its
  genuine messages in the same place, so text alone cannot separate them.
- The ROM's own Secure Boot verdict is not recognised. An ESP-IDF test expects `secure boot verification failed`
  (`pytest_secure_boot.py:245`). If added, claims in stage `Rom` must be capped at Medium.
- The warnings about un-revoked key digest slots are not recognised (`secure_boot_v2/secure_boot.c:354`,
  `secure_boot.c:141`); they would fit `BLP-008`.
- With ROM output and the bootloader banner both off, a reset is not noticed.
- `reports/agent-37.md` still names 72 patterns and the old residual cases (not my file).

Compile confidence (estimate): **high**.
