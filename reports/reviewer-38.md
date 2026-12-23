# reviewer-38 — independent static review of five changes made after their review

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run; no
state-changing git commands. Every compile statement is an **estimate**.

Scope: only the coordinator's change after the review in each crate, and the code needed to judge it.

| Crate | Change | Result |
|---|---|---|
| `embedded-sec-advisory-match` | `EcosystemSuffix` | 1 test that would have failed, fixed |
| `embedded-sec-flow-acl` | `MisleadingCharacter` | 2 gaps in the character set, fixed |
| `embedded-sec-matter-onboarding-audit` | `UnsupportedQrVersion` | no error found |
| `embedded-sec-elf-hardening` | strict symbol table size | no error found |
| `embedded-sec-boot-log-posture` | `UnusedDigestSlot` | no error found, 1 test added |

## embedded-sec-advisory-match

Checked: `may_name`, `has_suffix`, `evaluate_pair`, matches on `IndeterminateReason`, tests, documentation, and
the ecosystem table of OSV schema 1.9.3.

- **Fixed (test):** `package_identity_is_exact` still expected `NotApplicable` for `crates.io:other` against
  `crates.io`. The change makes this `Indeterminate(EcosystemSuffix)`, so the test would have failed. The case is
  now `crates.io-other`.
- **Added:** test `ecosystem_suffix_does_not_hide_other_entries`, a README limitation, a paragraph in
  `docs/design.md`.
- **False "not affected":** `NotAffected` cannot result while an entry is undecided because of its suffix. No
  panic path in the new code.
- **Open:** two different suffixes give `NotApplicable`, that is no finding, even if they concern the same system.
  Example: `Ubuntu:Pro:18.04:LTS` against `Ubuntu:18.04:LTS`. The same holds for an empty suffix (`Debian:`
  against `Debian:12`). Both are now documented, not changed.
- **Open:** the over-caution named for `Homebrew` also applies to Maven, Packagist and Echo, where the schema gives
  a missing suffix a fixed meaning. This errs on the safe side.

Compile confidence (estimate): high.

## embedded-sec-flow-acl

Checked: `is_misleading`, `parse_line`, error columns, tests, property tests, fuzz assertion, documentation, and the
Unicode property `Bidi_Control` (`PropList.txt`).

- **Fixed:** U+061C, U+200E and U+200F have the property `Bidi_Control` but were accepted in comments, although
  the documentation said that bidirectional controls are errors.
- **Fixed:** ESC, U+009B, backspace, NUL and the other control characters were accepted in comments. In a terminal,
  `# note<ESC>[Edeny proto tcp` shows the deny on its own line while the parser drops it. All control characters
  except TAB are now `MisleadingCharacter`.
- Test cases added for both, with accepted neighbours. Message text, README, crate documentation, design,
  changelog and specification updated.
- **Correct as written:** CRLF and a CR at the end of the text are accepted; columns are right. Invalid UTF-8 cannot
  reach the parser (`&str`).
- **Open:** letters of right-to-left scripts in comments can still reorder text on the same line. Zero-width
  characters (U+200B, U+FEFF) are accepted in comments; they do not move text.

Compile confidence (estimate): high.

## embedded-sec-matter-onboarding-audit

Checked: `parse` order in `src/qr.rs`, leftover references, tests, fuzz target, documentation, and connectedhomeip
v1.6.1.0 (`SetupPayload.h`, `QRCodeSetupPayloadParser.cpp`).

- The version is the lowest three bits of the first byte, as in the SDK.
- `QrVersionUnsupported` and `MOB-QR-VERSION` remain only in the changelog and `docs/validation.md`, as history.
- The error has no fields and reveals only that a version bit is set. The passcode starts at bit 57.
- A payload that is too short is reported as too short, whatever its version.

Nothing fixed, nothing open from this change. Compile confidence (estimate): high.

## embedded-sec-elf-hardening

Checked: `SymbolTable::open`, `elfh_009_reasons`, fixtures, shared-budget test, documentation, specification.

- **Toolchains:** GNU BFD writes the entry size as `sizeof_sym` and the section size as a multiple of it
  (`bfd/elf.c:8766-8767`, `bfd/elflink.c:12993`, Espressif fork, branch `esp-gdb-17.1`). LLD uses `sizeof(Sym)`. BFD
  and LLVM's `ELF.h` also refuse tables with another entry size. I did not check other linkers or `objcopy` tools.
- **New cases by hand** (ELF32, two symbols, 32 bytes): entry sizes 17 and 32 differ from 16; size 31 leaves 15.
  All give `Unreadable`.
- **Open:** a table shortened by whole entries still hides symbols and can lead to `ELFH-008`. The threat model
  covers this.

Nothing fixed. Compile confidence (estimate): high.

## embedded-sec-boot-log-posture

Checked: both patterns against ESP-IDF v6.1.1, `CMakeLists.txt`, the `BOOTLOADER_BUILD` guards, `track_stage`,
`record`, `stage_cap`, tests, documentation, specification.

- Tag, text and line match: `secure_boot_v2/secure_boot.c:354` (bootloader only on the ESP32-S3) and
  `secure_boot.c:141` (application only).
- The application pattern moves the stage to `AppStartup`. It gives `BLP-008` with low confidence and no `BLP-009`.
- Neither message clears `BLP-001`.
- Count: 77 rules; 72 entries in `tagged_cases` plus 5 tested elsewhere.
- **Added:** test `unused_digest_slot_warnings_show_which_image_runs` in `tests/stages.rs`; stage and confidence of
  the two patterns had no test.

Nothing open from this change. Compile confidence (estimate): high.
