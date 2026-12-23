# Report agent-31 — otadata-inspect

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| otadata-inspect (P2) | CREATE `embedded-sec-otadata-inspect` | crate + `specifications/otadata-inspect.md` + `tasks/otadata-inspect.md` |

A previous worker left the spec, `Cargo.toml`, licences, `src/crc.rs`, `src/error.rs` and `src/state.rs`. All were read as unreviewed input. The design was sound and kept.

## Re-verification of the inherited work (ESP-IDF v6.1.1 sources, read 2026-12-23)

Confirmed: 32-byte entry layout; CRC over `ota_seq` only, seed `UINT32_MAX`, ROM helper inverting on entry and exit; both validity predicates; selection and tie rule; `(ota_seq - 1) % app_count`; state values; rollback rewrites; `initial contents` rewrite; bootloader vs. app API slot count; `otadata` always encrypted with flash encryption. `crc.rs`, `error.rs` and `state.rs` needed no correction.

Changed in the specification:

1. Evidence: `rustyfarian-esp-hal-network` 0.10.0 was missing. It implements the same selection rules, but `pub(super)` in a chip-bound crate, so CREATE stands. The description of `esp-bootloader-esp-idf` 0.7.0 was made precise.
2. Writers: the same-slot case (active entry rewritten in place) and the no-active-entry case (entry 0) were missing. `otatool.py` leaves a stale state, so a rejected newest entry is only consistent with a rollback.
3. GPIO factory reset / test app and deep-sleep fast boot bypass the modelled selection: added as limitations.
4. API: public entry constructor and `to_bytes` dropped (a read-only crate needs no encoder); `depends_on_rollback` added so that an unknown rollback setting is visible; `MAX_FINDINGS` 32 -> 24 with a derived maximum of 21.
5. Dev-dependency `crc` removed; hand-derived CRC values for sequences 0 to 4 replace it.

The scope asked for "ABORTED/INVALID on the active entry". By the bootloader's definition such an entry is never active, so this is reported as `LATEST_ENTRY_REJECTED` (highest sequence is rejected) and, if no entry is valid, `NO_VALID_ENTRY`.

## Static self-review

Every file was re-read for types, imports, lifetimes, exhaustive matches and MSRV 1.81 APIs; expected values in tests were traced by hand. Fixes made during review:

1. `FALLBACK_BOOTS_REJECTED_SLOT` assumed `ota_0`. With a supplied layout lacking `ota_0` the scan starts at the lowest slot present; the check now uses that slot and carries it in the finding.
2. The arbitrary-bytes property used lengths that almost never reached 0x2000; the range is now 0..0x4000.
3. A fixture comment was wrong; an estimate of layout passes was too low.

Known traps from the brief: no `&b".."[..]` in const initializers; no parsed value borrows its input, so E0716 does not apply.

## Process note

Text edits to the specification used a short local Python/Perl/sed find-and-replace. No package code, cargo, rustc, example or generated script was executed. Upstream crates and ESP-IDF files were downloaded to a scratch directory and only read.

## Unresolved issues / assumptions

- Nothing compiled. Most likely trouble spots: array rest pattern in the const `SelectEntry::from_bytes`, `fn(&SelectEntry) -> bool` arguments given as const method paths, mixed strategy types in `prop_oneof!`. Formatting was not checked with rustfmt.
- Only ESP-IDF v6.1.1 was compared; anti-rollback builds choose differently and are not modelled.
- That erased flash does not read as 0xFF in a decrypted dump is an inference.
- Severities are this package's judgement.
- Licenses of `proptest` and `libfuzzer-sys` are UNVERIFIED at exact versions.
