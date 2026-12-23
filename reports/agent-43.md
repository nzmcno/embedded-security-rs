# Report agent-43 — coredump-inspect

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No scripts and no
state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| coredump-inspect (P2) | CREATE `embedded-sec-coredump-inspect` | crate, `specifications/coredump-inspect.md`, `tasks/coredump-inspect.md` |

No crate for ESP-IDF core dump images was found on crates.io. The specification has the queries and the
comparison. Negative search results are not proof of absence.

## Sources read

- ESP-IDF v6.1.1 `components/espcoredump`, the core dump guide, `esp_app_format.h`, ESP32-S3 `soc.h`,
  flash encryption guide. The core dump types header also at twelve older tags, and the writers of
  v4.0, v4.1, v4.4, v5.1, v5.2 and v5.5.
- esp-coredump v1.19.0 `corefile/loader.py` and `corefile/elf.py`.
- Published sources of `elf` 0.8.0, `espflash` 4.7.0, `hephaestus-esp-idf` 0.27.1; manifests of `object`,
  `goblin` and `coretriage-core`.

## Results that differ from what one might expect

- v6.1.1 writes only format 0x0104 (SHA-256). Without the `sha2` feature, its dumps are "not checked".
- The writer erases only the sectors it needs, so parts of an older dump can remain. This became
  `RESIDUAL_DATA`.
- With flash encryption on, a core dump partition without the `encrypted` flag is still plain text.
  `FlashProtection` has a separate value for this.
- There is no bootloader-related note in v6.1.1.
- `.bss`, `.data` and heap cannot be told apart by address. The report says "DRAM".

## Choices

- `may_disclose()` is false only for a completely erased partition.
- The ELF part is analysed even with a wrong checksum, a cut end or an impossible length.
- The panic text is separate, limited to 128 characters and printable ASCII, and not in `Report`.
- Stack pointers are used inside the crate to recognise stacks and are never returned.
- Binary formats 0x0001 to 0x0003: header and checksum only.

## Static self-review

Read as compiler and reviewer: borrow and lifetime rules (`impl Iterator` in `note::notes`, values taken
out of temporary `Image`), const contexts, exhaustive matches, closure to `fn` pointer coercion,
MSRV of library calls, reachable panics and overflows. Expected values and finding order in the
tests were traced by hand. All 42 finding codes occur in a test, by code or by variant.

Fixes made during review:

1. `tests/robustness.rs`: the check for `NoDump` indexed bytes 4 to 15 and would have panicked for a
   very small stated partition.
2. `tests/presence.rs`: helper returned a value borrowed from a local through a redundant binding.
3. `src/integrity.rs` and `tests/common/mod.rs`: `GenericArray::as_slice` replaced by dereferencing,
   to avoid depending on a method that later 0.14 releases may deprecate (from memory, not checked).
4. Doc links to `inspect` and `panic_reason` were ambiguous between module and function.
5. Citation for the RISC-V extra info corrected.
6. Specification: field names of `Report` aligned with the code.

## Unresolved issues / assumptions

- Nothing compiled. No real dump was available; all test images are synthetic.
- Checksums of test images are computed in the tests. CRC-32 uses a second implementation; SHA-256 uses
  the same `sha2` crate as the feature.
- Format 0x0001: CRC range taken from the v4.0 writer. esp-coredump seems to treat it differently.
- A stack is recognised if it starts at most 1 KiB below the stack pointer. The value is a guess with
  margin. A wrong guess reports a stack as extra memory; it does not hide it.
- The memory map covers only the ESP32-S3.
- An encrypted dump cannot be told from other unknown data.
- `sha2` 0.10.9 licence from crates.io metadata; transitive dependencies not resolved. `proptest` and
  `libfuzzer-sys` UNVERIFIED at exact versions.
- `esp-idf-svc`, `esp-idf-sys`, `elfcore`, `corus-core` and `minidump` were judged by registry metadata or
  repository listings, not by a full read of their sources.
