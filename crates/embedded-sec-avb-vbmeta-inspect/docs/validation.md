# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
cargo tree -e normal,build --features sha2
cargo +1.81 check
cargo +1.81 check --features sha2
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_and_assess -- -max_total_time=600
```

Run the tests with and without `sha2`: a few expected results differ.

Also check:

- **`AVB-TEST-KEY` from end to end.** No test does it, because the package holds no test key. Make a vbmeta image with
  `avbtool make_vbmeta_image --algorithm SHA256_RSA4096 --key testkey_rsa4096.pem` outside the repository and run the
  example with `sha2`.
- Images from avbtool for each algorithm, with hash, hashtree and chain descriptors: they must not give
  `HASH-MISMATCH`, `KEY-MALFORMED`, `HASHTREE-GEOMETRY`, `RESERVED-NONZERO`, `UNUSED-BYTES` or `VERSION-UNDERSTATED`.
  Exception: `make_vbmeta_image` with ML-DSA gives `VERSION-UNDERSTATED`, because avbtool does not raise the version there.
- Whether dm-verity accepts its options in any case. The crate assumes it; the kernel documentation does not say.
- The output of `avbtool info_image` against `Debug` of this crate.
- `size_of::<VbmetaImage>()` and `size_of::<Report>()` against the README.

## Hardware validation plan

Pure data crate; no peripherals. On a board, read a synthetic vbmeta from flash and record the stack high-water
mark and the time of `parse_vbmeta` and `assess`, with and without `sha2`.

## Authored tests

- 21 unit tests in `algorithm`, `bytes`, `cmdline`, `error`, `finding`, `key` and `name`.
- `tests/parse.rs` (13): a structure written by hand, one from the builder, every truncation, fields outside
  their block, overflow, footers, damaged descriptors.
- `tests/assess.rs` (31): every finding except `AVB-TEST-KEY`. Most tests compare the complete list of codes, so
  an unexpected finding fails too.
- `tests/partitions.rs` (7): `coverage`, `compare_digest`, and the table with a digest from a unit test of AVB.
- `tests/redaction.rs` (3): a marker in every text and byte field, intact and with single bytes changed.
- `tests/never_panics.rs`: one test and 7 properties with arbitrary, changed, truncated and spliced input.
- `fuzz/fuzz_targets/parse_and_assess.rs`, and one documentation test in `src/lib.rs`.

Expected values were derived by hand from the format. Nothing was compared with avbtool or libavb.

## Static review (independent)

Reviewer: reviewer-65. Date: 2026-12-23. Method: reading and tracing by hand. **Nothing of this package was compiled or run.**

Checked: all source files, tests, example, fuzz target and documents, and the specification.

- Compile errors by reading, with and without `sha2`: none found.
- Offsets, sizes, limits and conditions against the source of libavb and avbtool 1.4 (commit `d0168f0…`), in part against 1.3
  (commit `7611786…`): they agree, except for the points below.
- Digests of the test keys: computed again from the five `.pem` files of the first commit with `openssl` and a short
  Python program, over bits, -1/n, n and R². All five are equal to the table in `src/key.rs`. SHA-1 of the first three is equal
  to values in `avbtool_unittest.cc`.
- Command line rules against the kernel parameters, the dm-verity documentation, Android's pages on the boot flow and SELinux,
  and `init/selinux.cpp` and `fs_mgr/libfs_avb/avb_util.cpp` of AOSP.
- Severities against `fit-image-inspect`, `mcuboot-inspect` and `uboot-env-audit`. Redaction by reading.

Fixed:

1. `src/cmdline.rs`: `enforcing=08` or a number that is too large counted as "on". The kernel cannot read it and keeps its default, which can
   be permissive. Now `AVB-CMDLINE-VALUE-UNCLEAR`.
2. `src/cmdline.rs`: `Ignore_Corruption` and `CHECK_AT_MOST_ONCE` were only counted as words that were not judged.
3. `src/assess.rs`: `AVB-HASHTREE-NOT-STORED` for an image of one block, for which avbtool makes no tree.
4. README, specification: limits and basis of the command line rules, unclosed quotes, steps that are final (very high
   rollback index, locking, persistent digest), ML-DSA images from `make_vbmeta_image`.

Not checked: Linux and U-Boot source code, images made by avbtool, the crates.io search, licences of the dependencies.

Open: see `reports/reviewer-65.md` in the repository.

Second review, of the rules for kernel arguments only. Reviewer: reviewer-77. Date: 2026-12-23. Reading and tracing by
hand. **Nothing was compiled or run.**

Checked: the changes of agent-74; `enforcing=`, `selinux=`, `init=`, quotes and dm-verity options against the kernel
documentation of v7.4 and the rules of the related packages; the tests for command lines. No compile error was found. Fixed:

1. `src/cmdline.rs`: `systemd.verity_root_options=ignore-corruption` and the spelling with a hyphen gave only
   `AVB-CMDLINE-OTHER`. Now `AVB-CMDLINE-VERITY-WEAK`.
2. `src/cmdline.rs`, decision of the coordinator: only 1 counts as "on" for `enforcing=` and `selinux=`; `enforcing=2` is unclear.

One unit test and three cases in `command_lines` added; `selinux_values` changed on purpose. Open: see
`reports/reviewer-77.md`.

## Maintenance after the review

agent-74, 2026-12-23. Rules for the command line aligned with the other packages that judge kernel arguments: two new
codes (`AVB-CMDLINE-QUOTE-OPEN`, `AVB-CMDLINE-INIT-REPLACED`) and a changed list of shells. One unit test added, two
unit tests and `command_lines` changed. **Not compiled or run**; reviewed by reviewer-77. See `reports/agent-74.md`.
