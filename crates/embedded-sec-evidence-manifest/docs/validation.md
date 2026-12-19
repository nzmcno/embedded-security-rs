# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features sha2 --target riscv32imc-unknown-none-elf
cargo +esp build --features sha2 --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example build_manifest
cd fuzz && cargo +nightly fuzz run sha256sum_lines -- -max_total_time=300
# Interop spot check (host): write the sha256sum output of the example next to
# real files and run `sha256sum -c`.
```

## Hardware validation plan

Pure logic. On an ESP32-S3: build a `Manifest<16>` on the stack, stream its
canonical JSON into a `SliceWriter` and into the `sha2` hasher, measure stack
use, and compare the self-digest with a host computation over the same JSON.

## Authored tests

- Unit: `time.rs` (hand-derived RFC 3339 known answers incl. 2000-02-29,
  2100-03-01, 9999-12-31; out of range; broken-down fields; monotonic sweep),
  `text.rs` (policy accept/reject incl. traversal, `//`, leading `-`, control
  chars, max lengths), `model.rs` (entry validation, verify, duplicates,
  capacity, header validation, redacting Debug), `json.rs` (RFC 8785
  escapes, exact canonical string, empty manifest, buffer too small at every
  length, sink error), `sumfile.rs` (hex, round trip, rejections, line limit,
  fused error with line number, uppercase), `writer.rs`, `self_digest.rs`
  (equals SHA-256 of JSON; empty-message vector from FIPS 180-4 publications).
- Integration (`tests/manifest.rs`): build/serialize/parse/verify, tampering,
  determinism; proptest: sha256sum round trip, parser never panics, JSON with
  arbitrary printable sources.
- Fuzz: `fuzz/fuzz_targets/sha256sum_lines.rs` (parse → manifest → write →
  re-parse).

## Static review (independent)

- Reviewer: reviewer-13. Date: 2026-12-19. Method: reading only. Nothing was compiled or executed, so Validation stays NOT_RUN.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`. Specifically:
  - `civil_from_days` was compared line by line with Hinnant's algorithm (era/doe/yoe/doy/mp/d/m and the `y + (m <= 2)` step). The `era` negative-branch is dropped, which is correct for unsigned `days`. Every unsigned subtraction is non-negative because of how the algorithm is built.
  - Known answers were recomputed by hand, both through the algorithm and from day counts: 0 → 1970-01-01 (z=719468, era 4, doe 135080, yoe 369, doy 306, mp 10). 68_169_600 → 1972-02-29 (789 days). 951_782_400 → 2000-02-29 (11016 days; doe 146096, yoe 399, doy 365). 1_709_208_000 → 2024-02-29T12:00 (19782 days). 1_798_761_600 → 2027-01-01 (20819 days). 4_107_542_400 → 2100-03-01 (47541 days; doe 36524, yoe 100, doy 0). 253_402_300_799 → 9999-12-31T23:59:59 (2_932_896 days; doe 146036, doy 305, mp 9, d 31; 86399 s). 10000-01-01 = 8030·365 + 1947 leap days = 2_932_897 days = 253_402_300_800 s.
  - `subtle` 2.6.1 (local source): `impl<T: ConstantTimeEq> ConstantTimeEq for [T]` (`ct_eq(&self, &[T]) -> Choice`) and `impl From<Choice> for bool`. These match `bool::from(a[..].ct_eq(&b[..]))`.
  - `sha2` 0.10.9 / `digest` 0.10.7 (local source): `Digest::{new, update(impl AsRef<[u8]>), finalize(self) -> Output<Self>, digest}`, with `Sha256 = CoreWrapper<…>`. These match `self_digest.rs` (UFCS calls avoid ambiguity with `Update`). Neither crate declares a `rust-version` above 1.81.
  - Canonical JSON expected strings (key order, escapes, `{{`/`}}` in `format!`), `sha256sum` line limit arithmetic (194 + LF; 195-byte window), all parser rejection cases and their order, and `SliceWriter` atomic overflow giving `BufferTooSmall` at every shorter length.
  - The proptest `std` feature enables the `&str` regex strategy (`regex-syntax`) and `btree_set`.
- Fixes made: none. No definite errors found.
- Open issues: none blocking. The fuzz target's comment says it re-serializes to "exactly the same bytes", but it only checks the line count.

## Follow-up (coordinator)

- `fuzz/fuzz_targets/sha256sum_lines.rs` strengthened per reviewer-13: the
  harness now asserts name/digest equality per entry and byte-identical
  re-serialization, matching its comment. Not compiled, not fuzzed.
  Validation: NOT_RUN.
