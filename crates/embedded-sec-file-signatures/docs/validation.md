# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example triage
# Fuzzing (nightly, cargo-fuzz), from this package directory:
cargo +nightly fuzz run identify -- -max_total_time=600
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record `.rodata` size of
   `BUILTIN_RULES` and `.text` of `identify`.
2. Measure cycles of `identify` on a 1 KiB buffer.
3. Cross-check identification of synthetic and project-owned sample files
   against `file(1)` on a host (comparison only; no data copied).

## Authored tests

- `src/rule.rs`: confidence order and Display, format names, exact pattern
  bounds, masked pattern and mask-length mismatch, empty/overflowing
  patterns, rule with all patterns and validator, rule Debug.
- `src/builtin.rs`: builtin table passes `validate_rules`; ELF, PE (bounds,
  truncated window, huge `e_lfanew`), ESP header and Intel HEX validators.
- `src/identify.rs`: PNG, empty input, caller tie-break, caller-only mode,
  PE+MZ listing, inspection limit, `validate_rules` error variants.
- `src/error.rs`: Display contains rule index.
- `tests/public_api.rs`: every built-in format from synthetic headers, PE/MZ
  fallback, UF2 end magic and limit, ESP plausibility, near misses → Unknown,
  caller rules with masks, builtin table validity; proptests: never panics +
  best-match consistency, bytes beyond the limit ignored, known prefix with
  random tail.
- `fuzz/fuzz_targets/identify.rs`: no panic, bounded inspection, best-match
  consistency.

## Static review (independent)

Reviewer: reviewer-10, 2026-12-19. Read-only review: nothing was compiled or run.

Checked: every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`.

Compile-risk notes:
- `Rule::new`, `Pattern::new` and `Pattern::masked` are `const fn`, and all their arguments (enum variants, `const` pattern slices, byte-string literals coerced to `&[u8]`) can be evaluated at compile time. The `&[...]` in `const`/`static` initializers gets static lifetime as the final value of the item.
- `Rule::with_validator` is a `const fn` that takes a fn pointer. Fn-pointer parameters in const fn are stable since 1.61; the fn item to fn pointer coercion happens in the `static` initializer. `Rule` is `Sync` (slices of `Sync` data plus `fn` pointers), so `pub static BUILTIN_RULES` is valid.
- `&[]` inside `const fn Identifier::new` is a promotable empty array and coerces to `&'r [Rule<'r>]`. The same holds for `&[]` in `matches`. `BUILTIN_RULES` coerces covariantly from `&'static [Rule<'static>]` to `&'r [Rule<'r>]`.
- The module `identify` and the function `identify` live in different namespaces, so they do not conflict.
- Test arrays such as `[&b""[..], b"..."]` and `[(&str, &[u8]); 4]` coerce correctly.
- `Match` is `#[non_exhaustive]` but is only read, never constructed, from `tests/`.

Magic constants checked byte by byte against the cited sources (byte-string escapes such as `\xFD7zXZ` and `\x7FELF` parse as two-digit `\x` escapes followed by ASCII):
- PNG `89 50 4E 47 0D 0A 1A 0A`; gzip `1F 8B 08` plus FLG mask `E0`; xz `FD 37 7A 58 5A 00`; zstd `28 B5 2F FD`; 7z `37 7A BC AF 27 1C`.
- ELF `7F 45 4C 46` with EI_VERSION = 1 at index 6; SQLite `"SQLite format 3\0"` (16 bytes).
- pcap `A1 B2 C3 D4` / `D4 C3 B2 A1` / `A1 B2 3C 4D` / `4D 3C B2 A1`; pcapng `0A 0D 0D 0A` plus byte-order magic at offset 8 in both orders.
- UF2 `55 46 32 0A` @0, `57 51 5D 9E` @4, `30 6F B1 0A` @508 (LE of 0x0A324655 / 0x9E5D5157 / 0x0AB16F30); CBOR `D9 D9 F7`; Mach-O FEEDFACE/FEEDFACF in both orders; ZIP `PK 03 04` / `PK 05 06`.
- ESP header offsets: segment_count @1, spi_mode @2 (six values 0..=5), hash_appended @23. The built-in table has 29 rules, matching the README.

Every positive and near-miss vector in `tests/public_api.rs` was traced through the table, including PE→MZ fallback at 0x1000 and with limit 0x60, UF2 at 511 bytes and with limit 511, and ESP with 23 bytes.

Fixes made: none needed. No definite errors found.

Open issues: none new. `libfuzzer-sys` (NCSA) still needs the human license review already noted in `THIRD_PARTY_NOTICES.md`.
