# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_response
cd fuzz && cargo +nightly fuzz run analyze_message -- -max_total_time=600
```

## Hardware validation plan

Pure protocol code: no peripherals. On an ESP32-S3 board, measure stack use of
`analyze::<16>` on worst-case inputs (255-octet names, 16-jump chains, 256
records per section), `size_of::<Report<16>>()`, and time per 512-octet
message. Record board model, flash/PSRAM size and toolchain version.

## Authored tests

- `src/*` unit tests: header bit layout and truncation; name decoding,
  compression (self, forward, into-own-run, two-pointer cycle, jump limit),
  label 63/64 and name 255/256 boundaries, escaping, buffer exhaustion,
  case-insensitive equality; typed rdata lengths (A/AAAA/CNAME/MX/SRV/SOA/TXT/OPT),
  redacting `Debug`; section iterator (count mismatch, truncation, record
  limit, length limit); entropy known answers (hand-derived); report capacity;
  RCODE statistics.
- `tests/messages.rs`: end-to-end analysis of hand-assembled messages for
  every finding kind listed in the specification acceptance cases.
- `tests/no_panic.rs`: proptest "never panics" and name invariants.
- `fuzz/fuzz_targets/analyze_message.rs`: libFuzzer harness.

## Static review (independent)

- Reviewer: reviewer-05. Date: 2026-12-19. Method: reading only; nothing compiled, formatted or executed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`. In detail:
  - Compression (RFC 1035 §4.1.4): a pointer is matched by top bits `11` (`len & 0xC0 == 0xC0`) with the 14-bit offset `((len & 0x3F) << 8) | next`. Targets equal to the pointer offset or inside the current label run are `PointerLoop`; targets after the pointer are `ForwardPointer`. Each accepted jump strictly lowers `run_start`, so decoding terminates. `max_pointer_jumps` also bounds it.
  - The 255-octet name limit counts length octets and the root octet, but not pointer octets (§2.3.4/§3.1). The 255/256 and 63/64 boundary tests were worked out again by hand. Octets `0x40..=0xBF` are rejected.
  - Author's note on `collect::<Result<_, _>>()` in `tests/messages.rs`: this most likely compiles, because the only `FromIterator<Result<A, E>>` impl for `Result` pins `E` and the `Vec<_>` annotation pins `V`. It was still made explicit (see Fixes).
  - Also checked: MSRV APIs (`first_chunk` 1.77, `core::net` 1.77, let-else, `is_some_and`, `core::error::Error` 1.81); `const fn` bodies (`Finding::new` calls `const fn severity`); `[None; N]` Copy requirements; derives needed by tests (`Entry`/`Record`/`RData`/`Edns`/`EdnsOptions` `PartialEq + Debug`); field assignment on `#[non_exhaustive]` `Policy`/`Limits` from integration tests; integer widths; no `std::` outside `cfg(test)`; and panic paths (all reads are checked; `remaining -= 1` and `len += 1` are guarded).
  - Hand re-derivation: all fixture offsets (question 12..33, CNAME rdata at 45, answer 2 at 67), SRV port 0x13C4 = 5060, EDNS TTL 0x0100_8000 → ext 1 / DO / extended RCODE 16, the entropy known answers (16 distinct → 400; 32 distinct → 500; 2×16 → 100), `log2_q10(3)`/`(10)` ranges, RCODE permille 750, the escaped presentation `a\.b.\032\\\255`, and the 1020-octet text bound (≤ 1012).
- Fixes made:
  - `tests/messages.rs` `well_formed_response_decodes_compressed_answer`: `collect::<Result<_, _>>()` → `collect::<Result<Vec<_>, _>>()`. This hardens type inference and does not change behaviour. It is not counted as a definite error.
- Open issues: none blocking. `log2_non_powers_are_close` asserts strict monotonicity of `log2_q10` over 1..255. That holds analytically (the smallest step is about 5.8 LSB at x = 254), but it relies on Q16 truncation error staying below about 2 LSB. This is plausible but unverified.
- Compile-confidence estimate (not a compilation result): high.

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Nothing was compiled or run.

- Resolves the reviewer-05 open item on `log2_non_powers_are_close` (`src/entropy.rs`). The rustdoc
  of `log2_q10` now carries a hand-derived error bound. For `x < 2^17` the initial Q16 shift is
  exact, and `y` stays in `[2^16, 2^17)`. Each floor lowers `log2(y)` by less than
  `−log2(1 − 2^-16) ≈ 2.2014e-5`, with at most two floors per iteration. The weighted error sum is
  below `4.404e-5 · 1023 < 0.0451` LSB. So `1024·log2(x) − 1.0451 < log2_q10(x) ≤ 1024·log2(x)`.
  The minimum true step on 1..=255 is `1024·log2(255/254) ≈ 5.80` LSB, so strict monotonicity is
  proven rather than assumed.
- References were re-verified by hand. `1024·log2(3) = 1622.962`, `1024·log2(5) = 2377.654`,
  `1024·log2(10) = 3401.654`, `1024·log2(63) = 6120.735` and `1024·log2(100) = 6803.309`.
  `1024·log2(255) = 8186.218`; the follow-up brief's "8186.3" was slightly off, and the floor is
  8186 either way.
- Tests: `log2_non_powers_are_close` (six references, tolerance `⌊ref⌋ − 1 ..= ⌊ref⌋`),
  `log2_within_derived_bound_over_label_range` (bound against `f64::log2`, host-only, uses the
  test-time `std`) and `log2_monotonic_over_label_range` (non-strict and strict). All are
  authored and none has been run.
