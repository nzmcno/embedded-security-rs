# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example guardrail
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_scope_text -- -max_total_time=300
```

## Hardware validation plan

Pure decision library. On ESP32-S3: measure `ScopeEnforcer<32>` footprint and worst-case decision
latency with e.g. 64 allow + 16 deny rules; confirm `core::net` parsing is available in the
Xtensa toolchain's `core` (stable since Rust 1.77).

## Authored tests

- `src/net.rs`: masks for 0/1/24/31/32 and 0/1/127/128; `/0`, `/1`, `/24`, `/31`, `/32`, `/127`,
  `/128`; host bits strict vs masked; prefix 33/129; parse ambiguities (missing/empty prefix, leading
  zero, sign, extra slash, whitespace, 4 digits, leading-zero octet, hex octet, zone id, wrong family).
- `src/link.rs`: MAC parse strictness, prefix masks 0/1/24/48, OUI/exact/any, host bits, SSID 0/1/32/33.
- `src/dns.rs`: label 63/64, name 253/254, trailing dot, wildcard, empty labels, hyphen edges,
  non-ASCII, IPv4 literal, label-aware suffix positives/negatives, case-insensitive equality.
- `src/target.rs`: operation set algebra, no cross-kind matches, IPv4-mapped canonicalisation, rule ops.
- `src/scope.rs`: window bounds incl. point window and full range, rate-limit validation, engagement
  id bounds, duplicate budgets, full static decision order, empty scope.
- `src/enforcer.rs`: FNV-1a known answers, DNS fingerprint case folding, refill math incl. clock
  going backwards and saturation.
- `tests/enforcement.rs`: window boundaries via the enforcer, deny precedence (all ops and op-specific),
  IPv4-mapped deny bypass attempt, operation budget exhaustion and zero budget, byte budget and overflow,
  rate limiting with refill/backwards clock, bucket table full + reclamation, `B = 0`, `check` purity,
  link-layer and DNS scopes; proptest: parsers never panic, CIDR containment equals a reference
  implementation, consumption never exceeds the budget.
- `fuzz/fuzz_targets/parse_scope_text.rs`: parser robustness and self-containment invariants.

## Static review (independent)

- Reviewer: reviewer-12. Date: 2026-12-19. Method: reading only; nothing in this package was compiled, formatted, tested or executed (Validation remains NOT_RUN). Confidence statements are estimates, not compilation results.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`.
  - Shift overflow traps: `mask_v4`, `mask_v6` and `mask48` special-case a prefix of 0, so the shift amounts are 0..=31, 0..=127 and 16..=63. There is no `u32 << 32` or `u128 << 128`. Every caller guarantees the prefix bound through the constructors (`prefix > 32/128/48` rejected first). In the test references, `u64 >> 32` is in range and `u128::checked_shr(128)` gives `None`, which maps to 0. Mask test values were derived again.
  - `core::net::Ipv4Addr::from_str` rejects leading-zero octets. The std/core parser has rejected octal-looking octets since Rust 1.55: the documentation says octal and hexadecimal forms are not allowed (IETF RFC 6943), and `read_number` refuses a leading `0` followed by another digit. So `"192.000.2.0/24"` → `InvalidAddress` is correct and the test was kept. `core::net` (types plus `FromStr`) is in `core` since 1.77. `Ipv6Addr::to_ipv4_mapped` is 1.63, and `<[u8]>::utf8_chunks` is 1.79 (core).
  - Prefix parser cases (`/08`, `/+8`, `/8/8` → `"8/8"`, `/256` → `u8::try_from` failure). MAC parser lengths and separators. DNS bounds (63/64 label, 253/254 name with trailing dot), label-aware suffix logic.
  - `#[non_exhaustive]` `Target`, `Operation` and `DenyReason` are matched exhaustively only inside the crate. The integration tests construct variants only, which is allowed.
  - `ScopeEnforcer::new` `[None; B]` relies on `Option<Bucket>: Copy`. `refilled` subtracts only after a `now > last_refill` guard. The refill test table was derived again: (0,100), (0,100), (1,110), (2,120), (3,1000), backwards (0,100), saturation (3, u64::MAX). So were the rate-limit, table-full/reclaim, byte-budget and `B = 0` integration scenarios, step by step. FNV-1a 64 vectors: `""` → offset basis, `"a"` → `0xaf63dc4c8601ec8c` (published vector).
  - The lib.rs doc-test decisions and the example's literal type inference (`u64` from `consume`) were checked.
- Fixes made: none (no definite errors found).
- Open issues (not changed):
  - Derived `Debug` on `Target`, `Matcher`, `MacAddr`, `BleAddress` and `Ssid` prints identifiers (MAC/BLE addresses, SSIDs, DNS names). Decide whether scope targets count as sensitive under the redacting-`Debug` rule. They are caller-authorized scope data, so this is likely acceptable.
