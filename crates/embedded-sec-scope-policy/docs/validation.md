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
