# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example classify_flows
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run parse_rules -- -max_total_time=300
```

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure `size_of::<RuleSet<32>>()`, the worst-case time of
`evaluate` (128-bit masks on a 32-bit core) and the stack use of `parse` and `analyze`.

## Authored tests

- `src/`: prefix masks, relations, strict parsing; containment at /0, /1, /31, /32 and /0, /1, /127, /128;
  port edges 0, 1, 65534, 65535; inverted ranges; relation algebra; rule construction and three-valued
  matching; flow canonicalisation; `Debug` redaction; capacity 0 and N; tokenizer columns.
- `tests/evaluation.rs`: first match, default, direction, protocols, hidden ports and protocol,
  IPv4-mapped bypass and both remedies.
- `tests/analysis.rs`: every finding with hand-derived rule pairs, the union blind spot, and the policy of
  Al-Shaer et al. 2005, figure 1, with substituted addresses.
- `tests/parser.rs`: every error kind with its position, comments, CRLF, capacity, printed rules parse back.
- `tests/properties.rs`: coverage implies matching; relation symmetry; evaluation against a reference model;
  certain verdicts hold for every sampled hidden value; shadowed rules never decide; redundant rules can be
  removed; print/parse round trip; the parser never panics; prefix containment against a reference.
- `fuzz/fuzz_targets/parse_rules.rs`: rule text parser, round trip, analysis indices.

`Debug` of `Flow` omits addresses, so failing property cases do not show them; reproduce from the persisted
proptest seed and print `flow.src()` and `flow.dst()`.
