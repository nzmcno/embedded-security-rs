# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example assess_endpoints
cd fuzz && cargo +nightly fuzz run endpoint_list -- -max_total_time=300
```

## Comparison with real servers

Only with the operator's own servers, first of all a test server:

1. Take the endpoint list of an open62541 and a UA-.NETStandard server with known configuration. Compare mode, policy,
   tokens and transport with the configuration.
2. Feed the same list typed and encoded. The findings have to be equal.
3. Measure `size_of::<Finding>()`, `size_of::<EndpointDescription>()` and the stack use of `assess` on
   `xtensa-esp32s3-none-elf`; correct the README.
4. Do not commit recorded lists. They hold host names and certificates.

## Authored tests

- `src/wire.rs`: byte order, null and empty, other negative lengths, failed reads, count against element size.
- `src/security_policy.rs`: 28 names with status, PubSub, similar URIs, key kinds.
- `src/transport.rs`: 11 profile names, URL schemes, missing URL, contradictions.
- `src/endpoint.rs`, `src/list.rs`: numbers, defaults, token order, smallest endpoint, one octet less and more, budget.
- `src/protection.rs`: message protection by mode, policy and transport; tokens along Table 189 of Part 4.
- `src/finding.rs`, `src/policy.rs`, `src/assess.rs`, `src/error.rs`: messages, order, capacity, defaults, grades.
- `tests/assess.rs`: the rules through the public API, with complete finding lists for the main cases.
- `tests/decode.rs`: field order, null against empty, every truncation, trailing octet, huge counts, limits, reserved
  bits, undefined numbers, invalid UTF-8. The encoder in `tests/common` was written separately from the decoder.
- `tests/redaction.rs`: a mark in every text field; no output may contain it, as text or as decimal octets.
- `tests/properties.rs`: arbitrary octets, one damaged octet, no silent endpoint without full protection.
- `fuzz/fuzz_targets/endpoint_list.rs`: decode, iterate, assess, compare counts.
