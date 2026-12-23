# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo fmt --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_session
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run observe -- -max_total_time=300
```

`proptest` 1.12.0 declares `rust-version = 1.88`, so running the tests needs a newer toolchain than the library's
floor of 1.81, or an older `proptest` in the lock file.

By hand, the example should print `EAP-METHOD-BELOW-POLICY` (High, MD5-Challenge), `EAP-DOWNGRADE` (High) and
`EAP-IDENTITY-EXPOSED` (Low), in this order.

## Comparison with real implementations

Not done. With authorization, connect a test client to a test server of your own (for example hostapd with its internal EAP
server and wpa_supplicant on a wired test link), for each method in the table, with TLS 1.2 and 1.3 and small fragments.
Compare the result with the logs of both. Do not commit captures.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the flash size, `size_of::<Exchange>()`, and the time of
`observe_eapol` for a full-size frame.

## Authored tests

- `src/`: error texts; reader bounds; method names, ratings, sets and their overflow; identity classes; TLS versions of
  both sides, GREASE, contradictions, truncation at every byte, extension behind the first record.
- `tests/parsing.rs`: headers, padding, truncation, unknown codes, expanded types, both Nak formats (with the example of RFC
  3748), TLS framing, start packets, TEAP outer data, SIM and EAP-pwd identities, malformed content of each.
- `tests/exchange.rs`: a PEAP session, downgrade in both spellings, retransmissions, Success with, without and before a
  method, gaps in the input, fragments, LEAP, every anomaly, storage limits.
- `tests/assessment.rs`: ratings, stages, allowed list, TLS versions, identities, texts.
- `tests/redaction.rs`: results stay equal when only secret bytes change, also for cut packets and wrong EAP lengths.
- `tests/properties.rs`: no panics, no unreported method, repetition, padding.
- `fuzz/fuzz_targets/observe.rs`: parsers, observer and assessment.

All fixtures are synthetic.
