# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --features httparse
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features httparse --target thumbv7em-none-eabihf
cargo +esp build --features httparse --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --all-features
cd fuzz && cargo +nightly fuzz run header_values -- -max_total_time=600
cd fuzz && cargo +nightly fuzz run raw_response -- -max_total_time=600
```

## Hardware validation plan

Pure data crate. On ESP32-S3: analyse the response head served by an on-device HTTP server (self-check), measure stack (notably the 64-entry `httparse` header array) and time per response.

## Authored tests

- Unit: byte helpers; header-name classification; HSTS parsing (typical, quoted, saturation, missing/invalid/duplicate/too many directives); CSP tokenizer (script-src vs default-src, nonce/hash, strict-dynamic, wildcard/scheme sources, first-directive-wins, multi-policy intersection, limits); Set-Cookie parsing (full, minimal, case, last-wins, invalid SameSite, relative Path, empty Domain, `=` in value, errors, attribute limit, label counting); findings capacity and Display; referrer tokens; duplicate slot; raw parsing (feature).
- `tests/headers.rs`: hardened response clean; empty HTTPS/HTTP baselines; HSTS variants and duplicates; CSP weaknesses, report-only, multi-policy; frame-ancestors vs XFO; nosniff; referrer last-token rule across values and headers; version disclosure on/off; CORS; cookie Secure/HttpOnly/SameSite/malformed; HTTP context; Domain scope; prefixes; optional cookie policies; header limit (max, max+5); value length (max, max+1); no cookie value in output.
- `tests/raw_response.rs` (feature `httparse`): complete and partial heads.
- `tests/never_panics.rs`: proptest on value parsers and the analyzer with arbitrary names/values/host.
- `fuzz/`: `header_values` (line-split analyzer + parsers), `raw_response` (httparse path).
