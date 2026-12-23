# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo +1.81 check --no-default-features   # MSRV check of the library (dev-deps excluded)
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example firmware_sbom
cargo +nightly fuzz run write_sbom -- -max_total_time=600
```

Then split the example's output into `sbom.cdx.json` and `sbom.spdx`, and check both with the
official tools. The exact-output tests compare against hand-written text, so only this step
shows that other software accepts the documents.

```bash
cyclonedx-cli validate --input-file sbom.cdx.json --input-version v1_6 --fail-on-errors
pyspdxtools -i sbom.spdx
```

## Hardware validation plan

- Measure flash size and stack use of both writers on ESP32-S3.
- Write an SBOM of about 100 components over USB Serial/JTAG and record the time.

## Authored tests

- Unit tests in `src/`: line breaks, control characters and delimiters; hash length, digits and
  duplicates; UUID, timestamp (calendar, offsets, leap seconds) and namespace; id sanitising;
  JSON escapes; valid and invalid license expressions and purls; duplicate ids and dependency
  references; error text.
- `tests/cyclonedx.rs`, `tests/spdx.rs`: exact minimal and full documents;
  hostile strings; every document-level rule; nothing written after a validation error; a sink
  that fails after every possible number of bytes.
- `tests/properties.rs`: JSON output parses with `serde_json` and round-trips the text;
  tag-value output has exactly the expected tags; plain metadata is accepted; SPDX ids and
  accepted purls use only permitted characters.
- `fuzz/fuzz_targets/write_sbom.rs`: both writers over attacker-chosen fields.
