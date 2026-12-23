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

## Static review (independent)

- Reviewer: reviewer-34. Date: 2026-12-23. Static reading only; nothing compiled or run, and no official
  validator has read the output. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`,
  THIRD_PARTY_NOTICES, CHANGELOG and the specification.
- Definite compile errors found: none.
- CycloneDX: every member name, nesting, enum value and required member compared with
  `bom-1.6.schema.json` at tag `1.6`. No difference found.
- SPDX: tags, order, cardinality and values compared with the 2.3 chapters (clauses 6, 7, 10, 11 and Annexes
  D and F), and with the source of the SPDX Python and Java tag-value readers.
- Purl: compared with ECMA-427 clause 5.4 and Annex C at commit `09e2953`. Refusing `%3A` and a raw `+`
  is what the standard says. Upper- and lower-case hex digits are both accepted, which is correct.
- Exact expected documents in `tests/` were compared with the emit order by hand and match.
- Fixed: `<text>` inside a description or extracted license text was written. The Java reader refuses such a
  document when the `<text>` is on a later line, so it is now `ErrorKind::TextDelimiter`; tests changed.
- Documented: a supplier or creator name that ends in parentheses is read as name plus email.
- Open:
  - A leap second (`23:59:60`) is accepted for SPDX `Created`; readers based on ordinary date types may
    refuse it.
  - The Python reader refuses names or versions that look like another token, such as `NONE`, a date-time or
    `Tool: x` (README, limitations).
