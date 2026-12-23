# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_dataset
cd fuzz && cargo +nightly fuzz run dataset_parser -- -max_total_time=300
```

## Hardware validation plan

No hardware is needed for correctness. Later, with the operator's own development network only:

1. Create datasets with `dataset init new` and `dataset securitypolicy` in the OpenThread CLI, once per policy letter (`o n r c C e p R`), and compare each getter with the letters that `dataset` prints. This checks the polarity of every bit against running software.
2. Pass the same datasets to `dataset set active` and compare which ones OpenThread refuses with the Medium findings.
3. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.
4. Do not commit datasets of networks that remain in use.

## Authored tests

- `src/source.rs`: bytes and hexadecimal text read alike, short and extended form, incomplete TLVs.
- `src/secret.rs`: zero, every published network key and its one-bit neighbours, every published PSKc, byte order, wrong lengths, no duplicates in the lists.
- `src/name.rs`: length limits, validity, escaping.
- `src/channel.rs`: mask bit order with hand derivation, single channels, several entries, malformed masks, channel limits.
- `src/timestamp.rs`: field boundaries, the invalid value and its 64 one-bit neighbours.
- `src/security_policy.rs`: OpenThread's known encodings, each of the 16 bits alone, all zero, number of flag bytes.
- `src/dataset.rs`: set of seen types, unknown TLVs beyond the capacity.
- `src/audit.rs`: capacity 0 and 1, severity order, message format. `src/error.rs`: message and code.
- `tests/decoding.rs`: three published datasets decoded by hand, truncation at every byte, every wrong length from 0 to 40, duplicates, extended lengths, length limit, hexadecimal input and its errors.
- `tests/findings.rs`: every finding present and absent with code and severity, each flag bit alone, both dataset kinds, a dataset with all 26 possible findings, decoding errors.
- `tests/redaction.rs`: all `Debug` and `Display` output of intact, truncated and damaged datasets, searched for every run of four secret bytes as hexadecimal, number list, text and digit bytes; a check that this search works; equal output for different secrets; unique codes.
- `tests/properties.rs`: no panic on arbitrary bytes, TLV sequences and text; bytes and text agree; values read back; output independent of the secrets; printed names without control characters.
- `fuzz/fuzz_targets/dataset_parser.rs`: comparison with a second reading of the TLV structure.

## Static review (independent)

- Reviewer: reviewer-43. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES, CHANGELOG and the specification; OpenThread v2026.12.0 sources and CLI documentation; the cited files of ot-docs, ot-br-posix and ESP-IDF v5.5.1, and the same ESP-IDF files at v6.0 and master. The comparison of other crates was not repeated.
- Definite compile errors found: none. No panic path found.
- By hand: the three published datasets, the largest number of findings (26: secrets 2, identity 4, channels 3, timing 3, policy 12, structure 2), mask and policy bits, offsets in `tests/decoding.rs`, and the effect of each damaged byte near the secrets in `tests/redaction.rs`. All 21 example constants were stripped of separators and found in the cited sources with grep.
- Fixed (behaviour):
  - A pending dataset without active timestamp was Low, although OpenThread drops it when the delay expires. Now Medium.
  - Missing published values added: one network key and two PSKcs from the ot-br-posix REST documentation. One of the PSKcs appears there together with the presets of the border router's web form. Zephyr's default name and PAN ID.
- Fixed (documentation):
  - Damaged framing can show a secret as any element, even completely as the network name. The text named only a type, a length or part of the name, and the crate documentation did not mention it.
  - Differences from OpenThread that were not stated: UTF-8 forms, masks with other pages only, builds for both bands, empty input. Values that are too long were mentioned only outside the README.
  - A border agent that never had a PSKc uses 16 zero bytes.
- Tests added: every PSKc example, the new values, the pending dataset, three names that only OpenThread accepts, and the documented limit of the redaction.
- Open: see `../../../reports/reviewer-43.md`.
