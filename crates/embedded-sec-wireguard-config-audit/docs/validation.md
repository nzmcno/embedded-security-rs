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
cargo run --example audit_config
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with the real programs

On a test machine of your own, with keys made for the test:

1. For each row of the first table under "Limitations" in the README, load a configuration with `wg setconf` and look at `wg show`. Note which value counts, or the error. Correct the README and the severities.
2. Give two peers the same prefix and check with `wg show` that the later one has it.
3. Check in the same way what two `[Peer]` sections with the same public key do.
4. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/key.rs`: decoder against a separate encoder, zero, every published key and 32 neighbours of each, malformed and loosely written keys, redaction.
- `src/field.rs`: names in any letter case, sections.
- `src/prefix.rs`: host bits, length limits, netmasks, covered address space.
- `src/value.rs`: numbers and their limits, marks, prefixes, DNS entries, endpoints, host name lengths.
- `src/text.rs`: misleading characters and their neighbours.
- `src/finding.rs`: messages, locations, full list.
- `tests/syntax.rs`: comments, whitespace, letter case, unknown and misplaced lines, every key with good and bad values, repeated keys, encodings, both consumers.
- `tests/routing.rs`: precedence between peers, default routes, endpoints in the tunnel, capacity, typed settings with the complete messages.
- `tests/typical.rs`: the five typical configurations of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under wrong keys, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of the secrets, precedence compared with a search over single addresses.
- `fuzz/fuzz_targets/audit_text.rs`: number of peers and lines compared with a second reading, consistent counts.

Every finding code occurs in the expected results of `tests/syntax.rs`, `tests/routing.rs` or `tests/typical.rs`.
