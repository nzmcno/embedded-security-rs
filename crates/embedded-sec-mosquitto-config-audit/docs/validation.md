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
cargo run --example audit
cd fuzz && cargo +nightly fuzz run audit -- -max_total_time=300
```

## Comparison with the real broker

On a test machine of your own without a connection to other networks, with Mosquitto 1.6.15, 2.0.23 and 2.1.4:

1. Start each version with the texts of `tests/syntax.rs` and `tests/acl.rs` that give Medium findings for refused lines. Version 2.1 also has `--test-config`. Note every line that a broker accepts, and correct the table in the specification.
2. Start each version with the texts of `tests/listeners.rs`. Compare the open ports with the expected listeners, above all for options before the first `listener` and after `port`.
3. For each row of `who_can_log_in`, connect without a name, with an unknown name and with a known one.
4. Go through the six steps of the README with one device that has a password and one that has none.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: lines, words, blanks, valid texts, numbers, topic filters, wildcards.
- `src/options.rs`: unique names, aliases, versions, repetition marks.
- `src/listener.rs`: local addresses, defaults of the versions for clients without a name.
- `src/bridge.rs`: hosts with and without port, address lists, topics with directions, prefixes and quotes.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: lines with and without findings, options of the versions, repetition, damaged texts, complete messages.
- `tests/listeners.rs`: missing, implicit and default listeners, addresses, TLS files, client certificates, preshared keys, protocols, logins for all versions, `per_listener_settings`, plugins, ACL file, limits, capacity.
- `tests/bridges.rs`: encryption, secrets, topics, incomplete and several bridges.
- `tests/acl.rs`: rules for one user, for everybody and for clients without a name, `deny`, refused lines, blanks.
- `tests/typical.rs`: the steps of the README.
- `tests/redaction.rs`: output for intact, truncated, damaged and swapped texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of a password, broad filters compared with a direct match.
- `fuzz/fuzz_targets/audit.rs`: line numbers and NUL bytes compared with a second reading, consistent counts.

Every finding code occurs in the expected results of `tests/syntax.rs`, `tests/listeners.rs`, `tests/bridges.rs` or `tests/acl.rs`. All expected results were worked out by hand.
