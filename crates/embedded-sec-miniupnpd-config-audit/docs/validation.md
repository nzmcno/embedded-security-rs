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

## Comparison with the real program

On a test machine of your own without a connection to other networks:

1. Start miniupnpd in the foreground with the texts of `tests/lines.rs`, `tests/rules.rs` and `tests/settings.rs`. Note whether it starts and what it says. Do this with a version before 2.2.3, with 2.3.3, 2.3.4 and a new one.
2. Compare the rules that the program prints with those that the crate reads, above all masks with holes, numbers with leading zeros, comments behind a rule, and texts.
3. A line of 1023 and of 1024 bytes, a zero byte, a last line without a line break.
4. The recommended setup of the README, with the programs that need ports.
5. `listening_ip` with a name, with an address, and twice: on which interfaces the web port is open.
6. Measure type sizes, stack use and time on `xtensa-esp32s3-none-elf` and update the README estimates. For the time, use the rules of the test `too_complex_rules`.

## Authored tests

- `src/text.rs`: pieces, zero bytes, long lines, characters, numbers. `src/net.rs`: addresses, masks, sets, ranges.
- `src/rules.rs`: accepted and refused rules, spelling, port 0, full set. `src/compare.rs`: halves, gaps, texts, sizes of parts, limit.
- `src/names.rs`: every name, versions, firewalls. `src/lines.rs`: kinds of lines, values. `src/setup.rs`: versions, networks, `Debug` without addresses.
- `src/service.rs`: search by name, `listening_ip`, devices, temporary paths, UUIDs, addresses with a login. `src/finding.rs`: messages, codes, full list.
- `tests/rules.rs`: no rules, open end, everything, order, texts, spelling, home networks, both limits.
- `tests/settings.rs`: protocols, `secure_mode` by version, versions, IPv6, interfaces, outer address, leases, paths, identity.
- `tests/lines.rs`: names, values, firewalls, characters, long lines, line ends.
- `tests/typical.rs`: the recommended setup, three made-up routers, the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, rules against single requests, output independent of names, unknown version never better than a known one.
- `fuzz/fuzz_targets/audit.rs`: lines, zero bytes and counts.

37 unit tests, 35 integration tests (5 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the tests. All expected results were worked out by hand.
