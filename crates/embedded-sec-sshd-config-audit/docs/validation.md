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

## Comparison with sshd

On a test machine of your own, without connecting it to a network. `sshd -t -f <file>` and `sshd -T -f <file>` start no server.

1. For each line in `tests/syntax.rs` that is said to make sshd refuse, run `sshd -t`. It must fail. For `SSHD-LINE-IGNORED` it must succeed.
2. For the texts in `tests/matching.rs`, compare `sshd -T -C user=guest,host=client.example,addr=192.0.2.7` with the values that the findings assume.
3. Repeat with OpenSSH 8.6 or older for keyboard-interactive.
4. Audit the complete output of `sshd -T` of a current version. There must be no `SSHD-KEYWORD-UNKNOWN`, `SSHD-ALGORITHM-UNKNOWN` or `SSHD-NOT-PRINTED`.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/keyword.rs`: names unique and complete, versions.
- `src/text.rs`: keywords, arguments, quotation marks, comments, lists, misleading characters and their neighbours.
- `src/value.rs`: letter case, numbers of arguments, numbers, times, ports, addresses, methods, comparison of values.
- `src/algorithm.rs`: patterns, ratings, forms that sshd refuses, defaults on both sides of each change.
- `src/settings.rs`: keyboard-interactive by version, layers.
- `src/report.rs`: conditions of `Match`, names in lists, shared key files.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: encodings, lines, versions, empty input, output of `sshd -T`, repeated keywords, `Include`.
- `tests/access.rs`: passwords, keyboard-interactive, root, other logins, lockout, lists of users, key files.
- `tests/server.rs`: forwarding, limits, log, addresses, algorithms, defaults with weak algorithms.
- `tests/matching.rs`: `Match` blocks, `Match all`, mistakes.
- `tests/typical.rs`: the five typical configurations of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under wrong keywords, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, root with a password is always High.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for four versions and both inputs.

Every finding code occurs in the expected results.
