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

## Comparison with snmpd

On a test machine of your own, with net-snmp 5.9.5.2 and only a loopback address: `snmpd -f -Lo -C -c <file> udp:127.0.0.1:1161`.

1. For each line that the tests expect as `LINE-REFUSED`, `KEYWORD-UNKNOWN` or `WRONG-SECTION`, snmpd must log an error or a warning. `rocommunity6` with an IPv4 address is skipped without a message.
2. For the chains in `tests/access.rs`, with `127.0.0.1` as source, read and write a harmless OID with `snmpget` and `snmpset`. Access must exist where a finding says so. Where none does, there must be none.
3. The same for users in `tests/users.rs`, with a persistent directory of its own (`SNMP_PERSISTENT_DIR`).
4. For `tests/server.rs`, compare the addresses with `ss -lun` and `ss -ltn`.
5. Measure type sizes, stack use and the time for the work limit on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: words, quotation marks, escapes, comments, sections, line ends, misleading characters and their neighbours.
- `src/keyword.rs`: names unique and in lower case, letter case.
- `src/vacm.rs`: sources of all families, OIDs, masks, group names, levels, models, refused lines.
- `src/users.rs`: `createUser`, `usmUser`, arguments of sessions.
- `src/server.rs`: addresses, switches, permissions.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: spellings, skipped lines, includes, encodings, long lines, empty text, work limit.
- `tests/access.rs`: community lines, types, published names, repeated lines, a chain with each link missing, access lines, views.
- `tests/users.rs`: levels, models, groups, created users, persistent file.
- `tests/server.rs`: addresses, AgentX, commands, notifications, settings of the library.
- `tests/typical.rs`: the three typical configurations of the README.
- `tests/redaction.rs`: output for intact, damaged and truncated texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, open write access is always High.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for both inputs.

Every finding code occurs in the expected results.
