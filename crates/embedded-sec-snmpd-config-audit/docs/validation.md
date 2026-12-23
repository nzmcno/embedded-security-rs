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

## Static review (independent)

Reviewer: reviewer-68. Date: 2026-12-23. By reading and by tracing the expected results by hand. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** all source and test files for compile errors under Rust 1.81; the access keywords, sources, masks, name lengths, `createUser`, sessions, `agentaddress`, AgentX values, switches and the list of keywords against the source of net-snmp 5.9.5.2 (commit `319bbd0bb36547992c0e1302fef278c6f49d0c80`); severities, early returns, work budget, output without input text, README tables.

**Fixed:**

- `group NAME any SECNAME` with a `com2sec` line of the same name was judged for the community only.
- `setaccess`, `authaccess` and some `authuser` and `authgroup` lines change an earlier entry with a lower level. The access was reported at the higher level, or for communities not at all.
- `view none included ...` gives write access to every line for reading only. This was silent.
- `comm1`, `grpcomm1`, `viewComm1`, `viewUSM1` in lines of the owner: "nothing completes this line" and `SNMPD-NO-ACCESS` were wrong. Now `SNMPD-NOT-JUDGED`.
- Names over 32 characters were compared in full, snmpd cuts them.
- `0/0` as a source was only a host name.
- Quoted words with blanks were called refused, but snmpd accepts some of them with a lower level.
- `-Y` and long options in `trapsess` and `proxy`, which hold a configuration line, were silent.
- `setEvent`, `cron`, `at`, `repeat`, `override`, `quit`, `sourceFilterType`, `sourceFilterAddress`, `deliverByNotify`, `targetAddr`, `targetParams` had no finding.
- Smaller ones: masks with a sign, `-V ""`, `createUser` with a missing name, `NOAUTH` or a wrong key, `master +1`, `agentXPerms -1`, the keywords `dontRetainLogs` and `notificationLogMax`.

**Open:**

- The access behind the made names is not followed.
- `rouser alice badlevel` is refused, but its `group` entry stays. An `access grpalice` line could use it. The crate does not see that member.
- The length of a key after `-l` is not checked. snmpd refuses a wrong one.
- Unknown types in `override`, and mistakes in lines without a finding of their own, are not noticed.
- Settings under `[snmp]` about certificates and SSH sockets are not judged.
- Settings of a distribution or other build options were not compared.
