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

## Comparison with the real programs

On a test machine of your own without a connection to other networks:

1. Samba: run `testparm -s` with the texts of `tests/syntax.rs` and `tests/shares.rs`. Note which value counts for repeated settings, for `read only` next to `writable`, for a section that appears twice, for `[globals]`, for an empty value in a share, for values with quotes or with a comment behind them, and for values that are not documented.
2. ksmbd: the same with the messages of its tools at the highest log level. Above all: letter case and blanks in names, a backslash at the end of a line, `[globals]`, settings before the first section.
3. `guest ok = yes` without `map to guest` in Samba: connect without a name and with an unknown name.
4. `hosts deny = 0.0.0.0/0` with a client that uses IPv6. `hosts allow` in a share next to one in `[global]`.
5. `interfaces` with and without `bind interfaces only`, from both sides.
6. Go through the steps and the two setups of the README, with an old and a new client.
7. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: lines, continuations, names, lists, numbers, networks, paths, encodings.
- `src/settings.rs`: sorted and disjoint tables, every name is found, spellings, names that ksmbd lacks.
- `src/values.rs`: yes and no, protocols, transports, values of each program.
- `src/reader.rs`: which value counts, synonyms, sections, places, limit of shares.
- `src/policy.rs`: wildcards, reach of interfaces and addresses, versions, `Debug` without names.
- `src/finding.rs`: messages, codes, full list. `src/hosts.rs`: both lists. `src/commands.rs`: fixed versions, places, substitutions. `src/server.rs`: names of root, LDAP servers. `src/shares.rs`: directories, substitutions in lists of users.
- `tests/server.rs`: protocols, defaults by version, logins, signing, encryption, roles, password files, user shares.
- `tests/exposure.rs`: interfaces, firewall, hosts, ports, NetBIOS.
- `tests/shares.rs`: guests, inheritance from `[global]`, homes, users, paths, links, masks.
- `tests/syntax.rs`: names, lines, repetition, sections, included files, limits.
- `tests/commands.rs`: commands, rights, substitutions, the two advisories.
- `tests/ksmbd.rs`: what ksmbd reads in another way.
- `tests/typical.rs`: the example and the two setups of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, spelling of a name, unknown version never better than a known one.
- `fuzz/fuzz_targets/audit.rs`: lines, NUL bytes and counts.

44 unit tests, 47 integration tests (5 of them property tests). Every finding code occurs in the expected results. All expected results were worked out by hand.
