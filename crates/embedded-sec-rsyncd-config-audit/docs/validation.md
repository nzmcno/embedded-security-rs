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

On a test machine of your own without a connection to other networks, with rsync 3.5.2 and one older version. The manual pages do not answer the first six points; the crate assumes the weaker answer or reports them.

1. An unknown name, a wrong value for yes or no, an empty value, and a line without `=`: does the daemon start, warn, or go on, and with which value?
2. The same setting twice in a module; the same module twice, also with another letter case.
3. A line that begins with `;`. A comment that ends in `\`. A blank behind a `\`. Lines that end in CR LF. A byte order mark.
4. Letter case and blanks in names, for example `Read  Only` and `hostsallow`.
5. `port` or `proxy protocol` inside of a module. `[Global]`. `[global]` before 3.1.3.
6. `:RW` and unknown words behind a user. `hosts allow = 192.168.1.` and `192.168.1.*`.
7. A default before, between and behind modules.
8. Both lists of hosts with an address that is in neither. `hosts deny = 0.0.0.0/0` with a client that uses IPv6.
9. `refuse options` with `delete`, `delete-*`, `!delete*` and `*`, each with `--delete` and `--delete-after` on a test folder.
10. The steps of the README part "Before you change this", each with an old and a new client.
11. Type sizes and stack use on `xtensa-esp32s3-none-elf`; time for the worst case of the README. Update the estimates.

## Authored tests

- `src/text.rs`: joined lines, line numbers, words, lists, variables, patterns, hidden characters.
- `src/settings.rs`: every judged name is known once, spellings, versions, values, defaults.
- `src/reader.rs`: place of defaults, repeated settings, forms of values.
- `src/hosts.rs`: everybody, ranges, unclear entries, names, both lists, listening address.
- `src/users.rs`: rules, order, groups, patterns. `src/place.rs`: places, folders, split paths. `src/options.rs`: refused options, rights of new files. `src/commands.rs`: places of commands.
- `src/secrets.rs`: ratings, lines, users. `src/policy.rs`: fixes by version, names. `src/finding.rs`: messages, unique codes, full list. `src/lib.rs`: long texts.
- `tests/modules.rs`: access, paths, hosts, users, chroot, links, options, commands.
- `tests/login.rs`: rules, places and texts of secrets files, digests.
- `tests/text.rs`: lines, headers, names, repeated and late settings, versions, limits.
- `tests/daemon.rs`: public mirror, a simple backup box, the example of the README, versions, proxy, encryption, things that are reported once, every kind.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the private values.
- `tests/properties.rs`: no panic for arbitrary bytes, consistent counts, unknown version never better, names do not matter, open writing never silent.
- `fuzz/fuzz_targets/audit.rs`: lines and counts.

43 unit tests, 46 integration tests (5 of them property tests), 1 doc test, 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.

## Hardware validation plan

None. The crate uses no hardware. A build and a measurement of stack and time on an ESP32-S3 are enough.
