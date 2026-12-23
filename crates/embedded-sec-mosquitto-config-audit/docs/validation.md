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

## Static review (independent)

Reviewer: reviewer-62. Date: 2026-12-23. By reading only; nothing was compiled or run.

Checked: all source, test, example and fuzz files for compile errors; the option table against the names in `src/conf.c` of the three versions; defaults, listeners, TLS, logins and ACL rules against the source of Mosquitto 1.6.15, 2.0.23 and 2.1.4; redaction; severities; the steps and the table of findings in the README.

Fixed, with tests:

- Missed open logins: default listener with `per_listener_settings` (1.6, 2.0); plugin without `allow_anonymous` (1.6); order of `allow_anonymous` and `listener_allow_anonymous` (2.1); `port` with a malformed number.
- `Version::Unknown` was milder than the worst version for logins, TLS without `cafile`, the TLS version and `per_listener_settings` switched off again.
- Not reported although refused: `mount_point` without `listener`, repeated `per_listener_settings true`.
- README steps 2, 3 and 6; commit of 1.6.15.

Open:

- `pattern readwrite %c/#` gives Low. A client chooses its id, so it can reach every topic with such a first level. By the rule "same effect, same severity" this could be Medium.
- `check_retain_source` before `per_listener_settings true` is refused up to 2.0, and `plugin_opt_` or `auth_opt_` with a very short name and value too. Not reported.
- `address ::1` without a port: the broker takes what follows the last colon as the port.
- `tls_keyform pem` counts as an option that opens the default listener up to 2.0, which it does not.
- 2.0.23 and 1.6.15 only log an empty `protocol`; this crate says that it is refused.
- The proxy protocol of 2.1 and ACL files with only `deny` rules are named as limitations, not judged.
- The new default of the listener with `per_listener_settings` was concluded from the source. Confirm it on a real broker with step 3 above, also after a reload.
