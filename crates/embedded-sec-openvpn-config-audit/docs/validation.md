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

## Comparison with OpenVPN

On a test machine of your own without a network, with 2.4.12, 2.5.11, 2.6.24 and 2.7.10:

1. For each line that the tests expect as `LINE-BROKEN`, `OPTION-UNKNOWN`, `OPTION-VERSION` or `OPTION-REFUSED`, OpenVPN must stop with an options error, or warn after `setenv opt`.
2. For each row of `src/option.rs`, compare the number of parameters: one too few and one too many must be refused.
3. With `verb 4`, OpenVPN prints the options in effect. Compare cipher, TLS version and compression with the table of defaults in the specification.
4. Connect a client without a check of the server to a server with a client certificate of the same CA. It must succeed; with `remote-cert-tls server` it must fail.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf`, and update the README.

## Authored tests

- `src/text.rs`: words, quotation marks, backslashes, 16 words, blocks, connections, dashes, length, misleading characters, numbers.
- `src/option.rs`: names unique, ranges in order, options of connections.
- `src/value.rs`: ciphers, digests, TLS versions and lists, versions, addresses, paths, headers of keys.
- `src/finding.rs`: codes unique, messages, full list.
- `tests/syntax.rs`: spellings, refused lines, parts not evaluated, connections, roles, replaced lines.
- `tests/client.rs`: checks of the server, wrong side, point to point, logins, proxies, IPv6.
- `tests/server.rs`: certificates, passwords, tokens, missing parts, control keys, pushed options.
- `tests/channel.rs`: ciphers, digests, defaults of each version, compression, TLS, static key.
- `tests/device.rs`: management, programs, privileges, the typical configurations of the README.
- `tests/redaction.rs`: keys and passwords in blocks and comments; output for a text cut at every place, searched for its secrets.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, `cipher none` is always High.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for three versions.

Every finding code occurs in the expected results.
