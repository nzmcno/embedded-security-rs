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

On a test machine of your own without a connection to other networks, with lighttpd 1.4.85 and an older version:

1. Run `lighttpd -tt -f <file>` with the texts of `tests/syntax.rs`. Note which ones are accepted, and with which warnings.
2. Run `lighttpd -p -f <file>` with the lists of `tests/access.rs` and `tests/transport.rs`. It prints the values in each condition. Compare `=`, `:=` and `+=` with `Config::parts`.
3. Start the texts of `tests/services.rs` with synthetic files. Fetch each path without a password, from an address inside and outside of the limits.
4. Above all: the order of `mod_auth`, `mod_redirect` and `mod_status`; an `else` after `=^`; a socket block with the same address as `server.bind`; `ssl.engine` that a block takes over, in 1.4.64 and 1.4.65.
5. Look at the lowest TLS version that is really offered without `MinProtocol`, in 1.4.55, 1.4.56 and 1.4.77.
6. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: tokens, strings, characters, numbers, addresses, encodings.
- `src/value.rs`: single values, lists, variables, end of an expression.
- `src/condition.rs`: simple expressions, starts and coverage of URLs, networks, schemes.
- `src/options.rs`: unique names, options, modules.
- `src/include.rs`: names and patterns, equal names.
- `src/policy.rs`: reach of addresses, versions, `Debug` without values.
- `src/listen.rs`: addresses of sockets. `src/tls.rs`: ciphers, protocol lists, ages. `src/access.rs`: LDAP servers. `src/handlers.rs`: paths, directories, programs. `src/server.rs`: tags.
- `src/finding.rs`: messages, codes, full list.
- `tests/syntax.rs`: statements, characters, blocks, limits, conditions, names, values, versions, included texts, modules.
- `tests/transport.rs`: addresses, sockets, redirects, TLS, Strict-Transport-Security.
- `tests/access.rs`: password rules, backends, refused paths, forwarded addresses.
- `tests/services.rs`: status pages, guards, WebDAV, directories, programs, backends, the server itself.
- `tests/typical.rs`: the example, an empty text, TLS alone, common mistakes.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and statements, consistent counts, output independent of names, a rule needs its module.
- `fuzz/fuzz_targets/audit.rs`: places and counts.

34 unit tests, 46 integration tests (4 of them property tests), 1 documentation test. Every finding code occurs in the expected results. All expected results were worked out by hand.
