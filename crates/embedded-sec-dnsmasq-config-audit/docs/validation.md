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

On a test machine of your own without a connection to other networks, with dnsmasq 2.93 and an older version:

1. Run `dnsmasq --test --conf-file=<file>` with the texts of `tests/syntax.rs`. Note which ones are accepted: quotes without an end, blanks around `=`, unexpected values, carriage returns, a byte order mark.
2. Repeat each option that is marked as single in `src/options.rs`. Note whether dnsmasq refuses it, or which value counts. Then correct the table in the README.
3. Create interfaces called `br-lan` and `wan0` and start the texts of `tests/exposure.rs`. Ask from both sides. Above all: `listen-address` together with `except-interface`, labels, `auth-server` with `/4`, and `local-service`.
4. Check whether `add-subnet` without a value sends anything about the client.
5. Go through the steps of the README on a gateway with default settings.
6. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: lines, comments, quotes, escapes, lists, numbers, addresses, encodings.
- `src/options.rs`: unique names, needed options exist, exact names.
- `src/reader.rs`: places of settings, first places.
- `src/policy.rs`: wildcards, reach of interfaces and addresses, versions, `Debug` without names.
- `src/dns.rs`: top-level domains, domain lists. `src/tftp.rs`: directories.
- `src/finding.rs`: messages, codes, full list.
- `tests/syntax.rs`: characters, names, values, versions, settings without effect.
- `tests/exposure.rs`: interfaces, exceptions, addresses, `local-service`, `auth-server`, DHCP and router advertisements.
- `tests/dns.rs`: defaults, rebinding, DNSSEC, servers, fixed answers.
- `tests/services.rs`: DHCP options, TFTP, programs, rights, further files.
- `tests/typical.rs`: a common configuration, the example, an empty file.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names.
- `fuzz/fuzz_targets/audit.rs`: places, NUL bytes and counts.

22 unit tests, 38 integration tests (4 of them property tests). Every finding code occurs in the expected results. All expected results were worked out by hand.
