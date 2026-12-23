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

## Static review (independent)

Reviewer: reviewer-72. Date: 2026-12-23. Method: reading and tracing by hand. **Nothing was compiled or run.**

Checked: all source files, tests, example, fuzz target, README, design, specification; borrows and closures at Rust 1.81; the 193 option names and their first versions against the manual pages of 2.80, 2.85, 2.90, 2.91 and 2.93 and the changelogs; the rules for comments, blanks, quotes, lists and repetition against the cited entries; root key tags against IANA; the wording against the manual, the changelogs and the example configuration file. The source code of dnsmasq was not opened.

Fixed:

1. `reader.rs`, `exposure.rs`: `local-service` counted as a protection next to an empty `interface=`, `except-interface=`, `listen-address=` or `auth-server=`. Whether dnsmasq switches it off then is not documented; the worse case is assumed.
2. `exposure.rs`: `listen-address=,` counted as a limit, so that an open DNS server was silent.
3. `exposure.rs`: false `DMQ-INTERFACE-UNKNOWN` with `local-service=host`, without DHCP and TFTP.
4. `dns.rs`: a root anchor with a key tag that IANA has never published was silent next to a good one. An anchor for another domain hid that the root has none.
5. `options.rs`, `system.rs`: empty `user=` and `group=` did not count as root. Paths such as `//tmp/./a` did not count as below `/tmp`.
6. `dhcp.rs`: `dhcp-relay` with `*` counted as naming an interface; `leasequery=0.0.0.0/1` and malformed values were silent; an empty proxy setting (`252,"\n"`) was reported.
7. README, specification, notices: the points above, more limitations, and who read the example configuration file.

Open:

1. Not documented, to be tried with the real program: empty values, quotes without an end, repeated single options, commas without a value.
2. `dhcp-relay` and `dhcp-split-relay` on an outside address are not reported.
3. The digest of a root anchor is not compared, only its key tag and length.
4. Public suffixes with two labels (`co.uk`) are not recognised as broad.
5. `stop-dns-rebind=no` counts as set. `DMQ-VALUE-UNEXPECTED`, Medium, is there in this case.
6. The exact version that brought `local-service=host` was not found.
