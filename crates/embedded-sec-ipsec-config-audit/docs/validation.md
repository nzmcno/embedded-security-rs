# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed. It is experimental and not ready for production use. ESP32 compatibility is a design target, not a verified claim.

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

`rustfmt` was not run either. Expect differences in line breaks.

## Comparison with the real program

On a test machine of your own, without a connection to other networks, with strongSwan 5.9, 6.1 and 6.2:

1. Load the texts of `tests/swanctl.rs` and `src/syntax.rs` with `swanctl --load-all`. Note which ones are refused, above all: `a = b }` in one line, a quote that stays open, names with a dot, `a = b#c`.
2. Set the same name twice, in one file and in two, and compare `swanctl --list-conns` with the later value.
3. `ipsec.conf`: repeat a setting, use two `also` with different values, and set `leftauth` next to `authby`. Note which value counts.
4. `ipsec.conf`: write a quoted value over two lines.
5. `ipsec.conf`: put the address of the device into `right`. Note that the sides change, and what this crate says.
6. `ipsec.secrets`: a pre-shared key with no, one and two selectors. Note which peers it is used for. Do the same with `:PSK` without white space.
7. List the default proposals of each version, and compare them with the table in the README.
8. Remove `remote.auth` before and after version 6.2.0, and connect with another method than a certificate.
9. Set `cookie_threshold`, `block_threshold` and `half_open_timeout` to 0, and `lifetime` in `ipsec.conf`. Note the effect. Then correct the severities.
10. Go through the steps of the README on a device with a second way in.
11. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: words, quotes, numbers, networks, addresses, identities, paths, encodings.
- `src/reader.rs`: places of lines, log levels.
- `src/table.rs`: repeated settings, inheritance, long chains, a full table, references, judged settings.
- `src/syntax.rs`: well-formed and malformed texts, repeated sections, a text inside a section, a full table.
- `src/proposal.rs`: words, proposals for IKE, ESP and AH, the word `default`.
- `src/auth.rs`: methods, constraints. `src/secret.rs`: lengths, fingerprints, empty secrets.
- `src/ipsec_conf.rs`: lines, order of inheritance. `src/secrets_file.rs`: colons, comments, values.
- `src/policy.rs`: versions. `src/finding.rs`: messages, codes, full list, equal findings.
- `tests/swanctl.rs`, `tests/ipsec_conf.rs`, `tests/strongswan.rs`: the judgement of each file.
- `tests/syntax.rs`: characters, damaged texts, versions, several files, limits.
- `tests/typical.rs`: the example, the advice of the README, a client with a password.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of 31 values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, valid places, consistent counts, output independent of names, a weak proposal at any position, short secrets.
- `fuzz/fuzz_targets/audit.rs`: places, NUL bytes and counts.

43 unit tests, 53 integration tests (5 of them property tests), 1 example in the documentation of the crate. All expected results were worked out by hand.

The 18 fingerprints of published secrets were calculated with a script outside the repository. No test compares them with the texts, since these are not copied here. `IPS-SECRET-PUBLISHED` is tested with a made-up list.

## Static review

By the author: `reports/agent-91.md` in the repository. No independent review yet.
