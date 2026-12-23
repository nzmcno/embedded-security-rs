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
cargo run --example audit_texts
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with SWUpdate

On a test machine, never on a device in use. `swupdate -c -i <image>` checks an image without installing it. Use builds with and without `CONFIG_SIGNED_IMAGES`.

1. For each description in `tests/` with `SYNTAX`, `NAME-REPEATED` or `BYTE-ORDER-MARK`, SWUpdate must refuse the image. For the quiet text it must not.
2. Remove one `sha256` in each list (`images`, `files`, `scripts`) of a signed image. SWUpdate must refuse it each time. Find out what it does with `partitions` and with a list of an unknown name.
3. Repeat step 2 for a `sha256` in upper case and for one with 63 digits.
4. Take the names of settings from the example configuration of the version in use, and compare them with `src/setting.rs`. A person who does not work on this package's code should do this, since the file is GPL. Only names may be handed over.
5. Set each name that the specification lists as "not found in the documentation", and see whether it has an effect.
6. Use a name with a dot, a comment in JSON, a last comma in JSON, and an array with mixed types.
7. Start the web server with only `global-auth-file`, and with only `auth-domain`.
8. Give `no-downgrading` the values of the unit test in `src/values.rs`, and install an image with a lower version.
9. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: strings, escapes, comments, comparisons, variables, encodings, misleading characters and their neighbours, secrets.
- `src/lexer.rs`, `src/reader.rs`: tokens, events, syntax errors, repeated names, names and nesting at and above the limits, includes, numbers.
- `src/setting.rs`, `src/setup.rs`, `src/values.rs`: places and names, versions, comparison of releases, counts.
- `src/path.rs`, `src/address.rs`, `src/part.rs`, `src/config.rs`: places, schemes and hosts, handlers, patterns, ciphers.
- `src/finding.rs`: messages, full list.
- `tests/format.rs`: encodings, both formats, names, sections, links, includes, variables, limits, forms of values, versions.
- `tests/signatures.rs`: keys for each kind of signature, GnuPG, signers, revocation, older images, update types, decryption keys, places.
- `tests/services.rs`: addresses, tokens, ciphers, web server, users, programs, logs, boot loader.
- `tests/parts.rs`: hashes, handlers, files, scripts, encryption, versions of parts.
- `tests/fallback.rs`: hardware, version, copies, targets, switching, boot loader variables, markers.
- `tests/typical.rs`: the typical texts of the README and the texts of the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and pieces, lines in range, consistent counts, output independent of names, a missing hash is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range and consistent counts, for three setups and both kinds of texts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-79, 2026-12-23: see `reports/agent-79.md` in the repository. No independent review yet.
