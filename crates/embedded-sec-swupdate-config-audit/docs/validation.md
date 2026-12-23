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
- `tests/signatures.rs`: keys for each kind of signature, settings without effect, GnuPG, signers, revocation, older images, update types, decryption keys, places.
- `tests/services.rs`: addresses, tokens, ciphers, web server, users, programs, logs, boot loader.
- `tests/parts.rs`: hashes, handlers, files, scripts, hooks, encryption, versions of parts.
- `tests/fallback.rs`: hardware, version, copies, targets, switching, boot loader variables, markers.
- `tests/typical.rs`: the typical texts of the README and the texts of the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and pieces, lines in range, consistent counts, output independent of names, a missing hash is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range and consistent counts, for three setups and both kinds of texts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-79, 2026-12-23: see `reports/agent-79.md` in the repository.

## Static review (independent)

reviewer-80, 2026-12-23. Reading only; nothing was compiled or run. Details with file and line: `reports/reviewer-80.md` in the repository.

**Checked:** all source files as a compiler would read them; the reader against the libconfig manual and JSON; settings, handlers, versions and advisories against the documentation of 2026.12.1, the release notes and the three advisories; the expected results of the integration tests, traced by hand, and most of those of the unit tests; the advice in the README; the severities against `embedded-sec-rauc-config-audit`; sources and licences.

**Fixed, each code change with a test except where noted:**

1. `forced-signer-name` before 2026.05.2 was Medium, without a word about GHSA-68fx-rv4m-vh4r, which needs no valid signature. Now High.
2. Settings for certificates had no finding with `Rsa` or `Gpg`, where they have no effect: `SWU-SETTING-UNUSED`.
3. Hooks in `bootenv`, `vars`, `partitions` and lists with an unknown name were silent.
4. `gptpart` was taken for a handler that changes partitions and needs no file. `uniqueuuid` only checks, but was counted as a change.
5. An empty or too new value did not replace an earlier one with the same name.
6. `@include` in front of a bracket swallowed the bracket and shifted the groups.
7. Files in a list next to a `ref` were not checked for a hash.
8. Names in quotes with long comments between their pieces made the work grow with the square of the length. No test measures this; one checks that such names are not compared.
9. Smaller ones: `/var/run/lock`, numbers above 255 in a loopback address, `;` between ciphers, the name `digest-provider`.
10. README: the repaired versions need `trustlist.txt` for GnuPG with CMS; `forced-signer-name` should not be set on older versions; more limitations.

**Open:**

- The list of names is still incomplete (step 4 above), for example the names in the file for `--hash-provider` and for the access token of ThingsBoard.
- `delta` has a `userid`, but its process is not judged by `SWU-RUNS-AS-ROOT`, since the documentation does not say where the user is set.
- Boot loader variables in one board hide `SWU-NO-SWITCH` for another board.
- `SWU-ONE-COPY` appears for a UBI volume with `replaces` and for links that always lead to the other copy.
- An `@include` where a value belongs gives `SWU-SYNTAX`, not `SWU-INCLUDE`.
- What json-c does with comments, a last comma and repeated names is not known.
