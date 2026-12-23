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

## Comparison with Mender

On a test machine that is not connected to a server in use, with 3.5.3, 4.0.7, 5.0.6 and 5.2.1 of the client and 2.3.4 and 3.1.1 of `mender-connect`. `--config` and `--data` select the files.

1. For each text in `tests/` with `MENDER-SYNTAX`, `MENDER-VALUE-TYPE` or a conflict, compare what the program does with the README: refuse the file, or go on without the file, the setting or the rest.
2. Give each setting in `src/key.rs` a value of a wrong type. A program written in Go must refuse it in the versions that know the setting, and accept it in the others.
3. Repeat settings and sections in one file, also in another letter case and with `U+017F` and `U+212A`, and look at which value counts.
4. Put a list or a section into the fallback file only, into the main file only, and into both.
5. Try the addresses in `src/address.rs` against a test server.
6. Install a test artifact without a signature, with one, and with a wrong one: without a key, with `ArtifactVerifyKey`, with `ArtifactVerifyKeys`, and with an empty path.
7. For `mender-connect`, compare sessions with no limit, one limit and both, and file transfer with each setting in `Limits`, before and after 3.0.0.
8. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: escapes, comparisons, misleading characters and their neighbours, URLs with a password, form of a token.
- `src/json.rs`: valid and damaged texts, depth, numbers, lists that are read again.
- `src/context.rs`: order of versions, dialects, ranges of settings.
- `src/key.rs`: table and enum, names, forms of values.
- `src/document.rs`, `src/settings.rs`: repeated names and sections, wrong types, lists, skipped content, merge, conflicts.
- `src/address.rs`, `src/path.rs`: kinds of addresses and directories.
- `src/finding.rs`, `src/lib.rs`: messages, several places, full list, `Debug` of a text.
- `tests/syntax.rs`: encodings, JSON, limits, names, types, versions, secrets, files that are not known.
- `tests/servers.rs`: addresses, lists, certificates, tokens, servers of `mender-connect` 1.x.
- `tests/keys.rs`: missing, empty and conflicting keys, paths, versions.
- `tests/merge.rs`: main file and fallback file together.
- `tests/client.rs`: certificate of the device, paths, partitions, intervals, timeouts, fixed values.
- `tests/connect.rs`: terminal, sessions, file transfer, port forwarding, versions.
- `tests/typical.rs`: the typical configurations and the example of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other names, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and values, consistent counts, output independent of names, `SkipVerify` is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for five versions and both kinds of files.

Every finding code occurs in the expected results.
