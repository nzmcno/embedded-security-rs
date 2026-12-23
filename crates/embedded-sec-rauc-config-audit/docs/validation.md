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

## Comparison with RAUC

On a test machine, never on a device in use, and without installing anything. `rauc --conf=<file> info <test bundle>` reads a configuration. First make sure that a file with a broken line makes it fail; if not, use another command that loads the file.

1. For each text in `tests/` with a finding that says "RAUC refuses the file", RAUC 1.15.2 must fail. For the quiet texts it must not.
2. Repeat for `jffs2` as slot type, which the documentation and the source of 1.15.2 treat differently.
3. Repeat for the keys in `src/key.rs` with the release before the stated first version, at least for 1.5, 1.7, 1.12 and 1.15.
4. Sign a test bundle with a certificate without extended key usage, and check it with `check-purpose` missing, `smimesign` and `codesign`.
5. Give an expired certificate and a revoked one the same treatment with and without `check-crl` and `use-bundle-signing-time`.
6. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: lines, groups, pairs, escapes, lists, booleans, numbers, versions, misleading characters and their neighbours, secrets.
- `src/key.rs`: places of the keys, names, groups.
- `src/config.rs`: `bundle-formats`, defaults by version, severity of plain bundles.
- `src/slots.rs`, `src/path.rs`, `src/version.rs`: classes, types, places, order.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: encodings, lines, groups, keys, empty and invalid values, versions.
- `tests/trust.rs`: keyring, purposes, signer names, revocation, older bundles, formats, secrets.
- `tests/fallback.rs`: boot loaders, status, boot names, devices, children, parents, slot types.
- `tests/services.rs`: handlers, paths, streaming, artifacts, logs.
- `tests/manifest.rs`: formats, versions, handler, hooks, images, groups.
- `tests/typical.rs`: the six typical configurations and the example of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other keys, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, `plain` is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for four versions and both kinds of files.

Every finding code occurs in the expected results.
