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
6. Load a file with the same key twice in one group, with equal and with different values. RAUC must fail in both cases. With 1.4, repeat this in a slot with and without a parent.
7. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: lines, groups, pairs, escapes, lists, booleans, numbers, versions, misleading characters and their neighbours, secrets.
- `src/key.rs`: places of the keys, names, groups.
- `src/config.rs`: `bundle-formats`, defaults by version, severity of plain bundles.
- `src/slots.rs`, `src/path.rs`, `src/version.rs`: classes, types, places, order.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: encodings, lines, groups, keys, repeated keys, empty and invalid values, versions.
- `tests/trust.rs`: keyring, purposes, signer names, revocation, older bundles, formats, secrets.
- `tests/fallback.rs`: boot loaders, status, boot names, devices, children, parents, slot types.
- `tests/services.rs`: handlers, paths, streaming, artifacts, logs.
- `tests/manifest.rs`: formats, versions, handler, hooks, images, groups.
- `tests/typical.rs`: the six typical configurations and the example of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under other keys, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, `plain` is never overlooked.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for four versions and both kinds of files.

Every finding code occurs in the expected results.

## Static review (independent)

Reviewer: reviewer-69. Date: 2026-12-23. Method: reading and tracing by hand. **Nothing was compiled or run.**

Checked: all source files, tests, example, fuzz target, README, design, specification; borrows and closures at Rust 1.81; the rules against RAUC 1.15.2; the first version of the keys against `config_file.c` and `manifest.c` of 1.0 to 1.15; the key file rules against GLib 2.86.0; repeated keys also against GLib 2.56.4, 2.66.8, 2.72.4 and 2.80.5; purposes and times of revocation lists against OpenSSL 3.5; both advisories; redaction; licence.

Fixed:

1. `document.rs`: a repeated key was Medium with the statement that the last value counts, and silent for equal values. RAUC refuses the file. Now High.
2. `config.rs`: `check-purpose=any` was Low, milder than `sslclient`, although it checks nothing. Now `RAUC-PURPOSE-UNSUITABLE`, Medium.
3. `slots.rs`: silent if only one slot of a class can be started, the class has others, and another class can be started too. Now `RAUC-ONE-SLOT-IN-CLASS`, Medium.
4. `document.rs`: `key[de]` before the first group was Medium. GLib refuses the file. Now `RAUC-SYNTAX`, High.
5. `text.rs`: a group line with stray UTF-8 continuation bytes at its end was refused, but GLib accepts it. The keys below were counted for the group before.
6. README and specification: repeated keys, slots before 1.5, revocation lists together with the signing time, more limits.

Changed expectations in the tests: repeated keys and `any`. Tests were added for items 1 to 5.

Open: see `reports/reviewer-69.md` in the repository.
