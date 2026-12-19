# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_lockfile
cd fuzz && cargo +nightly fuzz run cargo_lock
cd fuzz && cargo +nightly fuzz run spdx_expression
```

Cross-check: run the reader over this repository's real `Cargo.lock` files (host test)
and compare package counts with `cargo metadata`; compare SPDX parse results with the
`spdx` crate on its test corpus (host-only differential test).

## Authored tests

- `src/lock.rs`: synthetic v4 lockfile, CRLF/comments/ignored sections, 15
  unsupported-syntax cases with line numbers, stanza errors, fused iterator, every
  limit, table capacity, source classification.
- `src/spdx.rs`: precedence (D.4.5), simple forms, `+`, WITH, DocumentRef, 19 error
  cases, slash mode, depth/token/capacity limits incl. hard cap, evaluation lattice,
  unknown-id detection.
- `src/audit.rs`, `src/finding.rs`: every finding kind, ordering, relaxed policy,
  buffer overflow counting.
- `tests/integration.rs`: end-to-end lock and license audits, URL-free findings.
- `tests/proptest_never_panics.rs`: arbitrary bytes, token soup, AND/OR vs reference.
- Fuzz: `cargo_lock`, `spdx_expression` (postfix well-formedness assertion).
