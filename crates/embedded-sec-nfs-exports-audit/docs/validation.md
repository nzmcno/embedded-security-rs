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
cd fuzz && cargo +nightly fuzz run audit_files -- -max_total_time=300
```

## Comparison with a real server

In a virtual machine without a network to others, with test directories. Note the versions of nfs-utils and the kernel. After each change run `exportfs -ra`, keep its messages, and compare `exportfs -v` with the findings.

1. `/t 192.0.2.5 (rw)`: who gets `rw`? Expected: everybody.
2. The texts of `tests/format.rs` and `src/exports.rs`: `#` in a word and in quotes, a comment that ends with a backslash, a word cut by a continuation, blanks in brackets, a missing bracket, text behind a bracket, quotes around a client. Is the line refused, or how is it read?
3. A path without a client, and with default options only.
4. `rw,ro`, `ro,rw`, `no_root_squash,root_squash`, `no_root_squash,all_squash`: which one counts?
5. `-rw -async`: do two lists add up?
6. `-sec=sys,rw` with `(sec=sys)`, `(ro)` and `(sec=krb5p,ro)` behind the client.
7. An unknown option: is the line or the file refused?
8. `sec=none`, `sec=null`, `sec=`, `xprtsec=`, `no_acl`.
9. `anonuid=-0`, `0x0`, `4294967296`, `nobody`.
10. Clients `192.0.2.5/24`, `0.0.0.0/1`, `*.*`, `192.0.2.*`, `[2001:db8::1]`, `192.0.2/24`.
11. A network behind a larger one on the same line, and on another line for the same directory.
12. `nfs.conf`: `[ nfsd ]`, `[nfsd] # x`, `vers3=n;x`, a value with an open quote, a line that ends with a backslash; read the result with `rpc.nfsd` and `/proc/fs/nfsd/versions`.
13. `sign_fh` without a key.
14. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

42 unit tests, 46 integration tests (5 of them property tests), 1 doc test, 1 fuzz target.

- `src/exports.rs`: entries, continued lines, quotes, comments, brackets, each with the parts and the findings.
- `src/client.rs`: everybody in many spellings, other sizes, unclear clients, bits behind the length, patterns, equal and hidden clients, masks.
- `src/options.rs`: defaults, groups by flavour, contradictions, values, numbers for root, TLS, versions.
- `src/path.rs`: escapes, one form for paths, relations, purposes.
- `src/conf.rs`, `src/text.rs`, `src/input.rs`, `src/item.rs`, `src/finding.rs`: values, encodings, lengths, names, versions, `Debug`, messages, full list.
- `tests/rules.rs`: every finding about clients, rights and directories, versions, comparisons and their limits.
- `tests/format.rs`: files and how `exports` is written.
- `tests/settings.rs`: `nfs.conf`, several files, `rootdir`, signed handles.
- `tests/typical.rs`: the typical texts of the README and the texts of the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and pieces, lines in range, consistent counts, a share for everybody is never overlooked, a short length means everybody, output independent of names.
- `fuzz/fuzz_targets/audit_files.rs`: both formats, with and without a version, lines in range and consistent counts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-96, 2026-12-23: see `reports/agent-96.md` in the repository. No independent review yet.
