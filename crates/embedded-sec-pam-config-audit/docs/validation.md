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

In a virtual machine of your own without a connection to other networks and with a snapshot, with Linux-PAM 1.7.4 and an older version such as 1.5.3:

1. Install the stacks of `tests/stacks.rs` as a service of their own and ask them with a test program such as `pamtester`, with the right and with a wrong password of a synthetic account. Above all: `preauth` before a check that is only `sufficient`; `include` against `substack`; a jump over a substack and beyond the end; `reset` in a substack.
2. Do the same for `tests/attempts.rs`: fail more often than `deny`, then use the right password.
3. Read the texts of `tests/syntax.rs`: brackets without an end, a backslash at the end of the text, a blank line after a backslash, a carriage return, 1023 and 1024 bytes.
4. Check the modules that `docs/design.md` classes from general knowledge.
5. Audit the files of current distributions and look at every High finding.
6. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: rules, continued rules, brackets, words, numbers, writable places, encodings, paths.
- `src/control.rs`: control words, lists, unreadable lists, numbers of the results.
- `src/modules.rs`: table, names and paths, results, removed modules.
- `src/files.rs`: directories, which text counts, budget, limits, sets.
- `src/stack.rs`: includes, missing texts, cycles, open ends, limit of entries.
- `src/judge.rs`: control words, jumps, substacks, `reset`, unknown modules, lines that were not given.
- `src/options.rs`: secrets. `src/services.rs`: names of services. `src/policy.rs`: versions, `Debug`. `src/finding.rs`: messages, codes, shared lines, full list.
- `tests/stacks.rs`: open stacks, conditions, errors, unknown modules, refusals, `account`, include against substack.
- `tests/attempts.rs`: place and values of a limit.
- `tests/options.rs`: options, hash schemes, programs, secrets, versions, names and places of modules.
- `tests/syntax.rs`: wrong words, old versions, characters, limits.
- `tests/files.rs`: includes, cycles, directories, `other`, `pam.conf`.
- `tests/typical.rs`: sets of files as in Debian, Fedora and Arch, both examples of the manual of `pam_faillock`, `su`, `pam_permit` everywhere.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, places and severities, an open first line is always found, checks with a refusal at the end are never open.
- `fuzz/fuzz_targets/audit.rs`: places, counts, severities.

42 unit tests, 59 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.
