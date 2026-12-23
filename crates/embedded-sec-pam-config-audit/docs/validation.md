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
4. Check the modules that `docs/design.md` classes from general knowledge or by summaries.
5. Audit the files of current distributions and look at every High finding.
6. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: rules, continued rules, their size, brackets, words, numbers, writable places, encodings, paths.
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
- `tests/files.rs`: includes, cycles, included texts alone, directories, two texts with one name, `other`, `pam.conf`.
- `tests/typical.rs`: sets of files as in Debian, Fedora and Arch, `auth` stacks as in Yocto and Alpine, both examples of the manual of `pam_faillock`, `su`, `pam_permit` everywhere.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, places and severities, an open first line is always found, checks with a refusal at the end are never open.
- `fuzz/fuzz_targets/audit.rs`: places, counts, severities.

43 unit tests, 63 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.

## Static review (independent)

Reviewer: reviewer-88. Date: 2026-12-23. By reading only; nothing was compiled or run.

Checked:

- all files of the package for compile errors, panics and types;
- `docs/design.md`, "Why no way is missed", against `run`, `flow`, `wins` and `ways`, with jumps, `reset`, `done` and `die` in, over and between substacks;
- the reading of texts and the result of a stack against Linux-PAM 1.7.4, 1.5.3 and 1.3.1;
- the table of modules against the source or the manual pages; modules of other projects against documentation or summaries of it;
- options, severities, the README with its steps for changes, the expected results of the tests, the memory estimate.

Fixed:

- `account required pam_securetty.so` counted as a line that always fails. An open stack behind it was called closed.
- An included text that is open alone, but not where it is included, gave no finding. New code `PAM-INCLUDED-OPEN`.
- `pam.conf` was not judged if a text outside of `pam.d` was given with it.
- Long lines before 1.6.0: the end is read as a rule, also the end of a comment. The crate said that the service is refused, and did not look at comments. `PAM-LINE-LONG` and `PAM-LINE-JOINED` are High now.
- Two texts of the same name in the same kind of directory: Medium instead of Info.
- `pam_wheel trust` in services that run as root for everybody: High instead of Medium.
- Services of login screens gave a High although distributions install them so. Medium now.
- `pam_issue` can say yes. `pam_pkcs11`, `pam_krb5` in `account` and `ignore_root` can be silent. `pam_userdb` is never silent.
- Numbers with a sign, times above seven days, `fail_interval=never`, `never` and `root_unlock_time` of `pam_tally2`.

Open:

- `pam_ck_connector` and `pam_passwdqc` are classed from general knowledge, and for some modules nothing was found about `account` (`docs/design.md`).
- `krb5.conf` can make `pam_krb5` silent. That is not seen.
- Services of the lists for `Caller` were not compared with a distribution. A service that is not in them gets Medium for `pam_rootok`.
- The files of distributions were followed from memory and from summaries, not from their packages.
- A module path without a name before `.so` makes Linux-PAM refuse the whole service. The crate reports the line, not the refusal.
- An include that names a directory reads as empty in Linux-PAM. The crate treats it as a missing file.
- Stack use is an estimate.
