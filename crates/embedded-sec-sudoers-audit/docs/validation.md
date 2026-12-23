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

## Comparison with the real programs

On a test machine of your own, with sudo 1.9.17p2 and an older version, sudo-rs 0.2.16 and OpenDoas 6.8.2. Do not install the texts as rules; the tools can check a file by its name.

1. Run `visudo -c -f <file>` with the texts of `tests/files.rs`. Compare what is accepted and which line is named.
2. Run `cvtsudoers -f json <file>` with the texts of `tests/rules.rs`. Compare tags, run-as users and aliases for each command.
3. Above all: `CWD=` behind a tag, arguments with `=`, `\` at the end of a line inside arguments, `list`, an alias that is defined twice, `#include` with blanks in front.
4. Check `tests/defaults.rs` with `visudo -c -s -f <file>`: unknown options, wrong values, `+=` and `=`.
5. The same with the `visudo` of sudo-rs for the texts that give `SDO-NOT-SUPPORTED`, and for those that do not.
6. Run `doas -C <file>` with the texts of `tests/doas.rs`, with and without a command.
7. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: words, joined lines, arguments, labels, settings, starts of lines, characters, copies.
- `src/alias.rs`: negation, loops, depth, budget, capacity. `src/command.rs`: kinds, errors, later rules.
- `src/path.rs`: wildcards, directories. `src/programs.rs`: order of the table, rights, names and directories, fixed arguments, `sudoedit`, long arguments. `src/variables.rs`, `src/settings.rs`: order, classes, forms, minutes.
- `src/judge.rs`: severities, subjects. `src/secret.rs`: guesses. `src/include.rs`: order, depth, number of texts. `src/defaults.rs`: which setting counts.
- `src/doas.rs`: words, grammar. `src/policy.rs`: versions, `Debug` without names. `src/finding.rs`: messages, codes, full list.
- `tests/rules.rs`: everything, administrators, commands, wildcards, tags, environment, later commands that are worse, refusals, hosts, run-as users, versions, sudo-rs, secrets.
- `tests/defaults.rs`: each judged option, replaced settings, settings for some, effect on rules.
- `tests/files.rs`: characters, syntax, includes, directories, order, aliases, places, limits.
- `tests/doas.rs`: rights, commands, refusals, environment, errors, the last line feed.
- `tests/typical.rs`: the example, common mistakes, a small `doas.conf`, more findings than room.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts and places, output independent of names, full rights without a password are always reported.
- `fuzz/fuzz_targets/audit.rs`: places and counts.

42 unit tests, 48 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.

## Static review (independent)

Date: 2026-12-23, reviewer-89. Method: reading and tracing by hand. **Nothing was compiled or run.** Sources read: sudo 1.9.17p2 (`toke.l`, `gram.y`, `toke_util.c`, `match.c`, `match_command.c`, `lookup.c`, `alias.c`, `defaults.c`, `env.c`, `sudoers(5)`, in parts), `NEWS` and the option table of `main`, the advisories, OpenDoas 6.8.2.

No compile error was found. Fixed:

- **Too mild:** `systemctl status`, `crontab -e`, `git log` and similar, `tee` to a file that decides about rights, `dpkg` and others with a file from `/tmp`, `sh -c vi`, `chroot` without a program were Low. `systemctl ""` and a few others gave nothing.
- **Too mild:** `vim.tiny`, `python3*`, `nc.openbsd` and 194 programs that were missing in the table were unknown (Low). `sync2` and `/opt/own/reboot` gave nothing.
- **Too mild:** only the first command of a list decided the severity of an open environment, a chosen root directory and `(ALL, !root)`. `SETENV: a, NOPASSWD: b` was Medium instead of High.
- **Too mild:** `(%root)`, `(%#0)`, `(#00)` as run-as user were not root.
- **Too mild:** a broken `Defaults` line, which sudo drops, could take back an earlier `!authenticate`.
- **Too mild:** any `CHROOT` with sudo 1.9.8 to 1.9.13p1 (CVE-2023-27320) was Low.
- **No finding:** a last rule of `doas.conf` without a line feed, with which doas refuses everything; directories with `%h` together with `with_all_files`.
- **Too severe:** a later rule for root, or with `()`, took a refusal back. `find` named a place such as `/tmp` as its program.
- doas: `no\pass` is a keyword. `/var/run/media` and `/var/run/shm` were in the README and not in the table. More files with secrets or rights, and 28 more variables.

Open:

- Fixed arguments are judged roughly. `cp`, `sed`, `tar`, `rsync`, `docker` and others with fixed arguments are Low, also without a password.
- A regular expression that fits every program is one step below full rights.
- A checksum makes a program in a writable place Low, although the manual warns if the user can write the program itself.
- Before 1.9.3, or if a definition stands in a broken line, sudo may see other aliases than this crate. The line has a High finding.
- Variants of names are guessed: `vim.anything` counts as `vim`.
- Nothing was compared with the running programs. The steps are above.

Estimate, not a compilation result: about 85 % that all targets compile without a change.
