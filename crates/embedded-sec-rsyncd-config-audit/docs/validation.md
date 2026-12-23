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

On a test machine of your own without a connection to other networks, with rsync 3.5.2 and one older version. The manual pages do not answer the first six points; the crate assumes the weaker answer or reports them.

1. An unknown name, a wrong value for yes or no, an empty value, and a line without `=`: does the daemon start, warn, or go on, and with which value?
2. The same setting twice in a module; the same module twice, also with another letter case.
3. A line that begins with `;`. A comment that ends in `\`. A blank behind a `\`. Lines that end in CR LF. A byte order mark.
4. Letter case and blanks in names, for example `Read  Only` and `hostsallow`.
5. `port` or `proxy protocol` inside of a module. `[Global]`. `[global]` before 3.1.3.
6. `:RW` and unknown words behind a user. `hosts allow = 192.168.1.`, `192.168.1.*`, `0/0` and `::ffff:0:0/96` with an IPv4 client. `hosts deny = *.*` with a client whose name has no dot.
7. A default before, between and behind modules.
8. Both lists of hosts with an address that is in neither. `hosts deny = 0.0.0.0/0` with a client that uses IPv6.
9. `refuse options` with `delete`, `delete-*`, `!delete*` and `*`, each with `--delete` and `--delete-after` on a test folder.
10. The steps of the README part "Before you change this", each with an old and a new client.
11. Type sizes and stack use on `xtensa-esp32s3-none-elf`; time for the worst case of the README. Update the estimates.

## Authored tests

- `src/text.rs`: joined lines, line numbers, words, lists, variables, variables of rsync, patterns, hidden characters.
- `src/settings.rs`: every judged name is known once, spellings, versions, values, defaults.
- `src/reader.rs`: place of defaults, repeated settings, forms of values.
- `src/hosts.rs`: everybody, ranges, unclear entries, names, both lists, listening address.
- `src/users.rs`: rules, order, groups, patterns, names that old versions split. `src/place.rs`: places, folders, split paths. `src/options.rs`: refused options, rights of new files. `src/commands.rs`: places of commands.
- `src/secrets.rs`: ratings, lines, users. `src/policy.rs`: fixes by version, names. `src/finding.rs`: messages, unique codes, full list. `src/lib.rs`: long texts.
- `tests/modules.rs`: access, paths, hosts, users, chroot, links, options, commands.
- `tests/login.rs`: rules, places and texts of secrets files, digests.
- `tests/text.rs`: lines, headers, names, repeated and late settings, versions, limits.
- `tests/daemon.rs`: public mirror, a simple backup box, the example of the README, versions, proxy, encryption, things that are reported once, every kind.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the private values.
- `tests/properties.rs`: no panic for arbitrary bytes, consistent counts, unknown version never better, names do not matter, open writing never silent.
- `fuzz/fuzz_targets/audit.rs`: lines and counts.

44 unit tests, 49 integration tests (5 of them property tests), 1 doc test, 1 fuzz target. Each of the 64 finding codes occurs in the expected results. All expected results were worked out by hand.

## Static review (independent)

2026-12-23, reviewer-96. By reading only: nothing was compiled or run. The whole crate was read and compared with the manual pages of 3.0.0 to 3.5.2, the release notes, the security page and the advisories. The source code of rsync was not opened.

No compile error was found. Corrected, with tests:

- `hosts deny = *.*` counted as everybody, so a module could be called switched off or limited although names without a dot get in.
- `0/0`, unreadable masks, patterns such as `nas*` and IPv6 ranges with all IPv4 addresses counted as a narrow list of allowed hosts.
- A loopback address counted as a limit although a proxy or tunnel on the machine passes others on. An unclear entry next to it was ignored.
- `auth users` with a comma at the start and blanks in names means something else in versions without the fix for CVE-2026-70463. New code `RSY-USER-RULE-SPLIT`.
- `auth digest` with SHA-2 hid the finding for an unknown version. A setting of the whole daemon that stands twice in two parts was not reported. A secrets file or command below a module path with a variable was not noticed. Invisible marks for the direction of text (U+2066 to U+2069) were not seen.
- False alarms: names next to `*` in `hosts deny`; variables in commands that clients do not influence.
- README: what the update of rsync, `refuse options = delete` and `auth digest` can break; the amount of work in the worst case.

Open:

- `:deny` or `:ro` behind the same name or a pattern other than `*` is not noticed.
- The release notes of 3.2.8 do not name the six fixes of 3.4.0 (CVE-2024-12084 to -12088 and -12747). They say that 3.2.8 replaces the patched snapshots of 3.2.7; the crate takes this as fixed.
- The worst case of a few billion steps was estimated, not lowered.
- `RSY-SECRET-UNUSED` and `RSY-USER-WITHOUT-SECRET` read user rules only in the way of the fixed versions.
- The points under "Comparison with the real program".

## Hardware validation plan

None. The crate uses no hardware. A build and a measurement of stack and time on an ESP32-S3 are enough.
