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

On a test machine of your own without a connection to other networks:

1. Samba: run `testparm -s` with the texts of `tests/syntax.rs` and `tests/shares.rs`. Note which value counts for repeated settings, for `read only` next to `writable`, for a section that appears twice, for `[globals]`, for an empty value in a share, for values with quotes or with a comment behind them, for values that are not documented, and for a default in `[global]` behind a share.
2. ksmbd: the same with the messages of its tools at the highest log level. Above all: letter case and blanks in names, a backslash at the end of a line, `[globals]`, `[ global ]`, settings before the first section, `read only` in `[global]` next to `writable` in a share.
3. `guest ok = yes` without `map to guest`, and `guest only = yes` alone, in Samba: connect without a name and with an unknown name. The same with `invalid users = nobody` and with `valid users`. In ksmbd: `guest ok = yes` with `valid users`.
4. `hosts deny = 0.0.0.0/0` with a client that uses IPv6. `hosts allow` in a share next to one in `[global]`, with a client that is in one of the two.
5. `interfaces` with and without `bind interfaces only`, from both sides.
6. Go through the steps and the two setups of the README, with an old and a new client.
7. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: lines, continuations, names, lists, numbers, networks, paths, encodings.
- `src/settings.rs`: sorted and disjoint tables, every name is found, spellings, names that ksmbd lacks.
- `src/values.rs`: yes and no, protocols, transports, values of each program.
- `src/reader.rs`: which value counts, synonyms, defaults behind a share, sections, places, limit of shares.
- `src/policy.rs`: wildcards, reach of interfaces and addresses, versions, `Debug` without names.
- `src/finding.rs`: messages, codes, full list. `src/hosts.rs`: both lists. `src/commands.rs`: fixed versions, places, substitutions. `src/server.rs`: names of root, LDAP servers. `src/shares.rs`: directories, substitutions and guests in lists of users.
- `tests/server.rs`: protocols, defaults by version, logins, signing, encryption, roles, password files, user shares.
- `tests/exposure.rs`: interfaces, firewall, hosts, ports, NetBIOS.
- `tests/shares.rs`: guests, inheritance from `[global]`, homes, users, paths, links, masks.
- `tests/syntax.rs`: names, lines, repetition, sections, included files, limits.
- `tests/commands.rs`: commands, rights, substitutions, the two advisories.
- `tests/ksmbd.rs`: what ksmbd reads in another way.
- `tests/typical.rs`: the example and the two setups of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, spelling of a name, unknown version never better than a known one.
- `fuzz/fuzz_targets/audit.rs`: lines, NUL bytes and counts.

46 unit tests, 49 integration tests (5 of them property tests), no doc test (the example in `src/lib.rs` is `ignore`), 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.

## Static review (independent)

Reviewer: reviewer-78, who did not write the package. Date: 2026-12-23. By reading only. Nothing was compiled or run, and no server was tried.

**Checked:** names, scope, synonyms and defaults of the tables against the parameter lists of Samba 4.25, 4.10 and 4.6; versions in the release notes; the assumptions of the author against the source code of Samba and ksmbd-tools; guests, hosts, interfaces, commands and the two advisories; expected test results, by hand; the two setups of the README; limits and arithmetic; provenance; compile errors.

**Fixed:**

1. Samba: `guest ok` without `map to guest` was too mild (Low, or Medium if writable). A client without a name gets in. Now the severity is the same as with mapping.
2. Samba: `guest only` without `guest ok` was reported as without effect. It opens the share.
3. Samba: `invalid users` with the guest account made a finding about guests milder. Removed.
4. ksmbd: `valid users` and `invalid users` made findings about guests milder. ksmbd does not look at them for guests.
5. Samba: a default in `[global]` behind a share was judged as if it counts for it. New `SMB-GLOBAL-LATE`.
6. ksmbd: `read only` in `[global]` counts before `writable` in a share. The crate had it the other way round.
7. Lists did not end at `;`, so `192.168.1.;ALL` was a host name. `FAIL` and wildcards in `hosts allow` cover everybody and were host names.
8. A list of hosts in a share next to a global one was called without effect. A client has to pass both. `SMB-HOSTS-TWICE` replaces `SMB-HOSTS-IGNORED`.
9. Names of shares were compared without blanks, so two shares could be judged as one. ksmbd: settings with other blanks were judged, although ksmbd ignores them; another letter case was reported, although it does not matter.
10. A backslash with blanks behind it did not join the next line in Samba. Values in quotes counted as yes or no.
11. `[globals]` in Samba is `[global]`, not unclear. `%S` outside `[homes]` is the name of the share, not every user.
12. `default` and `CORE+` as protocols, `dc` as a role.

**Open:**

1. `allow insecure wide links` is stated for ksmbd-tools 3.5.7 by the release notes, but the source code of the tag 3.5.7 does not have it. The crate judges it as working from 3.5.7 on.
2. ksmbd-tools before 3.5.0 used `hosts allow`, `hosts deny` and `admin users`. The crate says for every version that they do nothing. `admin users` is not judged there.
3. `on`, `off` and fixed words without blanks work in Samba and are reported as unclear.
4. A wrong value can stop Samba from reading the rest, and a wrong line makes ksmbd refuse the file. Both are only described in the README.
5. `[ global ]` in ksmbd is a share. The crate reports it (High), but judges its settings as global ones.
6. `winbindd privileged socket directory` of Samba 4.6 is in no table, so it is unknown.
7. Which user a client without a name is in lists of Samba was only read, not tried.
