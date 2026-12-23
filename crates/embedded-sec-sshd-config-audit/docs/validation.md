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

## Comparison with sshd

On a test machine of your own, without connecting it to a network. `sshd -t -f <file>` and `sshd -T -f <file>` start no server.

1. For each line in `tests/syntax.rs` that is said to make sshd refuse, run `sshd -t`. It must fail. For `SSHD-LINE-IGNORED` it must succeed.
2. For the texts in `tests/matching.rs`, compare `sshd -T -C user=guest,host=client.example,addr=192.0.2.7` with the values that the findings assume.
3. Repeat with OpenSSH 8.6 or older for keyboard-interactive, and with 7.0 for root and `prohibit-password`.
4. Audit the complete output of `sshd -T` of a current version. There must be no `SSHD-KEYWORD-UNKNOWN`, `SSHD-ALGORITHM-UNKNOWN` or `SSHD-NOT-PRINTED`.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/keyword.rs`: names unique and complete, versions.
- `src/text.rs`: keywords, arguments, quotation marks, comments, lists, misleading characters and their neighbours.
- `src/value.rs`: letter case, numbers of arguments, numbers, times, ports, addresses, methods, comparison of values.
- `src/algorithm.rs`: patterns, ratings, forms that sshd refuses, defaults on both sides of each change.
- `src/settings.rs`: keyboard-interactive by version and in a block, layers.
- `src/report.rs`: conditions of `Match`, names in lists, shared key files.
- `src/finding.rs`: messages, full list.
- `tests/syntax.rs`: encodings, lines, versions, empty input, output of `sshd -T`, repeated keywords, `Include`.
- `tests/access.rs`: passwords, keyboard-interactive, root, other logins, lockout, lists of users, key files.
- `tests/server.rs`: forwarding, limits, log, addresses, algorithms, defaults with weak algorithms.
- `tests/matching.rs`: `Match` blocks, `Match all`, mistakes.
- `tests/typical.rs`: the five typical configurations of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for values under wrong keywords, searched for every run of eight characters of the values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names, root with a password is always High.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers in range, consistent counts for four versions and both inputs.

Every finding code occurs in the expected results.

## Static review (independent)

Reviewer: reviewer-64. Date: 2026-12-23. By reading only; nothing was compiled or run.

Checked: all source, test, example and fuzz files for compile errors and MSRV 1.81; the names, places and values of all keywords, the splitting of lines and arguments, `Match`, `AuthenticationMethods`, defaults and algorithm names against OpenSSH portable V_10_6_P2; statements about versions against files of selected releases from 6.0 to 10.6 and the release notes of 7.0, 7.1, 7.4, 10.0 and 10.4; ratings against `embedded-sec-ssh-policy`; severities; redaction; the README advice.

Fixed, with tests unless stated otherwise:

- Missed root logins: in 7.0 `prohibit-password` had no effect on passwords; up to 6.9 `without-password` allowed an empty password.
- Keyboard-interactive up to 8.6: `ChallengeResponseAuthentication no` is enough to switch it off, and so is `KbdInteractiveAuthentication no` in a `Match` block. Both gave false findings.
- `DisableForwarding` up to 9.9 did not stop agent forwarding.
- A NUL byte joins two lines. The second one was judged as if it counted.
- A value in a block after `Match all` was taken as valid although it is ignored.
- Not reported although sshd refuses to start: commands without an absolute path, three key exchange names that OpenSSH never had, a cipher or MAC list that starts with a comma, certificates in `CASignatureAlgorithms`, and keywords in releases before their introduction (`AuthenticationMethods` and `AuthorizedKeysCommand` in 6.1, `AuthorizedPrincipalsCommand` in 6.8, `CASignatureAlgorithms` in 7.7 and 7.8; one of these has a test).
- README: conditions of `SSHD-ROOT-LOGIN`. `docs/design.md`: difference in severity to `ssh-policy`.

Open:

- `prohibit-password` without a stated version could be 7.0. No finding; named in the README.
- `Match all` with one of the names for keyboard-interactive and a later block with the other: the block wins here, while in sshd from 8.7 on the first counts.
- Not reported: a command without its user keyword, an invalid address in `AllowUsers` or `DenyUsers`, `RefuseConnection yes`, values that a release did not have yet, `Match user=#x`.
- `Protocol 2 1` gives `SSHD-ARGUMENT-EXTRA`, although versions that ignore the keyword accept it. `UsePAM yes` counts as on, although a build without PAM ignores it. `gssapi-keyex` of some distributions gives `SSHD-VALUE-INVALID`.
- `ListenAddress` with a slash before the port and `LoginGraceTime` with decimals are only `SSHD-VALUE-UNCLEAR`; `0.5` means no limit.
- Nothing was compared with a running sshd.
