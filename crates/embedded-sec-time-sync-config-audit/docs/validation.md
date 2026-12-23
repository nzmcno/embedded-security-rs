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

`rustfmt` was not run either. Expect differences in line breaks.

## Comparison with the real programs

On a test machine of your own without a connection to other networks:

1. chrony: let `chronyd -p -f <file>` print the texts of `tests/chrony.rs`. Note which ones are refused: comments after a value, option words in capital letters, quotes, a byte order mark.
2. chrony: start with `allow 0/1` and `deny`, in both orders, and ask from another machine.
3. ntpd and NTPsec: repeat `restrict default`, `tos minsane` and `tinker panic` with different values. Note which value counts. Then correct the table in the README.
4. ntpd and NTPsec: start with the restrictions of `tests/ntp.rs`. Ask for time and with `ntpq` from another machine, over IPv4 and IPv6, from port 123 and from another port. Above all: `ignore` with `ntpport`, `notrust` with servers without a key, and `restrict source`. In NTPsec, note whether `restrict default ignore` really stops the answers of its own servers.
5. NTPsec: check whether `noquery limited` is built in for the version in use.
6. timesyncd: compare `systemd-analyze cat-config systemd/timesyncd.conf` and `timedatectl show-timesync` with the findings for continued lines and empty lists.
7. BusyBox: set the clock of a test device wrong by some years. Note whether `ntpd` corrects it at the start, and later.
8. Go through the steps of the README on a device without a battery-backed clock.
9. chrony: use `initstepslew` with a server whose time is far off, together with `maxchange`. Note whether the clock is corrected.
10. Key files: give each program the type names of `src/keys.rs` and note which ones it refuses.
11. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: words, numbers, networks, masks, paths, encodings.
- `src/tables.rs`: order of the tables, names, versions, repeated settings, places.
- `src/reader.rs`: comments, places of lines.
- `src/policy.rs`: versions, severities.
- `src/sources.rs`: mixtures of sources, attached clocks.
- `src/chrony.rs`: access rules. `src/ntp.rs`: key ranges, targets of `restrict`.
- `src/timesyncd.rs`: time spans, names of servers. `src/keys.rs`: types, lengths.
- `src/finding.rs`: messages, codes, full list.
- `tests/syntax.rs`: characters, names, secrets in the text, versions, repeated settings, full list.
- `tests/chrony.rs`: authentication, number of sources, certificates, steps, time service, monitoring, files.
- `tests/ntp.rs`: sources, keys, clocks, restrictions, blocked sources, mode 7, steps, NTPsec and its NTS.
- `tests/others.rs`: timesyncd, BusyBox, key files.
- `tests/typical.rs`: the example, the advice of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of names.
- `fuzz/fuzz_targets/audit.rs`: places, NUL bytes and counts.

26 unit tests, 46 integration tests (4 of them property tests), 1 example in the documentation of the crate. Every finding code occurs in the expected results. All expected results were worked out by hand.

## Static review

By the author: `reports/agent-81.md` in the repository.

## Static review (independent)

By reviewer-82, 2026-12-23. Reading and tracing by hand; nothing was compiled or run. Details with places in the files: `reports/reviewer-82.md`.

Checked: every name and first version in the tables against the manual pages of each version; the rules for `allow`, `authselectmode`, `restrict`, certificates and steps; timesyncd and BusyBox; key types; severities; every sentence of the advice in the README; expected results of all tests; output without text of the input; wording against the manuals.

Fixed:

- Dangers without a finding: `maxchange` and `tinker panic` with values that limit nothing; `initstepslew`, which takes time without authentication; `restrict source` with `ignore`, `noserve` or `notrust`; `notrust` with servers without a key; `ignore ntpport`; one closed address family; `restrict source` without `noquery`; an empty certificate set through `certset`; a pulse signal counted as a clock; misspelled options of `refclock`; an AES key of the wrong length; type names of another program.
- Findings that were wrong: `log`, `automax`, `logconfig`, `pollskewlist`, `revoke` without a value; `pidfile` in NTPsec; `logconfig=`; `require trust` with `authselectmode ignore`; `ntstrustedcerts` for a set that no source uses; `noselect` for an attached clock; the unit μs.
- Advice: starting without a battery, `maxchange` with a negative third number, `notrust` and the contents of `restrict source`.

Open: the points "Could not be confirmed" in the specification except number 8, and the limitations in the README.
