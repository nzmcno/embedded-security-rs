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
cargo run --example audit_firewall
cd fuzz && cargo +nightly fuzz run audit -- -max_total_time=300
```

## Comparison with a real router

On a test router of your own, or OpenWrt in a virtual machine, without real keys:

1. Syntax: write files with `;`, a backslash at the end of a line, a value over two lines, a repeated option, `option` and `list` for one name, a repeated section name and an empty value. Compare `uci show <file>` with the table "Syntax" in the specification.
2. Firewall: load the cases of `tests/firewall.rs` and compare with the output of `fw4 print` and its warnings. Check above all the empty policy, `proto 'all'` with a port, the order of rules with `src '*'`, an unknown value in `defaults` (no rules loaded?), `proto 'tcp,udp'`, and a zone with `!lan` only.
3. Yes and no in `wireless`: try `on`, `yes` and `enabled` for `disabled` and `isolate`.
4. Audit the files of a fresh installation of each supported release and read every finding.
5. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: quotes, escapes, comparisons, parts, numbers, addresses.
- `src/reader.rs`: statements, line numbers, unreadable lines, misleading characters.
- `src/document.rs`: merged sections, capacity, repeated and unknown options, yes and no for each kind of file.
- `src/file.rs`: consistency of the tables.
- `src/ports.rs`: IP versions, port ranges, protocols, coverage.
- `src/firewall.rs`, `src/wireless.rs`, `src/uhttpd.rs`, `src/policy.rs`, `src/finding.rs`: abbreviations, zone names, narrow ranges, encryption words, listeners, outside names, messages, full list.
- `tests/syntax.rs`, `tests/wireless.rs`, `tests/firewall.rs`, `tests/services.rs`: complete lists of findings with their lines.
- `tests/redaction.rs`: output for intact and damaged files, searched for marks in every sensitive value.
- `tests/properties.rs`: no panic on arbitrary bytes, consistent counts and lines, comments without influence, open networks always found.
- `fuzz/fuzz_targets/audit.rs`: the same for lines and empty texts.

## Static review (independent)

Reviewer: reviewer-66. Date: 2026-12-23. Method: reading and tracing by hand. **Nothing was compiled or run.**

Checked: all source files, the tests with their line numbers, README, design, specification; lifetimes and borrows at Rust 1.81; the firewall rules against `fw4.uc` and the templates at the commit in the specification; `session.c` of rpcd; `listen.c` and the listener part of `main.c` of uhttpd; the encryption names of LuCI; redaction; severities against `firewall-ruleset-audit`, `sshd-config-audit`, `account-file-audit` and `hostapd-config-audit`.

Fixed:

1. `firewall.rs`: an unknown value in the first `defaults` section was "skipped" (Medium). firewall4 ends with an error there and loads no rules. New: `OWA-FW-DEFAULTS-INVALID`, High.
2. `document.rs`: for ports, protocols and networks all repeated `option` lines counted, not the last one.
3. `firewall.rs`: `OWA-FW-RULE-NO-EFFECT` could be wrong if the earlier rule had an empty `proto`, repeated options or merged sections, or if a line was unreadable. New: `Entry::is_certain`.
4. `ports.rs`: `!tcp` was judged as open TCP and `!tcpudp` as open ports. In a redirect firewall4 ignores the `!`; now it is read like that and reported.
5. `ports.rs`: unknown protocols such as `tcp,udp` were silent. Now `OWA-VALUE-UNCLEAR`.
6. `firewall.rs`: a zone with exclusions only, such as `!lan`, was not taken for outside. A zone with `masq` that is not known to be outside is now Info.
7. `firewall.rs`: wrong limits, numbers and flags, also of options without support, and empty list elements make firewall4 skip a section. This was silent.
8. `firewall.rs`: ports `1-65535` were milder than no port. A redirect without `src_dport` was Info.
9. `firewall.rs`: `DROP` without `src` and `dest` blocks nothing that arrives. New: `OWA-FW-RULE-NO-SOURCE`, Low.
10. `rpcd.rs`: any password that starts with `$` passed as a hash; `option write '*'` was reported although rpcd reads lists only; `**` was missed.
11. `wireless.rs`: `psk2+` and `+psk2` passed without a finding.

Changed expectation: `defaults` with `forward DENY` gives `OWA-FW-DEFAULTS-INVALID` instead of a skipped section and missing defaults. Tests were added for every item.

Open: see `reports/reviewer-66.md` in the repository.
