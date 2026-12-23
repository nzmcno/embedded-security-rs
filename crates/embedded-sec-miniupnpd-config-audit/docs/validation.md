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

On a test machine of your own without a connection to other networks:

1. Start miniupnpd in the foreground with the texts of `tests/lines.rs`, `tests/rules.rs` and `tests/settings.rs`. Note whether it starts and what it says. Do this with a version before 2.2.3, with 2.3.3, 2.3.4 and a new one.
2. Compare the rules that the program prints with those that the crate reads, above all masks with holes, numbers with leading zeros, comments behind a rule, and texts.
3. A line of 1023 and of 1024 bytes, a zero byte, a last line without a line break.
4. The recommended setup of the README, with the programs that need ports.
5. `listening_ip` with a name, with an address, and twice: on which interfaces the web port is open.
6. Measure type sizes, stack use and time on `xtensa-esp32s3-none-elf` and update the README estimates. For the time, use the rules of the test `too_complex_rules`.

## Authored tests

- `src/text.rs`: pieces, zero bytes, long lines, characters, numbers. `src/net.rs`: addresses, masks, both also in the loose form, sets, ranges.
- `src/rules.rs`: accepted and refused rules, the three ways of reading, texts in old versions, spelling, port 0, full set. `src/compare.rs`: halves, gaps, texts, sizes of parts, limit.
- `src/names.rs`: every name, versions, firewalls. `src/lines.rs`: kinds of lines, values. `src/setup.rs`: versions, networks, `Debug` without addresses.
- `src/service.rs`: search by name, `listening_ip`, devices, temporary paths, UUIDs, addresses with a login. `src/finding.rs`: messages, codes, full list.
- `tests/rules.rs`: no rules, open end, everything, order, texts, spelling, `0/0`, rules in old versions, home networks, both limits.
- `tests/settings.rs`: protocols, `secure_mode` by version, versions, IPv6, interfaces, outer address, leases, paths, identity.
- `tests/lines.rs`: names, values, firewalls, characters, long lines, line ends.
- `tests/typical.rs`: the recommended setup, three made-up routers, the example.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, rules against single requests, output independent of names, unknown version never better than a known one.
- `fuzz/fuzz_targets/audit.rs`: lines, zero bytes and counts.

40 unit tests, 37 integration tests (5 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the tests. All expected results were worked out by hand.

## Static review (independent)

reviewer-94, 2026-12-23. By reading and tracing by hand; nothing was compiled or run. The crate was compared with the source of miniupnpd 2.3.14 and of 22 older tags, the change log and the NVD.

Fixed:

- An address without dots was unreadable, but `0/0` is everything in all versions. `allow 0-65535 0/0 0-65535` gave only a Medium finding about the spelling, and `deny 0-65535 0/0 0-65535` a wrong open end.
- Rules are now read as the stated version reads them. Up to 2.3.9, `192.168.1.0/ ` is `/0`, addresses may be short, and a text behind a rule is ignored. Without a version, an `allow` that only old versions accept counts.
- `listening_ip` with a `/` and no number is an empty mask: High instead of an unreadable value.
- `secure_mode` off, or perhaps off, is High instead of Medium. The README defines High in this way.
- An `allow` for addresses that are not at home is Medium if programs can ask for other devices.
- The limit for known weaknesses in UPnP is 2.3.11 instead of 2.3.10.
- Negative lifetimes count as huge ones, as in the program.
- Messages, README and specification: builds with IPv6 refuse an address in `listening_ip`. 58 finding codes, not 59.

Open:

- Whether the parsing of PCP options before 2.3.11 is a weakness is not clear from the change log. It is not reported.
- The correction of 2.3.12 for deleting ranges of ports in secure mode concerns some builds only. It is named in the README, not reported.
- `port` and `http_port` are two names for one setting. Different values in both are not reported.
- A rule with a text stops a service that was built without regular expressions. The message does not say so.
- With more than 64 home networks, `UPD-ALLOW-WIDE` can come without reason.

Not checked: the directories for the firewalls, behaviour of the running program, sizes and stack use on a device, the searches for other crates.
