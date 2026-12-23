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
cargo run --example audit_station
cd fuzz && cargo +nightly fuzz run audit_settings -- -max_total_time=300
```

## Comparison with a real station

Only with a station of your own that is not in use, and with a central system for tests.

1. OCPP 1.6: ask for all keys. Which names are reported as similar or as vendor keys, and is one of them in the standard?
2. Does the station give a value for `AuthorizationKey`, and is it a placeholder?
3. Ask for `SecurityProfile` on a station without the security extension. Is it in `unknownKey`?
4. OCPP 2.x: request a full report. Are `CertificateEntries`, `LifeTime` and the mutability of `BasicAuthPassword` there?
5. OCPP 2.1: does the report have `NetworkConfiguration`, and is the instance the number of the slot?
6. Follow the order in the README for a change from profile 1 to 2. Does the station remove the weaker connection profile by itself? What does this crate report at each step?
7. Set a profile that cannot work, with the old one second in the order. Does the station come back?
8. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

22 unit tests, 42 integration tests (5 of them property tests), 1 doc test, 1 fuzz target.

- `src/name.rs`: known, similar, vendor and invalid names; no known name is taken for another one.
- `src/value.rs`: switches, integers, lists, addresses, kinds of VPN.
- `src/secret.rs`: flaws in both spellings, identities, comparison.
- `src/side.rs`, `src/slots.rs`: levels, order of slots, the weakest value counts, slots from variables, their limit.
- `src/item.rs`, `src/finding.rs`: names, messages, a full list.
- `tests/keys.rs`: rules for OCPP 1.6 and those that all versions share, names, repeated keys, limits.
- `tests/variables.rs`: rules for OCPP 2.x, connection profiles, VPN, attributes, instances, both versions together.
- `tests/typical.rs`: the usual stations and the example of the README, line by line.
- `tests/redaction.rs`: output for values cut at every length, searched for every run of eight characters of names and values.
- `tests/properties.rs`: no panic, places in range, consistent counts, a weak profile and a weak fallback are never overlooked, the identity is no password, output independent of vendor keys.
- `fuzz/fuzz_targets/audit_settings.rs`: all kinds of input together, places in range and consistent counts.

Every finding code occurs in the expected results. All of them were worked out by hand.

## Static review

Self-review by the author, agent-101, 2026-12-23: see `reports/agent-101.md` in the repository. No independent review yet.
