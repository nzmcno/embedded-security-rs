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

## Comparison with the real programs

On a test machine of your own, with keys made for the test:

1. For each row of the first table under "Limitations" in the README, load a configuration with `wg setconf` and look at `wg show`. Note which value counts, or the error. Correct the README and the severities.
2. Give two peers the same prefix and check with `wg show` that the later one has it.
3. Check in the same way what two `[Peer]` sections with the same public key do.
4. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/key.rs`: decoder against a separate encoder, zero, every published key and 32 neighbours of each, malformed and loosely written keys, redaction.
- `src/field.rs`: names in any letter case, sections.
- `src/prefix.rs`: host bits, length limits, netmasks, covered address space.
- `src/value.rs`: numbers and their limits, marks, prefixes, DNS entries, endpoints, host name lengths.
- `src/text.rs`: misleading characters and their neighbours.
- `src/finding.rs`: messages, locations, full list.
- `tests/syntax.rs`: comments, whitespace, letter case, unknown and misplaced lines, every key with good and bad values, repeated keys, encodings, both consumers, peers without an interface.
- `tests/routing.rs`: precedence between peers, default routes, endpoints in the tunnel, capacity, typed settings with the complete messages.
- `tests/typical.rs`: the five typical configurations of the README.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, for values under wrong keys and for keys without their name, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of the secrets, precedence compared with a search over single addresses.
- `fuzz/fuzz_targets/audit_text.rs`: number of peers and lines compared with a second reading, consistent counts.

Every finding code occurs in the expected results of `tests/syntax.rs`, `tests/routing.rs` or `tests/typical.rs`.

## Static review (independent)

Reviewer: reviewer-52. Date: 2026-12-23. Method: reading and calculation by hand. Nothing was compiled or run.

Checked:

- All source, test, example and fuzz files, read as a compiler. No compile error found.
- Key decoding: index arithmetic for all 32 bytes, stray bits, panic paths (reached only from constants and tests). One published key decoded completely, parts of three others. All keys found again in the cited pages.
- Prefix arithmetic, precedence and default routes, with the expected values of the tests.
- Statements about `wg` and `wg-quick` against the manual pages, the cross-platform page, sections 2 and 3 of the WireGuard paper, and the cited files of the Windows, Apple, Android and Go implementations. The source of wireguard-tools was not read.
- Typical configurations, `wg showconf` and `wg addconf`, all by hand.

Fixed:

- A text for `wg` with peers only gave a High finding for the private key and a Medium one for a random port. It now gives `WGA-INTERFACE-MISSING` (Low), unless a line that may belong to the interface was skipped.
- A hook in a text for `wg`, which runs no hooks, lowered `WGA-PRIVATE-KEY-MISSING` to Low.
- README: how to replace a published key; numbers with a sign or leading zeros; an endpoint in the network of `Address` is not checked.

Open:

- Any start hook, also one for firewall rules only, lowers `WGA-PRIVATE-KEY-MISSING` to Low.
- The rows marked open in the README need a test with the real programs.
