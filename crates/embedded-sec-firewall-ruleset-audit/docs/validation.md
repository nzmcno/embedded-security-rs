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
cargo run --example audit_ruleset
cd fuzz && cargo +nightly fuzz run audit_text -- -max_total_time=300
```

## Comparison with a real system

On a virtual machine of your own, without a connection that others need:

1. Save rulesets with `iptables-save` of the legacy and the nft variant, with and without `-c`. The crate must read every line. Note the wording of the header and of hints about other tables.
2. Load the rulesets of `src/walk.rs` in a network namespace and send test connections from a second namespace. Compare with the expected results, above all for `-g` from a built-in chain.
3. Check the assumptions in the README table: targets after which evaluation goes on, and the state of neighbour discovery.
4. Take the rules that ufw, firewalld (iptables backend) and Docker write today, and look for findings that are wrong or useless.
5. Measure type sizes, stack use and the work for a ruleset of a few hundred rules, and update the README estimates.

## Authored tests

- `src/condition.rs`: negation; covering compared with a search over all values.
- `src/net.rs`, `src/ports.rs`, `src/text.rs`: addresses and masks, interface patterns, port lists, quotes, and what is refused.
- `src/rule.rs`: understood and unclear rules, covering, translated ports, ICMPv6 names.
- `src/model.rs`: counters, policies, order of rules, reached chains.
- `src/packet.rs`: sample addresses, every kind of condition as certain, impossible or unknown.
- `src/walk.rs`: order, `RETURN`, `-g`, unknown conditions, parts of the address space, circles, limits, cut chains.
- `src/structure.rs`: source ports. `src/finding.rs`, `src/settings.rs`: messages, full list, redaction.
- `tests/exposure.rs`: policies, rules that accept everything in different spellings, interfaces, ports, ranges, unknown conditions, forwarding.
- `tests/ipv6.rs`: missing and forgotten IPv6, comparison with IPv4, neighbour discovery, Packet Too Big, swapped texts.
- `tests/syntax.rs`: empty and cut texts, hints, other and repeated tables, unreadable lines, white space, capacities, unreached rules, unused chains, counters.
- `tests/typical.rs`: rulesets in the style of ufw and Docker, port forwards.
- `tests/redaction.rs`: output for complete, cut and damaged texts, searched for names, addresses and comments.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, and the verdicts compared with a simple model that follows single packets and tries every combination of unknown conditions.
- `fuzz/fuzz_targets/audit_text.rs`: line numbers, presence of the table, consistent counts.
