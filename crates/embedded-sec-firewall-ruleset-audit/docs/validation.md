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

## Static review (independent)

Reviewer: reviewer-63. Date: 2026-12-23. Method: reading and tracing by hand. **Nothing was compiled or run.**

Checked: all files of the package and the specification; lifetimes and closures in `survey.rs`, borrows in `model.rs` and `structure.rs`, `const fn` at 1.81, closure tables in the tests; the walk with nested `-j`, `-g`, `RETURN` and unknown conditions; `Rule::covers`; ICMPv6; redaction; severities; README advice. iptables(8), iptables-extensions(8) (the matches; the page was cut off before most targets), iptables-apply(8) and RFC 4890 were compared through summaries of the pages. RFC 4861 and iptables-save(8) were not opened again.

Fixed:

1. `survey.rs`: everything accepted on the inner interface hid "all of TCP from everywhere". Only Low was reported.
2. `survey.rs`: a port was compared by reach only. Everything accepted for some addresses hid SSH for all (Medium, not High), and one named interface hid another one.
3. `survey.rs`: a doubt was dropped as soon as some sample addresses got through. Now `FWA-PORT-UNCLEAR` or `FWA-CHAIN-UNCLEAR`, unless most get through anyway.
4. `survey.rs`: in FORWARD, a destination that is open was not looked for if anything else was forwarded, for example out of the inner network. A destination open for TCP only, and rules for one destination and a port of the settings, gave nothing.
5. `walk.rs`: the place of an opening could be that of a rule with an unknown condition.
6. `rule.rs`: `-jACCEPT`, `--jump=ACCEPT` and `"-j" ACCEPT` counted as a rule without effect.
7. `rule.rs`, `covers`: `--dst-type UNICAST` and `ANYCAST` counted as the same, so a rule could be called unreached wrongly.
8. `structure.rs`: `FWA-SOURCE-PORT` missed rules with a wide or negated source and rules that call a chain, and rated an opening to a port of the settings as Low.
9. `packet.rs`: `-m rt … -j ACCEPT` was silent, although the sender can add the header.
10. `forwarding.rs`: a rule in PREROUTING with an unknown or unreadable target was silent.
11. README: the advice left out neighbour discovery. A device managed over IPv6 could be lost, also after a successful `ip6tables-apply`. Limits for gateways behind another router, rate limits, and `raw` added.

Changed expectations: `mark … ACCEPT` before the policy `ACCEPT` now names the policy; the Docker ruleset has `info PORT-OPEN`; `--sport 20 --dport 1024:65535` is Medium.

Open: see `reports/reviewer-63.md` in the repository.
