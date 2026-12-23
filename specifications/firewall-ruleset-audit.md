# Specification: embedded-sec-firewall-ruleset-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-60 |

## Problem

The packet filter of a Linux gateway grows over years. Whether a port is open
depends on the order of rules, on chains that call each other and on the policy
at the end, and IPv6 has a second set of rules that is easily forgotten. The
owner wants to know where his own protection has gaps.

Input: the output of `iptables-save` and optionally of `ip6tables-save`, as bytes.
Output: typed findings with stable codes, severities and line numbers.

## Non-goals

- Loading, changing or generating rules, or any access to the running system.
- Describing how to get around a firewall.
- A proof. The crate sends sample packets through the rules.
- Native nftables rules. `iptables-save` does not show them. The README says so
  first, because **an empty output does not mean that there is no firewall**.
- The tables `raw`, `mangle` and `security`; they are named if they have rules.
  `nat` is read only for port forwards.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `iptables`, `nftables`, `firewall`,
`ruleset`, `iptables-save`, `firewall audit`, `netfilter`, `ip6tables`, `firewall
lint`, `firewall analyzer`. The archives of the crates in the table, except
`cestmoi`, were searched and partly read. Nothing was built. Negative search
results are not proof of absence.

| Crate | Version, licence (crates.io) | What it does | Missing |
|---|---|---|---|
| [`firewall_audit`](https://crates.io/crates/firewall_audit) | 0.3.4, MIT/Apache-2.0 | Closest: runs `iptables -S` and compares single rules with criteria of the user | order, chains and policies; needs `std` and the live system |
| [`netsecops`](https://crates.io/crates/netsecops) | 0.1.0, MIT | Command line tool; checks firewall rules in tables with columns, rule by rule | does not read iptables; no order |
| [`iptables`](https://crates.io/crates/iptables) | 0.6.0, MIT | Runs the program to add and list rules | no judgement |
| [`rust-iptables`](https://crates.io/crates/rust-iptables) | 0.0.2, MIT/Apache-2.0 | The same kind of binding | no judgement |
| [`nftables`](https://crates.io/crates/nftables) | 0.6.3, MIT OR Apache-2.0 | Types for the JSON of `nft` | other format, no judgement |
| [`nftables-json`](https://crates.io/crates/nftables-json) | 0.3.0, MIT OR Apache-2.0 | The same | the same |
| [`dfw`](https://crates.io/crates/dfw) | 1.3.2, MIT/Apache-2.0 | Creates firewall rules for Docker | no judgement |
| [`iptables_exporter`](https://crates.io/crates/iptables_exporter) | 0.4.0, MIT OR Apache-2.0 | Reads the counters of `iptables-save` for Prometheus | counters only; `std` and regular expressions |
| [`anne-de-breuil`](https://crates.io/crates/anne-de-breuil) | 0.4.1, MIT OR Apache-2.0 | Reads the policies of nftables chains on the running host | not iptables, no rules |
| [`u2secure`](https://crates.io/crates/u2secure) | 0.7.0, MIT OR Apache-2.0 | Looks in `iptables-save` whether the chains of ufw exist | no rules |
| [`kwall`](https://crates.io/crates/kwall), [`stackdog`](https://crates.io/crates/stackdog) | 0.3.0, MIT OR Apache-2.0; 0.3.1, MIT | Set rules | no judgement |
| [`cestmoi`](https://crates.io/crates/cestmoi) | 1.0.0, MIT | judged by its description only | — |

In this repository, `flow-acl` and `mud-policy` evaluate policies of their own
form, `service-inventory` and `wireguard-config-audit` read other data. None is a
dependency.

Decision: **CREATE**. No crate was found that evaluates an `iptables-save` text.

## Sources

iptables, ipset, nftables and the kernel are GPL. **Their source was not opened.**

- **[MAN]** iptables(8), iptables-extensions(8), iptables-save(8),
  iptables-restore(8), iptables-apply(8), xtables-nft(8), iptables 1.8.13, as
  rendered on 2026-12-13: `https://man7.org/linux/man-pages/man8/<name>.8.html`.
- **[TUT]** Iptables Tutorial 1.2.1, section 8.3, the format of `iptables-save`:
  https://rlworkman.net/howtos/iptables/chunkyhtml/x1841.html .
- **[HOWTO]** Packet Filtering HOWTO:
  https://www.netfilter.org/documentation/HOWTO/packet-filtering-HOWTO-6.html .
- **[NFT]** nft(8): https://manpages.debian.org/trixie/nftables/nft.8.en.html
  (page of 2026-10-13).
- **[RH]** Red Hat bugs 1817223 and 1668007, texts about other tables:
  https://bugzilla.redhat.com/show_bug.cgi?id=1817223 .
- **[DOCKER]** https://docs.docker.com/engine/network/firewall-iptables/ and
  https://docs.docker.com/engine/network/packet-filtering-firewalls/ .
- **[RFC4890]** May 2007, sections 4.3.1, 4.3.2 and 4.4.1. **[RFC4861]** sections
  7.1.1 and 7.1.2.
- **[ND]** neighbour discovery is not tracked:
  https://lists.debian.org/debian-user/2016/10/msg00340.html and
  https://lkml.org/lkml/2024/3/7/528 . Mailing lists, not official documentation.
- IANA registries of ports, protocols and IPv6 unicast addresses, 2026-12-23.

## Evaluation: what is documented, and what this crate does

| Case | Documentation | This crate |
|---|---|---|
| Order | the first matching rule decides ([MAN]) | the same |
| End of a built-in chain, or `RETURN` in it | the policy | the same |
| End of a user chain, or `RETURN` | next rule of the calling chain | the same |
| `-g` | `RETURN` goes on in the chain that called with `-j` | the same, also at the end of the chain. From a built-in chain: the policy (assumption) |
| No target | no effect | the same |
| `LOG`, `NFLOG`, `ULOG` | non-terminating | evaluation goes on |
| `AUDIT`, marks, `SET`, `TCPMSS`, `CLASSIFY`, `DSCP`, `TOS`, `TTL`, `HL`, `CHECKSUM` | not said for each | evaluation goes on (assumption) |
| `REJECT` | terminating | as `DROP` |
| Any other target | — | unknown: may stop the packet or not |
| Policy | `ACCEPT` or `DROP` | anything else is unknown |
| Unknown match or option, host or service name, address list | — | the rule may match or not |
| Same option twice, `!` in an unusual place | — | the same |
| `-p all`, `/0`, `-i +`, ports `0:65535` or `1:65535` | matches all | no condition |
| `lo` | — | never an outside interface |
| `-o` in INPUT, `-i` in OUTPUT | not possible | unknown |
| `--ctstate SNAT`, `DNAT` | virtual states | unknown |
| `-m rt`, `-f` | routing header; later fragments | never match a sample; `-m rt` with `ACCEPT` may match, because the sender can add the header |
| `-jACCEPT`, `--jump=ACCEPT`, `"-j"` | — | target unknown |
| Comments | double quotes, backslash | skipped, whatever they contain |
| Table or chain declared twice | — | finding; the first one counts |
| Hints about other tables ([RH]) | — | finding, High |

An accepted packet can still be dropped by nftables rules in the same hook, while
a drop is final ([NFT]).

## Public API

```rust
pub fn audit<const CHAINS: usize, const RULES: usize, const FINDINGS: usize>(
    ipv4: &[u8],
    ipv6: Option<&[u8]>,
    settings: &Settings<'_>,
) -> Findings<FINDINGS>;
```

`Settings` (`with_ports`, `with_outside_interfaces`, `with_work_limit`),
`ManagedPort`, `Transport`, `DEFAULT_PORTS`, `DEFAULT_WORK_LIMIT`, `MAX_PORTS`;
`Findings` (`iter`, `contains`, `len`, `is_empty`, `dropped`,
`highest_severity`), `Finding`, `FindingKind::code`, `Severity`, `Location`
(`family`, `line`, `chain`), `Family`, `Chain`, `Table`.

`contains` returns `Option<bool>`: `None` if findings were dropped and nobody can
tell. There is no function that says "secure".

## Input/output formats

Input: `*table`, `:CHAIN POLICY [packets:bytes]`, `-A CHAIN …` with optional
`[packets:bytes]` in front, `COMMIT`, and lines that begin with `#`. Carriage
returns and other white space at the ends of a line are ignored. Anything else is
`FWA-LINE-UNREADABLE`.

Output: `[severity] CODE: place: message (see place) (n places)`.

Codes, with conditions and severities in the README:

- Text: `FWA-FILTER-MISSING`, `FWA-WRONG-FAMILY`, `FWA-LEGACY-TABLES`,
  `FWA-NFT-TABLES`, `FWA-NFT-BACKEND`, `FWA-TABLE-IGNORED`, `FWA-TABLE-REPEATED`,
  `FWA-LINE-UNREADABLE`, `FWA-NOT-COMMITTED`, `FWA-CHAIN-MISSING`.
- Limits: `FWA-TOO-MANY-CHAINS`, `FWA-TOO-MANY-RULES`, `FWA-TOO-MANY-PORTS`,
  `FWA-TOO-MANY-NAMES`, `FWA-TOO-DEEP`, `FWA-WORK-LIMIT`.
- Openings: `FWA-POLICY-OPEN`, `FWA-ACCEPT-ALL`, `FWA-ACCEPT-INTERFACE`,
  `FWA-ACCEPT-DESTINATION`, `FWA-PORT-RANGE`, `FWA-PORT-OPEN`, `FWA-SOURCE-PORT`,
  `FWA-POLICY-FALLBACK`.
- Unknown: `FWA-RULE-UNCLEAR`, `FWA-PORT-UNCLEAR`, `FWA-CHAIN-UNCLEAR`,
  `FWA-ICMPV6-UNCLEAR`, `FWA-OUTSIDE-NOT-NAMED`.
- Structure: `FWA-RULE-UNREACHED`, `FWA-CHAIN-UNUSED`, `FWA-ZERO-PACKETS`.
- Forwards: `FWA-PORT-FORWARD`, `FWA-FORWARD-ALL`, `FWA-MANAGED-FORWARD`.
- IPv6: `FWA-IPV6-MISSING`, `FWA-IPV6-WEAKER`, `FWA-IPV6-CLOSED`,
  `FWA-ICMPV6-NEIGHBOR`, `FWA-ICMPV6-TOO-BIG`.

## Invariants

- What is reported as open is open for at least one sample packet, whatever the
  unknown conditions turn out to be. This holds under the assumptions above.
- If a sample packet may get through INPUT or FORWARD only because of an unknown
  condition, an `UNCLEAR` finding or `FWA-WORK-LIMIT` says so. Exception: on an
  interface where more than half of the sample addresses get through for certain,
  a doubt about the others is not reported.
- An opening is not hidden by a narrower one: what is open on another interface or
  for more sample addresses has a finding of its own. Exception: a service that is
  wider open on one interface, but in exchange less open on another one.
- No finding, `Debug` or `Display` contains text of the input.
- Everything that was skipped because of a limit has a finding.
- No panic, no heap, no recursion, no unsafe code.

## Resource limits

| Resource | Limit |
|---|---|
| Chains, rules, findings | const parameters; at most 65,534 rules and 65,535 chains are used |
| Nested chains | 16 |
| Ports of the settings | 64 |
| Interfaces and destinations told apart | 32 of each for a chain |
| Ports in one list | 15 entries |
| Work for each IP version | 10,000,000 visits of a rule, or as set |

Reading, and marking which chains are reached, takes at most chains times rules
steps in addition. Sizes are estimated in the README.

## Error model

`audit` does not fail. Problems with the input are findings, High if a part was
not evaluated.

## Dependencies/features

None at run time. `proptest` for tests, `libfuzzer-sys` in the separate fuzz
package. Features `alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0, new code. Nothing was copied from the crates above or from the
documentation.

## Threat model

- The text comes from the owner but can contain anything, for example comments
  written by other software. Arbitrary bytes must not cause a panic, unbounded
  work or misleading output.
- Findings may be logged. They show weaknesses, but no names and no addresses.
- The greatest danger is a wrong "nothing found". Therefore: unknown conditions,
  unreadable lines, limits and missing tables all have findings.
- A person who can change the rules can also change the text. The crate does not
  protect against that.

## Synthetic examples

`:INPUT ACCEPT` without rules: `FWA-POLICY-OPEN`, High. With `-A INPUT -j DROP` at
the end: `FWA-POLICY-FALLBACK`, Info.

`-A INPUT -p tcp --dport 22 -m limit --limit 3/min -j ACCEPT`:
`FWA-PORT-UNCLEAR`, not "open" and not silent.

## Acceptance cases

1. A ruleset that accepts replies only has no findings, for both IP versions.
2. "Accept everything" is recognised in different spellings: `/0`, two `/1`, `-i +`,
   by protocol, by state, in a user chain.
3. `RETURN`, `-g` and the end of a chain behave as documented.
4. An unknown condition never makes a chain open or closed.
5. An empty IPv6 ruleset next to a closed IPv4 one is reported as weaker.
6. Blocked neighbour discovery is reported, the ufw rule for routing headers is not.
7. A cut or empty text is reported.
8. The verdicts agree with a simple model on random rulesets.

## Validation status

NOT_RUN. Commands and authored tests are in the package's `docs/validation.md`.
