# Specification: embedded-sec-flow-acl

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-36 |

A first draft of this specification preceded the code. It was revised on 2026-12-23 after review; the
changes are listed in `reports/agent-36.md`.

## Problem

A gateway or host tool that *observes* traffic (flow summaries, mirrored packets, supplied logs) needs to
check each flow against an explicit, ordered policy, and needs to tell the operator when the policy itself
is wrong: rules that can never match, redundant rules, order-dependent overlaps, allow-everything rules, an
allowing default. These mistakes are catalogued in the firewall-anomaly literature. No small,
allocation-free Rust evaluator with such an analysis was found.

## Non-goals

- **No enforcement.** The crate never intercepts, blocks, rewrites or injects packets. It returns a verdict;
  enforcement is the caller's job.
- No packet parsing; callers supply flow tuples.
- No connection tracking, NAT, interfaces, ICMP types, TCP flags, rate limits or address groups.
- No coverage analysis over unions of rules.
- No implicit handling of IPv4-mapped IPv6 addresses.
- No logging action. A log-and-continue rule has no counterpart in the cited anomaly definitions and
  callers can log from the verdict.

## Evidence of gap

Checked 2026-12-23 through the crates.io API with the terms `firewall`, `packet filter`, `acl`, `firewall
anomaly`, `firewall rules`, `cidr`, `flow policy`, and the GitHub repository search (`firewall anomaly`,
`firewall rule analysis shadowed`, `acl no_std`, language Rust). A negative search is not proof of absence.
Versions, licenses, editions and MSRVs come from the crates.io API; "source" marks what was read upstream.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| nullnet-firewall | 0.2.2 | https://crates.io/crates/nullnet-firewall | Matches raw packets against accept/deny/reject rules | Depends on `rusqlite` (bundled) and `chrono` (source: `Cargo.toml` on `main`), not `no_std`; its README describes no rule-set analysis | Apache-2.0 |
| firewall_audit | 0.3.4 | https://crates.io/crates/firewall_audit | Audits host firewall rules against YAML/JSON criteria | `clap`, `serde_json`, `serde_yaml` (source: `Cargo.toml`), MSRV 1.88; no flow evaluator | MIT/Apache-2.0 |
| ts_packetfilter | 0.8.1 | https://crates.io/crates/ts_packetfilter | Tailscale packet filters, `#![no_std]` (source: `lib.rs` and `rule.rs` on docs.rs) | Needs `alloc` (`Vec`, `String`, `BTreeMap`); permit-only rules without deny, order or direction; no rule-set analysis seen in the files read; MSRV 1.92 | BSD-3-Clause |
| pktbaffle | 0.2.0 | https://crates.io/crates/pktbaffle | Compiles pcap filter expressions to BPF | Filter compiler, no policy or analysis (from its description) | MIT |
| ipnet | 2.12.3 | https://crates.io/crates/ipnet | IP prefix types, `#![no_std]` (source: `src/lib.rs`) | Prefix arithmetic only | MIT OR Apache-2.0 |
| cidr | 0.3.2 | https://crates.io/crates/cidr | CIDR types, `no_std` without `std` feature (source: `src/lib.rs`), MSRV 1.81 | Prefix arithmetic only | MIT |
| iptables, nftables, pfctl, windows_firewall | 0.6.0, 0.6.3, 0.7.0, 0.8.3 | crates.io | Operating system firewall bindings | OS bound, enforcement oriented | MIT; MIT OR Apache-2.0; MIT/Apache-2.0; MIT/Apache-2.0 |

In this repository, `embedded-sec-scope-policy` decides whether an *assessment* may touch a target
(default-deny scope, budgets, time window). It has no traffic direction, ports or rule-set analysis.

Decision **CREATE**: the evaluator and analysis are the gap. Prefix containment is a few lines of masking
over `core::net`, so no dependency is taken.

Definitions: E. Al-Shaer, H. Hamed, R. Boutaba, M. Hasan, "Conflict Classification and Analysis of
Distributed Firewall Policies", IEEE JSAC 23(10), 2005, pp. 2069-2084, doi:10.1109/JSAC.2005.854119,
sections III-A (rule relations, definitions 1-5) and IV-A (shadowing, correlation, generalization,
redundancy). Read 2026-12-23 at https://rboutaba.cs.uwaterloo.ca/Papers/Journals/2005/Ehab05.pdf, formulas
checked against the page images. Earlier versions by Al-Shaer and Hamed, not read: "Firewall Policy Advisor
for Anomaly Discovery and Rule Editing", IM 2003, doi:10.1109/INM.2003.1194157; "Discovery of Policy
Anomalies in Distributed Firewalls", INFOCOM 2004, doi:10.1109/INFCOM.2004.1354680.

Fragments and mapped addresses: RFC 791 section 3.2, RFC 1858, RFC 7112 section 4, RFC 8200 section 4.5,
RFC 4291 section 2.5.5.2, RFC 4942 section 2.2.

## Public API (sketch)

```rust,ignore
pub struct Ipv4Cidr; pub struct Ipv6Cidr;   // new (host bits must be zero), new_masked, host, contains, relation
pub enum Net { Any, V4(Ipv4Cidr), V6(Ipv6Cidr) }                     // parse
pub struct PortRange;                                                // ANY, new -> Result, single, parse
pub enum Direction { In, Out }
pub struct IpProtocol(pub u8);
pub enum Action { Allow, Deny }

pub struct Rule;           // builder(action)…build() -> Result; match_flow, relation, covers, Display
pub enum RuleMatch { Match, NoMatch, Undetermined }
pub enum Relation { Disjoint, Equal, Subset, Superset, Overlap }

pub enum Transport { Ports { protocol, src, dst }, Protocol(IpProtocol), Unknown }
pub struct Flow;           // new(direction, src, dst, transport) -> Result; canonical() -> Result;
                           // has_ipv4_mapped_address()

pub struct RuleSet<const N: usize>;  // new(default), parse(text) -> Result, push, evaluate, analyze(sink)
pub struct Verdict;        // action(), basis(), matched_rule(), is_certain()
pub enum Basis { Rule(usize), PossibleDeny(usize), Default }
pub enum Finding { … }     // code(), severity(), Display
```

## Input/output formats

```text
file      = line *(LF line)                          ; one CR at the end of a line is ignored; any
                                                     ; other line break, control character except
                                                     ; TAB, or bidirectional control is an error,
                                                     ; also in comments
line      = [statement] ["#" comment]                ; words separated by spaces or tabs
statement = "default" action                         ; at most one per file, anywhere; deny if absent
          / action *clause                           ; each clause at most once, any order
action    = "allow" / "deny"
clause    = "dir"   ("in" / "out" / "any")
          / "proto" ("tcp" / "udp" / "icmp" / "icmpv6" / "any" / 0..255)
          / ("src" / "dst") ("any" / address ["/" prefix])     ; bare address = /32 or /128
          / ("sport" / "dport") ("any" / port ["-" port])      ; port = 0..65535
```

Keywords are lower case. Numbers are decimal without sign or leading zeros. Addresses use the `core::net`
parsers (no zone identifiers, no octets with leading zeros). Errors carry a line and a byte column, both
starting at 1, and point at the offending word, at the keyword if its value is missing, or at the action
word if the whole rule is wrong. `Rule`'s `Display` prints this format.

## Invariants

- Rules are tried in insertion order; the first match decides, else the default action. Deterministic.
- The match set of a rule is the product direction x addresses x protocol x source ports x destination
  ports. It is never empty: host bits, inverted port ranges, mixed address families, and ports without
  protocol TCP or UDP are construction errors.
- A rule that names an IPv4 (IPv6) network on either side matches only IPv4 (IPv6) flows. A rule without
  addresses matches both versions.
- **IPv4-mapped IPv6 addresses are IPv6.** They bypass IPv4 rules unless the caller evaluates
  `Flow::canonical()` or adds rules for `::ffff:0:0/96`. `canonical` suits logs of dual-stack sockets; for
  packets on the wire it would let forged mapped sources match IPv4 allow rules, so those should be denied
  or reported instead. It fails for flows with only one mapped address.
- **Fragments and unknown ports.** A rule that names ports never matches a flow without visible ports; a
  rule that names a protocol never matches a flow without a visible protocol. Such rules are
  *undetermined*. An undetermined allow is skipped. If an undetermined deny precedes an allowing outcome,
  the verdict is `Deny` with `Basis::PossibleDeny`. Hence `Allow` is returned only if it holds for every
  value of the hidden fields. `is_certain()` is `false` for a deny that an earlier undetermined rule puts
  in doubt.
- `0-65535` equals `any` and names no port.

## Rule relations and findings

Relations are computed per dimension and combined: any disjoint -> `Disjoint`; all equal -> `Equal`; all
within, at least one strictly -> `Subset`; the reverse -> `Superset`; otherwise `Overlap`. `Equal` is the
paper's exact match, `Subset`/`Superset` its inclusive match, `Overlap` its correlation. The paper removes
partially overlapping port intervals by splitting rules; here they count as `Overlap` directly.

For rules x before y:

| Code | Finding | Condition | Severity |
|---|---|---|---|
| FACL-001 | Shadowed | y within x, actions differ | Error |
| FACL-002 | Redundant | y within x, same action (y is removable); or x strictly within y, same action, and no rule in between with the opposite action overlaps x (x is removable) | Warning |
| FACL-003 | Correlated | x and y overlap, neither contains the other, actions differ | Warning |
| FACL-004 | Generalizing | x strictly within y, actions differ | Info |
| FACL-005 | OverlyBroadAllow | allow, no address restriction, and any protocol or TCP/UDP with every destination port | Warning |
| FACL-006 | DefaultAllow | the default action is allow | Warning |
| FACL-007 | EmptyRuleSet | no rules | Warning |

- FACL-001 to FACL-004 follow the paper; the others are this crate's own.
- Severity differs from the paper in two places: it calls redundancy an error and generalization a warning.
- The intervening-rule condition of FACL-002 is stricter than the paper's, which does not list a rule in
  between that is *contained* in x. Such a rule is shadowed by x and would become active if x were removed.
- A rule covered by an earlier one yields one finding, naming the first covering rule, and is not compared
  further.
- All rules reported as redundant can be removed together without changing the action of any verdict.
- `Shadowed` refers to flows with known ports.
- **Limit: the analysis is pairwise.** A rule covered only by the union of several earlier rules is not
  reported. Topology-dependent anomalies (irrelevance, distributed policies) are out of scope.

## Resource limits

Estimates, not measurements. `Rule` 48 bytes; `RuleSet<N>` 48·N + 8 bytes on 32-bit targets. `evaluate`
O(N). `analyze` O(N²) comparisons and N bytes of stack; findings go to a closure, so nothing is truncated.
The parser is linear in the input length.

## Error model

- `Error` (`Copy`, `#[non_exhaustive]`): `InvalidAddress`, `InvalidPrefix`, `HostBitsSet`, `InvalidPort`,
  `PortRangeInverted`, `AddressFamilyMismatch`, `PortsRequireTcpOrUdp`, `CapacityExceeded`,
  `MixedFlowFamilies`.
- `ParseError { line, column, kind }`; `kind` is a syntax error or `Invalid(Error)`. Parsing returns a new
  rule set or an error, never a partial set.
- Evaluation and analysis cannot fail.

## Dependencies / features

No runtime dependencies. `alloc` and `std` are reserved. Dev: `proptest = "1"`. Fuzz only: `libfuzzer-sys =
"0.4"`.

## Licensing rationale

Independently authored, `MIT OR Apache-2.0`. The anomaly definitions are taken from the published text; no
firewall source code was consulted.

## Threat model

- Hostile rule text or flow values: no panics, loops bounded by the input or `N`, no recursion.
- Evasion by representation: mapped addresses and fragments, handled as described above.
- Information leakage: `Debug` of `Flow` omits addresses. Rules are operator configuration.
- The crate is not a security boundary; it enforces nothing.

## Synthetic examples

Addresses from RFC 5737 and RFC 3849 only.

```text
default deny
allow dir in proto tcp src 198.51.100.0/24 dport 22   # admin network
deny  dir in proto tcp dport 22
allow dir out proto udp dport 53
allow src 2001:db8::/32 proto icmpv6
```

## Acceptance cases

- Prefix containment at /0, /1, /31, /32, /127, /128; host bits and prefixes 33 and 129 rejected.
- Ports 0 and 65535; single, full and inverted ranges.
- First match, default, capacity, mixed families, mapped addresses, hidden ports and protocol.
- Every finding with a hand-derived rule pair; the paper's figure 1 policy with substituted addresses.
- Parser: every error kind with its position; comments, CRLF, blank lines; printed rules parse back.
- Properties: if A covers B, every sampled flow matching B matches A; a certain verdict holds for every
  sampled hidden value; shadowed rules never decide; redundant rules can be removed.
- Fuzz target for the text parser.

## Validation status

NOT_RUN. Nothing has been compiled or executed.
