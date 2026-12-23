# embedded-sec-flow-acl

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks *observed* network flows against an ordered allow/deny policy and points out mistakes in the
policy itself: rules that can never apply, redundant rules, order-dependent overlaps, allow-everything
rules. For authorized, defensive use on devices and in offline tools that already have flow metadata.

**It returns verdicts and enforces nothing.** The crate never intercepts, blocks, rewrites or injects
packets. If a verdict should have consequences, that is the caller's job.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |

## Example

```rust,ignore
use embedded_sec_flow_acl::{Action, Direction, Flow, RuleSet, Transport};

let policy: RuleSet<8> = RuleSet::parse(
    "default deny
     allow dir in proto tcp src 198.51.100.0/24 dport 22
     deny  dir in proto tcp dport 22",
)?;
let flow = Flow::new(
    Direction::In,
    "203.0.113.9".parse()?,
    "192.0.2.1".parse()?,
    Transport::tcp(50_000, 22),
)?;
let verdict = policy.evaluate(&flow);
assert_eq!((verdict.action(), verdict.matched_rule()), (Action::Deny, Some(1)));

policy.analyze(|finding| println!("{finding}"));
```

Rules can also be built in code with `Rule::builder` and `RuleSet::push`. See
`examples/classify_flows.rs`.

## Rule text

One statement per line; words are separated by spaces or tabs; `#` starts a comment; keywords are
lower case.

```text
default (allow | deny)                      at most once; deny if absent
(allow | deny) [clause ...]                 each clause at most once, any order

dir   in | out | any
proto tcp | udp | icmp | icmpv6 | any | 0-255
src   any | address | address/prefix        host bits must be zero
dst   any | address | address/prefix
sport any | port | first-last               proto tcp or udp only
dport any | port | first-last
```

Lines end with LF or CRLF. Any other line break (a lone CR, vertical tab, form feed, U+0085, U+2028, U+2029),
every other control character except TAB (such as NUL, backspace and ESC) and Unicode bidirectional controls
are errors, also in comments: a comment could otherwise hide a statement that an editor or terminal shows as
active. Errors give a line and a byte column, both starting at 1.

## How a verdict is reached

The first matching rule decides; otherwise the default action applies. `Verdict` reports the action,
the zero-based index of the matching rule, and whether the result is certain.

### IPv4-mapped IPv6 addresses

`::ffff:192.0.2.1` is **not** treated as `192.0.2.1`. It is an IPv6 address and only IPv6 rules match
it. A flow recorded in that form therefore **bypasses every IPv4 deny rule**.
`Flow::has_ipv4_mapped_address` detects such flows. What to do depends on where they come from:

- **Logs of dual-stack sockets** write IPv4 peers in mapped form. Evaluate `flow.canonical()?`, which
  replaces mapped addresses by the embedded IPv4 addresses.
- **Packets on the wire** should not carry mapped addresses (RFC 4942 section 2.2). Do not canonicalise
  them: a forged mapped source would then match IPv4 *allow* rules. Deny `::ffff:0:0/96` as source and as
  destination, or report them.

NAT64, 6to4 and IPv4-compatible addresses are not converted.

### Fragments and unknown ports

Only the first fragment of a packet carries ports. Describe other fragments, and packets cut off before
the ports, with `Transport::Protocol(..)`; use `Transport::Unknown` if even the protocol is not known.
Never pass port `0` as a placeholder. In particular, `embedded-sec-network-flow-summary` stores `0` for
non-first fragments, so set the transport before that information is lost.

For such flows:

- a rule that names ports (or, for `Unknown`, a protocol) never counts as matching;
- a skipped **allow** has no effect;
- a skipped **deny** wins over a later allow or an allowing default: the verdict is `Deny` with
  `Basis::PossibleDeny`;
- `is_certain()` is `false` if the action could differ once the hidden values were known.

`0-65535` means the same as `any` and does not count as naming ports.

## Findings

| Code | Finding | Severity | Meaning |
|---|---|---|---|
| FACL-001 | `Shadowed` | Error | an earlier rule with the opposite action covers this rule |
| FACL-002 | `Redundant` | Warning | another rule with the same action covers it; it can be removed |
| FACL-003 | `Correlated` | Warning | partial overlap with an earlier rule of the opposite action |
| FACL-004 | `Generalizing` | Info | contains an earlier rule of the opposite action (an exception) |
| FACL-005 | `OverlyBroadAllow` | Warning | allows any address and any protocol, or every TCP/UDP destination port |
| FACL-006 | `DefaultAllow` | Warning | flows that match no rule are allowed |
| FACL-007 | `EmptyRuleSet` | Warning | there are no rules |

The first four follow Al-Shaer, Hamed, Boutaba and Hasan, "Conflict Classification and Analysis of
Distributed Firewall Policies", IEEE JSAC 23(10), 2005 (doi:10.1109/JSAC.2005.854119).

## Resource use (estimates, not measurements)

- `RuleSet<N>`: about 48 bytes per rule slot plus about 8 bytes; `RuleSet<32>` is about 1.5 KiB.
- `evaluate`: at most `N` rule tests, no heap, no recursion.
- `analyze`: a quadratic number of rule comparisons and `N` bytes of stack. Run it when the policy
  changes, not per packet.

## Limitations and unsupported cases

- **The analysis is pairwise.** A rule covered only by *several* earlier rules together is not reported
  as shadowed (`deny` 0-100, `deny` 101-200, then `allow` 50-150). An empty result does not prove that every
  rule is reachable.
- A covered rule yields one finding and is not compared further. Fix it and analyse again.
- `Shadowed` speaks about flows with known ports. For a flow with hidden ports, a shadowed deny can still
  be the reason for a `PossibleDeny`.
- **Truncated rule text can be valid and wider.** `allow proto tcp` is a complete rule, also if
  ` src 192.0.2.0/24` was cut off, and lost trailing lines leave no trace. Check the integrity of the text
  before parsing it.
- A trailing rule that merely repeats the default action is not reported.
- `OverlyBroadAllow` checks one rule at a time; two `/1` networks that add up to everything pass.
- The paper's "irrelevance" anomaly and its distributed-firewall anomalies need topology knowledge and are
  not covered.
- No connection tracking, NAT, interfaces, ICMP types, TCP flags, address lists or port lists.
- Ports can be named only for TCP and UDP, not for SCTP, DCCP or UDP-Lite.
- No packet parsing: the caller supplies flow tuples.

## Reused crates vs. new code

All code is new and has no runtime dependencies. `ipnet` and `cidr` offer `no_std` prefix types but no
rules, evaluation or analysis; the prefix arithmetic needed here is a few lines over `core::net`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
