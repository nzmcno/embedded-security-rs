# Design

The full specification is `../../specifications/flow-acl.md` in the source repository.

## Problem

A device or tool that observes traffic needs to say whether a flow fits an explicit policy, and whether
the policy says what its author meant.

## Non-goals

Enforcement, packet parsing, state tracking, NAT, distributed policies, topology.

## Evidence of gap (links, date checked)

2026-12-23: `nullnet-firewall` 0.2.2, `firewall_audit` 0.3.4, `ts_packetfilter` 0.8.1, `ipnet` 2.12.3 and
`cidr` 0.3.2 on crates.io. None combines a `no_std` evaluator with rule-set analysis. A negative search is
not proof of absence.

## Public API

`Rule`/`RuleBuilder`, `RuleSet<N>` (`parse`, `push`, `evaluate`, `analyze`), `Flow`/`Transport`, `Verdict`/
`Basis`, `Finding`/`Severity`, `Net`/`Ipv4Cidr`/`Ipv6Cidr`, `PortRange`, `Relation`, `Error`, `ParseError`.

## Design choices

- **Every rule matches something.** Inverted port ranges, host bits, mixed address families and ports on
  other protocols are construction errors. A deny rule that silently matches nothing would be a hole.
- **Three-valued matching.** `RuleMatch::Undetermined` keeps "cannot tell" apart from "does not match".
  The evaluator then returns `Allow` only if no hidden value could lead to `Deny`.
- **Equal sets have equal representations.** `any` next to an IPv4 network is stored as `0.0.0.0/0`, so
  relations and `==` agree.
- **Line breaks other than LF and CRLF, control characters except TAB, and bidirectional controls are errors**,
  also in comments. Otherwise a deny after `# note<CR>` would look active in many editors but be part of the
  comment. An escape sequence such as `ESC [ E` (next line) has the same effect in a terminal.
- **Findings go to a closure.** There is no output buffer to size and no truncation to report.
- **No implicit unmapping of IPv4-mapped addresses.** Whether both forms reach the same service depends on
  the observed stack, and unmapping addresses forged on the wire would let them match IPv4 allow rules.
  `Flow::canonical` makes the choice explicit and rejects half-mapped flows.
- **`Action` and `Basis` are exhaustive enums** so that callers need no wildcard arm; the finding and
  error enums are `#[non_exhaustive]`.

## Relation to the paper

- The relations are computed per dimension and combined: disjoint in one dimension means disjoint; all
  equal means equal; all within means subset; and so on. The paper splits partially overlapping port
  intervals into several rules first. Here a partial overlap is a relation of its own and makes the pair
  correlated.
- Direction is an additional dimension.
- A rule is redundant to a *later* rule only if no rule in between with the opposite action overlaps it.
  The paper's condition lists rules that contain or correlate with it. A rule in between that it
  *contains* is shadowed now but would become active if it were removed, so this crate blocks on any
  overlap.
- With that condition all reported redundant rules can be removed together. Sketch: a removed rule leads
  through its `by` rule to a kept rule with the same action, and no opposite rule on the way touches it.
  `tests/properties.rs` states this as a property.
- The paper calls redundancy an error and generalization a warning. Here redundancy is a warning because
  verdicts are unaffected, and generalization is informational because exceptions are usually intended.

## Invariants

First match wins; evaluation is deterministic; a rule naming ports never matches a flow without ports;
`Allow` is never returned if an earlier deny might apply; the first `len` slots are filled.

## Resource limits (estimates)

About 48 bytes per rule. `evaluate` O(N); `analyze` O(N^2) comparisons and N bytes of stack; the parser is
linear in the input and returns the set by value.

## Error model

`Error` for construction, `ParseError` with line, column and `ParseErrorKind` for text. Evaluation and
analysis cannot fail.

## Dependencies and features

None. `alloc` and `std` are reserved.

## Threat model

Hostile rule text or flow values: no panics, bounded loops, no recursion. Evasion by representation:
IPv4-mapped addresses and fragments, see the README. `Debug` of `Flow` omits addresses; rules are operator
configuration and print normally. The crate is not a security boundary.

## Open questions

- Coverage by a union of rules would need set subtraction with a bounded work budget.
- A bridge from `embedded-sec-network-flow-summary` needs a "ports not visible" marker in its flow key.
