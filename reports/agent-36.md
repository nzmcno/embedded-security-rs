# Report agent-36 — flow-acl

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git
operations. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| flow-acl (P2) | CREATE `embedded-sec-flow-acl` | crate, `specifications/flow-acl.md`, `tasks/flow-acl.md` |

## Starting point

A previous worker left a specification, `Cargo.toml`, licences and `src/{error,net,ports,relation}.rs`. All of
it was read. The CIDR arithmetic and the relation algebra were sound and kept. Changed after review:

1. **Unsound redundancy rule.** The draft let a rule be redundant to a later one if no *live* opposite rule in
   between overlapped it. A rule in between that is shadowed by it becomes active once it is removed, so
   removal could change verdicts. Now any opposite overlap in between blocks the finding. The paper's formula
   has the same gap for a contained intervening rule; the deviation is documented and tested.
2. **Fragments and unknown ports were not covered.** Added `Transport::{Ports, Protocol, Unknown}`, three-valued
   matching and `Basis::PossibleDeny`: rules naming ports never match such flows, and an allow is returned
   only if no earlier deny might apply.
3. **Inverted port ranges were representable** and matched nothing, so a mistyped deny would silently never
   apply. They are now a construction error.
4. **Scope.** The `log` action, the `ip` clause and the management-port finding were dropped: not requested,
   and log-and-continue rules have no counterpart in the cited definitions. Codes were renumbered
   (`FACL-001` to `FACL-007`; nothing had been published).
5. **IPv4-mapped addresses.** Added `Flow::canonical` and `Flow::has_ipv4_mapped_address`, with the warning that
   canonicalising wire traffic lets forged mapped sources match IPv4 allow rules.
6. **Evidence.** `ts_packetfilter` is at 0.8.1 and is `no_std` with `alloc`; the draft did not say so. Severities
   that differ from the paper are now listed.

## Research evidence (2026-12-23)

- Al-Shaer et al., JSAC 2005: sections III-A and IV-A read, formulas checked against page images; citation
  confirmed through Crossref. The 2003 and 2004 papers were confirmed as citations only, not read.
- RFC text read: 4291 section 2.5.5.2, 4942 section 2.2, 1858, 7112 section 4, 8200 section 4.5.
- crates.io API, upstream `Cargo.toml`/`lib.rs`/README and docs.rs source as listed in the specification.
- Standard library: stability and const stability of `IpAddr::to_canonical` (1.75), `Ipv6Addr::to_ipv4_mapped`
  (1.63, const 1.75) and `Ipv6Addr::from_bits` (1.80) read in the 1.81.0 documentation.

## Static self-review

Every file was re-read for imports, lifetimes, exhaustive matches, const-fn bodies, integer widths and MSRV
1.81. Expected findings, columns and verdicts in the tests were derived by hand; the figure 1 policy was traced
rule by rule. Fixed on the way: a mutable borrow of the formatter inside a `write_str` argument, and an
ambiguous empty-array comparison in tests. There is no `unwrap`, `expect` or unchecked indexing in library
paths.

## Unresolved issues and assumptions

- Nothing compiled or executed. Most likely trouble spots: `impl Iterator` in `RuleSet::rules`, nested
  `prop_oneof!` strategies, const-fn builder methods.
- The claim that all redundant rules can be removed together rests on a proof sketch (`docs/design.md`) and an
  unexecuted property test.
- The analysis is pairwise: rules shadowed only by a union of earlier rules are not reported.
- `embedded-sec-network-flow-summary` stores port 0 for non-first fragments, so its keys cannot be converted
  safely after the fact. Its owner may want a "ports not visible" marker.
- Sizes are estimates. The `libfuzzer-sys` licence is unverified at an exact version.
