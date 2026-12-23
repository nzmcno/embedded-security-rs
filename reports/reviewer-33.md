# reviewer-33 — independent static review (wave 6)

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run; no
state-changing git commands. Every "compiles" judgement is an **estimate**, not a compilation result.

Assigned crate: `embedded-sec-flow-acl`.

## embedded-sec-flow-acl

Read: `Cargo.toml`, all of `src/`, `tests/`, `examples/`, `fuzz/`, `README.md`, `docs/`,
`THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`, `SECURITY.md`, `specifications/flow-acl.md`,
`reports/agent-36.md`.

### Definite compile errors: 0. Definite logic errors: 1 (fixed)

| File (item) | Issue | Fix |
|---|---|---|
| `src/parser.rs` (`parse_line`) | A carriage return that is not at the end of a line was accepted inside comments. `default allow # note<CR>deny proto tcp` looks like two lines in many editors, but the deny was silently part of the comment, so TCP was allowed. A policy with CR-only line endings that starts with a comment parsed as empty. | Any CR other than one directly before LF or at the end of the text is an error, checked before comments are cut: new `ParseErrorKind::StrayCarriageReturn` (the enum is `#[non_exhaustive]`). Test `stray_carriage_return_cannot_hide_a_statement` added in `tests/parser.rs`. |

Documentation: line endings stated in `src/lib.rs`, README, `docs/design.md` and the specification grammar.
README limitation added: truncated rule text can be a valid, wider policy. `CHANGELOG.md` and
`docs/validation.md` updated.

### Points named by the coordinator

- **CIDR**: `mask_v4`/`mask_v6` return 0 for /0, otherwise shift by 0..=31 or 0..=127. Every constructor bounds
  the prefix first and the fields are private. Host-bits check, containment and nested/disjoint relations are
  right at /0, /32 and /128.
- **Parser**: repeated clauses (also after `any`), missing values, upper case, overflow, signs, leading zeros,
  inverted ranges, no-break spaces and a byte order mark are all errors. Rules read before an error are
  dropped with the local set; the caller gets only the error. The CR case above was the one silent widening
  found, apart from truncation, which the format cannot detect.
- **Redundancy**: no counterexample found. Argument:
  1. If y is within an earlier x with the same action, then for every flow, hidden fields included, y `Match`
     implies x `Match`, and y `Undetermined` implies x `Match` or `Undetermined`. The action is unchanged
     without y.
  2. If x is strictly within a later z with the same action, every opposite rule in between is disjoint from
     x. A flow that x matches or may match satisfies x's direction and addresses. An opposite rule that
     *matched* a flow with hidden fields would name no hidden field and so would overlap x: excluded. If x
     *matches* such a flow, x names no hidden field either, so a disjoint rule differs in a visible field and
     is `NoMatch`. The outcome therefore passes to z.
  3. Removal together: first-pass findings point to an earlier rule that is itself uncovered; second-pass
     findings point to a later rule. If that later rule is also reported, its coverer is either later still,
     or lies between the two and would have been chosen first (a coverer before x would cover x as well).
     The chain ends at a kept rule, and rules disjoint from the wider rule are disjoint from the narrower one.
     The same holds for any subset of the reported rules.
  The claim is about the action; rule indices in the verdict change, as the documentation implies.
- **Paper** (JSAC 2005, PDF pages 2070 to 2073 read): shadowing, correlation, generalization and redundancy
  match. The intervening-rule condition there is "R_x inclusively matches or correlates with R_z", so a rule
  contained in R_x is indeed not listed; the crate's stricter condition and its explanation are correct. The
  twelve rules in `tests/analysis.rs` equal figure 1 after address substitution. Figure 2 also marks rule 7
  as correlated with rule 5 and rule 4 as shadowed by rule 2. The crate omits the first because rule 7 is
  already redundant, which is documented.
- **Const fn at 1.81** (1.81.0 documentation): `IpAddr::to_canonical` const since 1.75, `is_ipv4` since 1.50,
  `Ipv6Addr::to_ipv4_mapped` since 1.75, `octets` since 1.32, `from_bits` since 1.80.
- **Author's three spots**: `impl Iterator<Item = &Rule> + '_` over `iter().take().flatten()` is valid
  (`&Option<Rule>` yields `&Rule`). `prop_oneof!` wraps each arm in a `TupleUnion`, so arms may differ in type
  if the value type agrees; it does. The builder's `const fn` methods assign to fields of `Copy` types without
  drop glue, which 1.81 accepts.

### Other checks

- No `unwrap`, `expect`, unchecked indexing or overflowing arithmetic in library paths; no recursion.
- `Allow` is returned only if all earlier rules are `NoMatch` or undetermined allows, for a rule or default that
  does not depend on hidden fields.
- Recomputed by hand: all of `tests/analysis.rs` including the figure 1 policy, all verdicts in
  `tests/evaluation.rs`, and the error columns in `tests/parser.rs`.
- Tests use public API only. No `prop_assert!` condition contains braces (they would break its format string).

### Open issues

- U+000B, U+000C, U+0085, U+2028 and U+2029 are still accepted inside comments; some editors show them as line
  breaks. Outside comments they are errors.
- `is_certain()` can be `false` for a deny that is in fact certain, if an earlier deny covers the undetermined
  allow. Safe side; the documentation says "may be over-cautious".
- `tasks/flow-acl.md` counts 11 parser tests; there are now 12. Not edited (outside the assignment).
- Licence of `libfuzzer-sys` remains unverified at an exact version.

Confidence that it would compile: **high** (estimate, not a compilation result).
