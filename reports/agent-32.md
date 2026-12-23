# Report agent-32: advisory-match

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No
state-changing git commands. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| advisory-match (P2) | CREATE `embedded-sec-advisory-match` | crate, `specifications/advisory-match.md`, `tasks/advisory-match.md` |

The work continues that of a previous worker (specification, `error.rs`, `record.rs`,
`semver.rs`). All of it was read again and its sources re-checked.

## Evidence (2026-12-23)

- OSV schema 1.9.3 (current release, published 2026-11-30): `docs/schema.md` and
  `validation/schema.json` in https://github.com/ossf/osv-schema.
- SemVer 2.0.0: https://semver.org/spec/v2.0.0.html.
- Tie order and SemVer ecosystems: `osv/impact.py` and `osv/ecosystems/_ecosystems.py` in
  https://github.com/google/osv.dev.
- Build-metadata uniqueness of registry indexes:
  https://doc.rust-lang.org/cargo/reference/registry-index.html.
- crates.io searches, dependency lists, and the published sources of `sver` and
  `ww_version`; local source of `semver` 1.0.28. The candidate table is in the
  specification.

## Changes to the inherited work

1. **Order of events at the same version.** The specification put `introduced` before
   `fixed` at the same version. For `introduced 0, fixed X, introduced X, fixed Y` that
   reports versions from `X` up to `Y` as unaffected, a false negative. Record order now
   decides, and `last_affected` always follows the other events at its version.
2. **Entries without a package.** The schema recommends omitting `package` for Git-only
   entries, which the records could not express. `Affected::package` is now an `Option`.
3. **Budget exhaustion** was a variant of the range-data `Error`. It is now the separate
   type `WorkBudgetExhausted`.
4. **Specification corrections:** the crates.io statement about build metadata now has a
   source; the `sver` and `ww_version` rows were corrected from their source; `rustsec`,
   `shieldbom-core` and `fleetreach-npm` were checked and added; the reason for leaving
   out JSON was corrected (borrowed nested slices, not escapes).
5. Bare URLs in doc comments became links (rustdoc `bare_urls`).

`semver.rs` needed no logic changes.

## Static self-review

Read as reviewer and compiler: imports, lifetimes (including variance where versions from
different sources are compared), exhaustive matches, `non_exhaustive` use from outside the
crate, `const` builders, promotion of `&[..]` in constants, MSRV 1.81 APIs, checked
arithmetic, and no indexing or `unwrap` in library code. Expected values in the example-based
tests, including the work-budget costs, were derived by hand.

Fixed during review: a test closure with an inferred `&_` parameter became a function, and
a property test no longer moves a string that a parsed version borrows.

## Open points

- Nothing has been compiled. Most likely to need attention: `impl Iterator + '_` in
  `FindingBuffer::iter`, and the strategy types in `tests/osv_evaluation.rs`.
- The tie order is this crate's decision; the schema does not define it.
- `introduced "0"` without an upper bound is `Indeterminate` for ecosystems without an
  implemented ordering, although it could be decided. This follows the task's scope.
- A range with both `fixed` and `last_affected` is `Indeterminate`, because the schema
  forbids it, although the pseudocode would give an answer.
- Ecosystem strings are compared byte-exactly, so `Debian` does not match `Debian:12`.
- The license files of `libfuzzer-sys` were not inspected (crates.io metadata only).
