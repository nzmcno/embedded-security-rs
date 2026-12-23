# reviewer-30: independent static review

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts
of the repository were run; no state-changing git commands. Compile judgements are estimates.

Assigned crate: `embedded-sec-advisory-match`. All files in `src/`, `tests/`, `examples/`,
`fuzz/` and `docs/`, the manifests, README and notices were read.

## Definite errors fixed

No compile error was found. Line numbers refer to the version before the review.

| File:line | Issue | Fix |
|---|---|---|
| `src/range.rs:99` | False negative. `last_affected X` was always sorted after `introduced X`, so `introduced 0, last_affected 1.0.0, introduced 1.0.0, last_affected 2.0.0` reported `1.5.0` as not affected. A stable sort, as in `osv/impact.py` of google/osv.dev, gives affected. | Record order decides all ties. |
| `src/matcher.rs:494` | False negative. An entry that names the package but has no ranges and no versions gave `NotAffected` without any evidence. | `Indeterminate(NoVersionData)`. |
| `src/matcher.rs:486` | False negative. With only `versions` in the entry, a malformed package version (`v1.0.0`, or empty) gave `NotAffected`; the README promises `Indeterminate` for malformed versions. | `Indeterminate(Invalid(PackageVersion(..)))` in SemVer ecosystems; for an empty version in every ecosystem. |
| `src/matcher.rs:487` | False negative. In SemVer ecosystems `1.0.0+build` did not match a listed `1.0.0`, although ranges treat them as equal. | Listed versions are also compared by precedence there. |
| `src/matcher.rs:451,486` | Name, ecosystem and version comparisons cost one unit whatever their length, so the budget did not bound the work. | One more unit per full 256 bytes of the inventory strings. Costs for shorter strings are unchanged. |
| `tests/osv_evaluation.rs:144` | The reference in the property test used the same `last_affected` rule as the code, so it could not detect the first defect. | Plain stable sort by version. |

API change: `Indeterminate::range_index` and `range_type` are now `Option`, because an entry
can be undecidable without any range. `IndeterminateReason::NoVersionData` is new. No other
crate in the repository uses this one. New tests cover each fix; the README, design,
changelog and specification were updated.

## Checked without findings

- OSV evaluation: `limit` (exclusive, any one suffices, `*` anywhere in the string means
  infinity, not part of the walk), `introduced: "0"`, repeated `introduced`, unsorted events.
  The state after the walk equals the last applicable event, so the single scan is correct.
- SemVer: core numbers above `u64` are errors and become `Indeterminate`; numeric
  pre-release identifiers of any length compare correctly by length, then bytes; leading
  zeros, empty identifiers and build metadata follow the specification. `Hash` agrees with `Eq`.
- Budget: parsing is limited to 256 bytes per charged unit. A range is scanned at most twice
  per charge, a constant factor. The caller's `semver_ecosystems` list is not charged.
- `FindingBuffer::iter`: both lifetimes are named in the bounds (`&Finding<'a>`, `'_`), so
  the edition 2021 capture rules are met. Expected to compile.
- Strategy types in `tests/osv_evaluation.rs`: checked against the proptest 1.12.0 source
  (`select` takes `Into<Cow<'static, [T]>>`, `Vec<T>` is `Shuffleable`, `vec` takes
  `Into<SizeRange>`). Expected to compile.
- Panics on input: none found.

## Open

- An ecosystem or name that is spelled differently (`Debian` and `Debian:12`, names that are
  not normalized) gives `NotApplicable` and no finding. Documented and tested as intended, so
  not changed. Reporting an ecosystem that differs only by a `:suffix` as `Indeterminate`
  would be safer; this is a design decision.
- Outside SemVer ecosystems, listed versions are compared byte-exactly, and in every
  ecosystem listed strings that are not SemVer (Git tags such as `v1.0.0`) are too.
- `introduced X, introduced Y` followed by their upper bounds, with a tie, is ambiguous in the
  schema; record order decides, as in osv.dev.
- Any `withdrawn` value counts as withdrawn, also a future timestamp (no clock).
- `reports/agent-32.md` still describes the old tie rule; it is outside the assigned files.

Compile confidence (estimate, not a compilation result): **high**.
