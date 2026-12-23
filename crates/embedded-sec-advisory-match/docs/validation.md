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
cargo run --example match_inventory
cd fuzz && cargo +nightly fuzz run version_parse -- -max_total_time=300
```

## Hardware validation plan

Pure logic, no peripherals. On an ESP32-S3, match a `const` advisory table in flash against
a small inventory, compare the summary with a host run of the same data, and measure time
and stack use.

## Authored tests

- Unit, `error.rs`: `Display` text and error sources.
- Unit, `semver.rs`: §9 and §10 examples, every malformed-version error, `u64` and length
  boundaries, long numeric identifiers, build metadata.
- Unit, `record.rs`: range type mapping, package naming, `const` construction.
- Unit, `range.rs`: the `"0"` and `*` special values, events at the same version, repeated
  `introduced`, several limits, structural errors.
- Unit, `matcher.rs`: evidence, exact work-budget costs, buffer capacities 0 and 2,
  saturating counters.
- `tests/semver_precedence.rs`: all §11 orderings over every pair. Property tests: agreement
  with an independent model, total order consistent with `Eq`, `PartialOrd` and `Hash`,
  round trip, no panics.
- `tests/osv_evaluation.rs`: the SemVer-evaluable schema examples, versions equal to
  `introduced`, `fixed`, `last_affected` and `limit`, unsorted events. Property tests:
  agreement with a step-by-step transcription of the schema algorithm, reported bounds
  enclose the version, no panics.
- `tests/matching.rs`: several ranges, wildcard and package-less entries, entries without
  ranges, every `Indeterminate` reason, withdrawn handling, summary counts, buffer overflow, caller stop,
  work budget.
- Fuzz, `version_parse`: parse two versions, check ordering symmetry and consistency with
  range evaluation.

## Static review (independent)

Reviewer: reviewer-30. Date: 2026-12-23. Reading only; nothing was compiled or executed.

Checked: every source, test, example, fuzz and documentation file; the "Evaluation" section
and event rules of OSV schema 1.9.3; the tie order in `osv/impact.py` (google/osv.dev);
SemVer 2.0.0 §2, §9, §10 and §11 (semver.org); the proptest 1.12.0
source for the strategy types; hand-derived test values and work-budget costs.

Fixes:

- `src/range.rs`: `last_affected X` was always ordered after `introduced X`. For
  `introduced 0, last_affected X, introduced X, last_affected Y`, versions above `X` up to `Y`
  were reported as not affected. Record order now decides every tie.
- `src/matcher.rs`: an entry naming the package without ranges and versions gave
  `NotAffected`; it is now `Indeterminate(NoVersionData)`.
- `src/matcher.rs`: a malformed package version compared only with listed versions gave
  `NotAffected`, contrary to the README; it is now `Indeterminate(Invalid(..))` in SemVer
  ecosystems, and in every ecosystem if it is empty.
- `src/matcher.rs`: `1.0.0+build` did not match a listed `1.0.0` in SemVer ecosystems.
- `src/matcher.rs`: comparisons of long inventory strings were not charged to the budget.
- `Indeterminate::range_index` and `range_type` became `Option`, for entries without a range.
- Tests and documentation were adapted. The property-test reference had the same tie rule as
  the code, so it could not have found the first defect.

Open issues:

- Differently normalized names give `NotApplicable`, without any finding. This is
  documented, but it remains a way to miss a vulnerable package. (The reviewer also listed
  `Debian` and `Debian:12` here; the coordinator changed that case afterwards, see below.)
- In other ecosystems, listed versions are compared byte-exactly (`1.0` is not `1.0.0`).
- Any `withdrawn` value counts, even a timestamp in the future.

## Change after the review (coordinator, 2026-12-23)

Ecosystem strings that differ only by a `:` suffix on one side now give
`Indeterminate(EcosystemSuffix)` instead of `NotApplicable`. OSV schema 1.9.3 makes the
suffix optional for several ecosystems, so the two sides may mean the same package. For
ecosystems where the missing suffix has a fixed meaning (`Homebrew`) this is over-cautious.
One integration test added. Independently reviewed afterwards, see below; nothing was compiled
or executed.

## Review of the change after the review (reviewer-38, 2026-12-23)

Reading only; nothing was compiled or executed. Validation remains **NOT_RUN**.

Checked: `may_name`, `has_suffix`, the control flow in `evaluate_pair`, exhaustive matches, the
tests and the documentation, and every ecosystem row of OSV schema 1.9.3 that mentions a suffix.

- An undecided entry always takes precedence over `NotAffected`, and an exact entry is still
  evaluated after it. No panic path: the code only uses `strip_prefix` and `starts_with`.
- Nested suffixes work: `Ubuntu:22.04` and `Ubuntu:22.04:LTS`, or `FreeBSD:ports` and
  `FreeBSD:ports:14.3`, are indeterminate.
- Fixed: `package_identity_is_exact` still expected `NotApplicable` for `crates.io:other`
  against `crates.io`, which the change made indeterminate. The test would have failed.
- Added: test `ecosystem_suffix_does_not_hide_other_entries`; a README limitation.

Open:

- Two different suffixes give `NotApplicable` without a finding even where they concern the same
  system. `Ubuntu:Pro:18.04:LTS` names fixes for 18.04 that a system recorded as
  `Ubuntu:18.04:LTS` may lack. An empty suffix (`Debian:`) does not match `Debian:12` either.
