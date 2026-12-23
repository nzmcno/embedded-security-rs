# embedded-sec-advisory-match

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Answers "which of these packages, at these versions, are named by these advisories?"
offline and without allocation. The caller supplies the package inventory and the advisory
records, modelled on the [OSV schema](https://ossf.github.io/osv-schema/). Intended for
**authorized** defensive supply-chain review of firmware and tooling.

Versions are compared with SemVer 2.0.0 precedence. When an ordering is not implemented or
the data is malformed, the result is `Indeterminate` with a reason, never a guess.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no additional API in 0.1.0 |
| `std` | no | Reserved; implies `alloc` |

## Example

```rust,ignore
use core::ops::ControlFlow;
use embedded_sec_advisory_match::*;

let events = [Event::Introduced("0"), Event::Fixed("1.0.2")];
let ranges = [Range::new(RangeType::Semver, &events)];
let affected = [Affected::new(Package::new("crates.io", "demo"), &ranges, &[])];
let advisories = [Advisory::new("TEST-0001", &affected)];
let inventory = [PackageVersion::new("crates.io", "demo", "1.0.1")];

let summary = match_inventory(&inventory, &advisories, &MatchConfig::new(), |finding| {
    // finding.advisory_id == "TEST-0001", finding.fixed_hint() == Some("1.0.2")
    ControlFlow::Continue(())
});
assert!(summary.is_complete());
```

Use `collect_findings` with a `FindingBuffer<N>` for fixed-capacity storage,
`evaluate_advisory` for a single pair, and `evaluate_semver_events` for a single range. See
`examples/match_inventory.rs`.

## What each range type gives

| Range | Result |
|---|---|
| `SEMVER` | Evaluated with SemVer 2.0.0 precedence |
| `ECOSYSTEM`, ecosystem listed in `MatchConfig::semver_ecosystems` (default `crates.io`, `npm`, `Go`, `SwiftURL`) | Evaluated with SemVer 2.0.0 precedence |
| `ECOSYSTEM`, any other ecosystem | `Indeterminate(UnsupportedEcosystemOrdering)` |
| `GIT` | `Indeterminate(GitRange)` |
| Any other type | `Indeterminate(UnknownRangeType)` |
| Malformed package or event version, no `introduced`, or both `fixed` and `last_affected` | `Indeterminate(Invalid(..))` |

A version enumerated in `versions` is affected whatever the ranges give. The comparison is
byte-exact; for ecosystems in `MatchConfig::semver_ecosystems`, versions that differ only in
build metadata are also equal. For entries without ranges:

| Entry | Result if no listed version matches |
|---|---|
| No `versions` either | `Indeterminate(NoVersionData)` |
| Package version empty, or not SemVer in a listed ecosystem | `Indeterminate(Invalid(..))` |
| Otherwise | `NotAffected` |

Withdrawn advisories are skipped unless `MatchConfig::with_withdrawn(true)` is set.

## Resource use (estimates, not measurements)

| Item | Estimate |
|---|---|
| `FindingBuffer<N>` | about 80 bytes per slot on 32-bit targets |
| Stack | a few parsed versions of about 48 bytes each on 32-bit targets |
| Time | proportional to packages × advisories, plus the events and listed versions of matching entries |

No heap, no recursion, no `unsafe`. `MatchConfig::work_budget` (default 1 000 000 units)
bounds one call; strings longer than 256 bytes cost extra units. Large jobs need a larger
budget: 500 packages against 10 000 advisories is already 5 million pairs.

## Limitations and unsupported cases

- **No JSON parsing.** The caller maps OSV JSON to the borrowed records.
- Always check `Summary::stop`. After an early stop, packages without findings have not
  been shown to be unaffected.
- Only SemVer precedence is implemented. PEP 440, Debian, RPM, Maven, RubyGems and other
  orderings are not. A range that starts at `"0"` and never ends is also `Indeterminate`
  for those ecosystems.
- Parsing is strict SemVer: no `v` prefix, exactly three core numbers, each fitting in
  `u64`, at most 256 bytes. Strip the `v` from Go module versions; Go toolchain versions
  such as `1.20` are `Indeterminate`.
- Ecosystem and package names are compared byte-exactly and names are not normalized. A
  mismatch gives no finding, so make sure both sides use the same spelling. The one
  exception: if only one side has a `:` suffix (`Debian` and `Debian:12`), the result is
  `Indeterminate(EcosystemSuffix)`. Two different suffixes (`Debian:11` and `Debian:12`) do
  not match and give no finding, even if they concern the same release (`Ubuntu:18.04:LTS`
  and `Ubuntu:Pro:18.04:LTS`) or one is empty (`Debian:` and `Debian:12`).
- Outside `MatchConfig::semver_ecosystems`, listed versions are compared byte-exactly: if an
  entry lists only `1.0` and no ranges, `1.0.0` is `NotAffected`. Listed strings that are
  not SemVer, such as the Git tag `v1.0.0`, are compared byte-exactly in every ecosystem.
- `fixed_hint` is not checked against other ranges or advisories, and is absent for matches
  through `versions`.
- `limit` bounds decide the match but are not part of the reported bounds.
- Any `withdrawn` value counts as withdrawn; timestamps are not parsed.
- Advisory data is not authenticated.

## Reused crates vs. new code

All new code, no runtime dependencies. Evaluated: `semver` (needs `alloc`; its `Ord` also
compares build metadata), `sver` (ignores pre-releases when ordering; MulanPSL-2.0),
`ww_version` (wire format without an ordering), `osv`, `osv-types`, `osv-db`, `rustsec`,
`shieldbom-core` and `fleetreach-npm` (host crates). See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
