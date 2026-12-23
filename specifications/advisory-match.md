# Specification: embedded-sec-advisory-match

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-32 |

## Problem

Defensive supply-chain review of firmware and tooling needs to answer, offline and
deterministically, "which of these packages at these versions are named by these
advisories?". The OSV schema (https://ossf.github.io/osv-schema/) is the common
interchange format for advisories (RustSec, GHSA, Go, PyPI, ...). Answering the question
correctly needs (1) a SemVer 2.0.0 precedence implementation and (2) the OSV range
evaluation algorithm, including the `introduced: "0"` sentinel, `fixed` (exclusive) versus
`last_affected` (inclusive) bounds and `limit` events. Wrong answers in either direction are
harmful: false negatives hide vulnerable components, false positives waste triage time.
This package provides a bounded, allocation-free matcher over caller-supplied, already
structured records, and reports `Indeterminate` instead of guessing whenever an ordering is
not implemented (GIT ranges, non-SemVer ecosystems, malformed data).

## Non-goals

- No network access, no database download or synchronisation, no OSV API client.
- No JSON parsing in the core. Callers (typically a host tool) map OSV JSON to the borrowed
  record structs. An optional `serde` feature is **not** shipped in 0.1.0 (see Dependencies).
- No ecosystem-specific version orderings other than SemVer 2.0.0 precedence (no PEP 440,
  Debian, RPM, Maven, RubyGems, Alpine orderings). Those yield `Indeterminate`.
- No Git commit-graph evaluation (`GIT` ranges yield `Indeterminate`).
- No severity scoring; an optional opaque severity string is passed through untouched.
- No package-name normalisation (e.g. PEP 503); names and ecosystems are compared
  byte-exactly.

## Evidence of gap

Checked 2026-12-23 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `osv`,
`osv schema`, `vulnerability matcher`, `semver no_std`, `advisory match`,
`sbom vulnerability`), per-crate records and `/dependencies`, and published sources where
noted. Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| osv | 0.3.0 | https://crates.io/crates/osv , https://github.com/gcmurphy/osv | OSV schema types + API client | Non-optional `serde_json`, `chrono`, `lazy-regex` dependencies (crates.io dependency list); std/alloc-based owned types; range evaluation not verified to exist | Apache-2.0 |
| osv-types | 0.1.1 | https://crates.io/crates/osv-types | Serde types for OSV objects | Non-optional `serde_json`, `chrono`, `strum`; types only | MIT OR Apache-2.0 |
| osv-db | 0.6.3 | https://crates.io/crates/osv-db | Sync/query OSV database | Non-optional `tokio`, `reqwest`, `zip`, `tempfile` (host-only); whether it evaluates ranges was not inspected | MIT OR Apache-2.0 |
| semver | 1.0.28 | https://crates.io/crates/semver , local source `~/.cargo/registry/src/*/semver-1.0.28` | Cargo-flavour SemVer parse/compare | `src/lib.rs` has unconditional `extern crate alloc` (needs a global allocator even without `std`); identifiers use a custom heap representation with `unsafe` (`src/identifier.rs`); `Version` derives `Ord`/`Eq` **including build metadata** (`src/lib.rs` line 157, `BuildMetadata: Ord` in `src/impls.rs`), which deviates from SemVer 2.0.0 §10/§11 where build metadata is ignored for precedence. `rust-version` 1.68 (fits) | MIT OR Apache-2.0 |
| sver | 0.2.2 | https://crates.io/crates/sver (published source read) | `no_std`, allocation-free ordering of dotted versions | Not SemVer precedence: pre-release and build suffixes are ignored when ordering; depends on `itoa` and `thiserror`; license not on the permissive allow-list | MulanPSL-2.0 |
| ww_version | 0.1.1 | https://crates.io/crates/ww_version (published source read) | SemVer wire format for no_std | Derives equality only, no ordering; no OSV evaluation | MIT |
| rustsec | 0.34.1 | https://github.com/rustsec/rustsec | RustSec advisory DB client | `rust-version` 1.88 exceeds the 1.81 floor; host-oriented client for one database | Apache-2.0 OR MIT |
| shieldbom-core | 0.3.9 | https://crates.io/crates/shieldbom-core | SBOM parsing and vulnerability matching for embedded software | Host-only: `reqwest`, `rusqlite`, `tokio`, `clap`, `anyhow` | Apache-2.0 |
| fleetreach-npm | 1.7.0 | https://crates.io/crates/fleetreach-npm (one of a family per ecosystem) | npm lockfile and OSV matching | `rust-version` 1.97, no `no_std` attribute, `serde_json` | MIT OR Apache-2.0 |

Decision **CREATE**: no candidate is `no_std` without an allocator *and* implements OSV
range evaluation. The `semver` crate was rejected for WRAP because it requires `alloc`,
contains `unsafe`, and its `Ord`/`Eq` include build metadata (we would have to re-implement
precedence anyway). SemVer 2.0.0 parsing and precedence are implemented in-house from the
specification text (https://semver.org/spec/v2.0.0.html, §2, §9, §10, §11 and the BNF).

## Public API (sketch)

```rust,ignore
// semver
pub const MAX_VERSION_LEN: usize = 256;
pub struct Version<'a>;                // borrowed, Copy; Eq/Ord/Hash = SemVer precedence
impl<'a> Version<'a> {
    pub fn parse(input: &'a str) -> Result<Self, VersionError>;
    // major, minor, patch, pre, build, is_prerelease, as_str
    pub fn cmp_precedence(&self, other: &Version<'_>) -> Ordering;
}

// records (borrowed, const-constructible)
pub enum Event<'a> { Introduced(&'a str), Fixed(&'a str), LastAffected(&'a str), Limit(&'a str) }
pub enum RangeType<'a> { Semver, Ecosystem, Git, Other(&'a str) }
pub struct Range<'a> { range_type, events: &'a [Event<'a>] }
pub struct Package<'a> { ecosystem: &'a str, name: &'a str }
pub struct Affected<'a> { package: Option<Package<'a>>, ranges: &'a [Range<'a>], versions: &'a [&'a str] }
pub struct Advisory<'a> { id, aliases, withdrawn: Option<&'a str>, affected, severity: Option<&'a str> }
pub struct PackageVersion<'a> { package, version: &'a str }

// range evaluation (OSV "Evaluation" section)
pub fn evaluate_semver_events<'a>(events: &[Event<'a>], version: &Version<'_>) -> Result<RangeVerdict<'a>, Error>;
pub enum RangeVerdict<'a> { Affected(RangeHit<'a>), NotAffected, OutsideLimits }
pub struct RangeHit<'a> { introduced: &'a str, upper: Option<UpperBound<'a>> }
pub enum UpperBound<'a> { Fixed(&'a str), LastAffected(&'a str) }

// matching
pub struct MatchConfig<'c> { include_withdrawn: bool, semver_ecosystems: &'c [&'c str], work_budget: u64 }
pub enum Verdict<'a> { NotApplicable, Withdrawn, Affected(Evidence<'a>), NotAffected, Indeterminate(Indeterminate<'a>) }
pub fn evaluate_advisory<'a>(advisory: &Advisory<'a>, item: &PackageVersion<'_>, config: &MatchConfig<'_>) -> Result<Verdict<'a>, WorkBudgetExhausted>;
pub fn match_inventory<'a, F: FnMut(&Finding<'a>) -> ControlFlow<()>>(inventory, advisories, config, on_finding: F) -> Summary;
pub fn collect_findings<'a, const N: usize>(inventory, advisories, config, &mut FindingBuffer<'a, N>) -> Summary;
```

## Input/output formats

Input: borrowed record structs mirroring OSV fields `id`, `aliases`, `withdrawn`,
`affected[].package{ecosystem,name}`, `affected[].ranges[]{type,events}`,
`affected[].versions[]`, plus an optional opaque severity string. Inventory: slice of
`(ecosystem, name, version)` triples.

Output: per (package, advisory) pair, a `Finding` for `Affected` or `Indeterminate`
verdicts carrying package index, advisory index and id, severity pass-through, the matched
`affected`/`range` indices, the range type, the introduced bound (possibly `"0"`), the
upper bound (`fixed` or `last_affected`) and a fixed-version hint. A `Summary` carries
saturating counters and an optional stop reason.

### Evaluation semantics (OSV schema 1.9.3, "Evaluation" section, cited not copied)

- Entries without a `package` object (Git-only entries) never name an inventory package.
- A package is affected by an advisory if, for any `affected` entry whose package matches
  (exact ecosystem string, exact name or wildcard name `*`), the version is in the
  `versions` list or within any range. The list is compared byte-exactly and, for ecosystems
  in `MatchConfig::semver_ecosystems`, also by SemVer precedence.
- If the names match but only one ecosystem string has a `:` suffix (`Debian` and
  `Debian:12`), the entry is `Indeterminate(EcosystemSuffix)` and is not evaluated further.
- A matching entry with neither ranges nor versions is `Indeterminate(NoVersionData)`. A
  matching entry with versions but no ranges is `Indeterminate(Invalid(..))` if nothing
  matches and the package version is empty, or is not SemVer in a listed ecosystem.
- Range: if limit events exist and the version is not below at least one of them, the
  range does not match (`OutsideLimits`). A `limit` containing `*` is infinity.
- Otherwise the events are processed in sorted order: `introduced` with `v >= e` sets
  vulnerable; `fixed` with `v >= e` clears; `last_affected` with `v > e` clears.
  The crate evaluates this without sorting: the result equals the state set by the
  greatest *applicable* event under the sort key; it scans once for that maximum (O(n),
  no buffer). `introduced: "0"` sorts before every version.
- Events at the same version (the schema's pseudocode does not define their order; crate
  decision): record order, as in a stable sort. So `introduced X, fixed X` is empty,
  `introduced X, last_affected X` affects only `X`, and `introduced X` recorded after
  `fixed X` or `last_affected X` is affected again from `X`. `osv/impact.py` in
  google/osv.dev also sorts stably by version alone.
- Reported "why": the deciding `introduced` event and the smallest `fixed`/`last_affected`
  event sorting after it. The fixed-version hint is that event's version if it is `fixed`.

### Ecosystem orderings

`SEMVER` ranges always use SemVer 2.0.0 precedence. `ECOSYSTEM` ranges use it only when the
affected package's ecosystem string is in `MatchConfig::semver_ecosystems`; otherwise the
range is `Indeterminate(UnsupportedEcosystemOrdering)`. Default list (caller-overridable):

| Ecosystem | Evidence (2026-12-23) |
|---|---|
| `crates.io` | Cargo uses SemVer. Nuance: the `semver` crate breaks precedence ties by build metadata, but a registry index must not hold two versions that differ only in build metadata (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Version uniqueness"), so the orderings agree on published versions. |
| `npm` | node-semver implements SemVer 2.0.0; `compare` ignores build metadata and `compareBuild` is the separate build-aware comparison (https://github.com/npm/node-semver). |
| `Go` | golang.org/x/mod/semver follows SemVer 2.0.0 apart from requiring a `v` prefix and accepting `vX` and `vX.Y` (https://pkg.go.dev/golang.org/x/mod/semver). `SEMVER` ranges carry no `v`; callers strip it from inventory versions. |
| `SwiftURL` | OSV schema ecosystem table: versions are Git tags that conform to SemVer 2.0. |

osv.dev maps all four to its SemVer helper (`osv/ecosystems/_ecosystems.py`). It also maps
`Bitnami`, `Docker Hardened Images` and `Julia` there; these are not in the default list
because their own documentation was not checked. All other ecosystems are `Indeterminate`
for `ECOSYSTEM` ranges.

## Invariants

- No panics on any input; no `unsafe`; no allocation; no recursion.
- `Version` can only be built by `parse`, so numeric pre-release identifiers never carry
  leading zeros, which makes length-then-bytes comparison equal to numeric comparison for
  arbitrarily long identifiers.
- `Version` `Eq`, `Ord` and `Hash` are all defined on SemVer precedence (build metadata
  ignored), so they are mutually consistent.
- Evaluation never returns `Affected`/`NotAffected` for an ordering it does not implement.
- Withdrawn advisories never produce findings unless `include_withdrawn` is set.

## Resource limits

- `MAX_VERSION_LEN = 256` bytes per version string (crate decision; node-semver's
  `MAX_LENGTH` is also 256).
- Range evaluation: two passes over the events, each event parsed at most twice; O(events
  × version length) time, O(1) stack (a few parsed versions, about 48 bytes each on 32-bit
  targets, estimate).
- `match_inventory`: work charged in abstract units (1 per inventory entry, 1 per pair, 1 per
  affected entry visited, `events + 1` per range, `versions.len()` per versions list, plus
  one per full 256 bytes of inventory ecosystem and name per entry visited, and of inventory
  version per listed version); stops
  with `StopReason::WorkBudgetExhausted` when `work_budget` (default 1 000 000) would be
  exceeded.
- `FindingBuffer<N>`: `N × size_of::<Option<Finding>>()`, about 80 bytes per slot on 32-bit
  targets (estimate, not measured).

## Error model

- `VersionError` (`Empty`, `TooLong`, `CoreComponentCount`, `EmptyIdentifier(part)`,
  `InvalidCharacter(part)`, `LeadingZero(part)`, `NumericOverflow(part)`).
- `Error` (`PackageVersion(VersionError)`, `EventVersion { index, error }`,
  `NoIntroducedEvent`, `FixedAndLastAffected`): invalid range data. At the matcher level it
  becomes `IndeterminateReason::Invalid(Error)`, never a guess.
- `WorkBudgetExhausted` is a separate unit type, because it says nothing about the data.
- `VersionError` and `Error` are `#[non_exhaustive]`. All are `Copy`, `Display` and
  `core::error::Error`.

## Dependencies / features

Zero runtime dependencies. Features `alloc` and `std` are reserved and add no API. JSON
decoding is not included: serde 1.0.230 and serde_json 1.0.157 declare
`rust-version = "1.71"` (local registry source) and would fit the MSRV, but the records
borrow nested slices (`&'a [Event<'a>]`), which a deserializer cannot produce without
allocating. It would need an owned mirror of every record type; left to a separate package.
Dev: `proptest = "1"` (host only). Fuzz: `libfuzzer-sys = "0.4"` (separate package).

## Licensing rationale

Independently authored from the SemVer 2.0.0 text (CC BY 3.0 specification; only
paraphrased, examples quoted as test vectors) and the OSV schema documentation (Apache-2.0
repository ossf/osv-schema; algorithm paraphrased). No code copied from `semver`,
node-semver, osv-scalibr or osv.dev. Package license MIT OR Apache-2.0.

## Threat model

Inputs (inventory and advisory records) may be adversarial: very long strings, huge numeric
components, many events, unsorted or contradictory events, aliasing slices. Mitigations:
length cap, checked arithmetic, bounded scans, work budget, typed errors, `Indeterminate`
for unsupported or invalid data. Output reveals only package names/versions supplied by
the caller; no identifiers of people or devices are processed. Matching quality depends on
the supplied records; the crate does not authenticate advisory data (callers should verify
provenance, e.g. with `embedded-sec-artifact-digest`).

## Synthetic examples

- `introduced "0", fixed "1.0.2"`: `1.0.1` affected (hint `1.0.2`), `1.0.2` not affected.
- `introduced "1.0.0", fixed "1.0.2", introduced "3.0.0", fixed "3.2.5"`: `3.1.0` affected
  via `introduced 3.0.0`, upper `fixed 3.2.5`; `2.0.0` not affected.
- `introduced "0", last_affected "2.1.214"` (`ECOSYSTEM`, ecosystem `npm`): `2.1.214`
  affected, `2.1.215` not affected.
- `introduced "0", last_affected "1.0.0", introduced "1.0.0", last_affected "2.0.0"`: `1.5.0`
  affected.
- `GIT` range → `Indeterminate` with reason `GitRange`; `ECOSYSTEM` range for `PyPI` →
  reason `UnsupportedEcosystemOrdering`.

## Acceptance cases

1. All §11 precedence chains hold, including build metadata ignored (§10).
2. All OSV schema examples (unfixed, fixed, multiple range, last_affected vs fixed).
3. Boundaries: version == introduced (affected), == fixed (not), == last_affected
   (affected), == limit (outside), pre-release just below fixed (affected).
4. Unsorted events at distinct versions give the same verdict as sorted ones; events at the
   same version follow the documented tie rule.
5. Malformed package/event versions → typed errors; matcher → `Indeterminate(Invalid)`.
6. `GIT`, unknown range type, unsupported ecosystem → `Indeterminate`; versions-list match
   still wins (OR semantics).
7. Withdrawn excluded by default, included with the flag; summary counts.
8. Work budget and caller stop are honoured; buffer overflow counted.
9. Property tests: precedence is a total order consistent with `Eq`/`Hash`; parse and
   evaluation never panic. Fuzz target on the parser.

## Validation status
NOT_RUN.
