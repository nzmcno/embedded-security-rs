# Design

Full specification: `../../../specifications/advisory-match.md`.

## Problem

Decide offline whether packages at given versions are named by supplied OSV-style
advisories, with bounded work and no allocation, and say so explicitly when the answer
cannot be determined.

## Non-goals

JSON parsing, network access, advisory synchronisation, version orderings other than SemVer
2.0.0, commit-graph evaluation, severity scoring, name normalisation, authentication of
advisory data.

## Evidence of gap (links, date checked)

Checked 2026-12-23; the full table is in the specification. No candidate found is `no_std`
without an allocator and evaluates OSV ranges. Negative search results are not proof of
absence.

## Public API

- `Version`: borrowed SemVer version; `Eq`, `Ord` and `Hash` follow precedence.
- `Advisory`, `Affected`, `Range`, `RangeType`, `Event`, `Package`, `PackageVersion`:
  borrowed records with `const` constructors.
- `evaluate_semver_events` → `RangeVerdict`: one range.
- `evaluate_advisory` → `Verdict`: one advisory and one package version.
- `match_inventory` (callback) and `collect_findings` (`FindingBuffer<N>`) → `Summary`.

## Range evaluation

The schema sorts the events, walks them, and sets or clears a flag at each event that
applies to the version: `introduced` and `fixed` apply from their version on,
`last_affected` applies above its version. The final flag depends only on the last
applicable event, so one scan for that event gives the same result without a buffer. A
second scan finds the first `fixed` or `last_affected` event after it for the report.
`limit` events are checked separately, as in the schema.

### Events at the same version

The schema's pseudocode sorts by version and does not say how ties are ordered. This crate
uses record order, as a stable sort would.

| Record | Result |
|---|---|
| `introduced X, fixed X` | nothing affected |
| `fixed X, introduced X` | affected again from `X` |
| `introduced X, last_affected X` | only `X` affected |
| `last_affected X, introduced X` | affected from `X` on |

`osv/impact.py` in google/osv.dev also uses a stable sort keyed on the version alone. A
fixed rule of `introduced` before `fixed` was rejected: for the adjacent intervals
`introduced 0, fixed X, introduced X, fixed Y` it would report `X` up to `Y` as unaffected.
Always placing `last_affected` after `introduced` was removed for the same reason: for
`introduced 0, last_affected X, introduced X, last_affected Y` it reported the versions above
`X` up to `Y` as unaffected.

## Enumerated versions and entries without ranges

A listed version matches byte-exactly or, for an ecosystem in
`MatchConfig::semver_ecosystems`, by SemVer precedence, so `1.0.0+a` matches a listed `1.0.0`.
An entry that names the package but has neither ranges nor versions is `Indeterminate`: the
schema's pseudocode returns false for it, but it carries no evidence that a version is
unaffected. The same holds for an entry with only `versions` if the package version is empty,
or is not SemVer in a listed ecosystem.

An entry whose ecosystem differs from the package's only by a `:` suffix on one side is
`Indeterminate(EcosystemSuffix)`; its ranges and versions are not evaluated.

## Default SemVer ecosystems

| Ecosystem | Evidence (2026-12-23) |
|---|---|
| `crates.io` | Cargo uses SemVer. The `semver` crate additionally orders by build metadata, but a registry index must not hold two versions that differ only in build metadata (https://doc.rust-lang.org/cargo/reference/registry-index.html, "Version uniqueness"). |
| `npm` | node-semver implements SemVer 2.0.0; `compare` ignores build metadata and `compareBuild` is separate (https://github.com/npm/node-semver). |
| `Go` | `golang.org/x/mod/semver` follows SemVer 2.0.0 apart from the `v` prefix and the `vX` and `vX.Y` shorthands (https://pkg.go.dev/golang.org/x/mod/semver). |
| `SwiftURL` | The OSV schema says versions are Git tags conforming to SemVer 2.0. |

osv.dev maps all four to its SemVer helper (`osv/ecosystems/_ecosystems.py`). It also maps
`Bitnami`, `Docker Hardened Images` and `Julia` there; these are left out because their own
documentation was not checked. Callers can replace the list.

## Invariants

- `Version` exists only as the result of a successful parse, so numeric pre-release
  identifiers have no leading zeros and compare by length, then bytes.
- An ordering that is not implemented never yields `Affected` or `NotAffected`.
- Ranges are checked before `versions` of the same entry, only so that a match can report
  bounds. A listed version still wins over a range that cannot be evaluated.
- `NotAffected` requires version data in every entry that names the package.

## Resource limits (estimates)

`MAX_VERSION_LEN` is 256 bytes. The work budget charges one unit per inventory entry, pair,
`affected` entry visited, range, event and listed version. A unit covers comparing or parsing
up to 256 bytes; longer inventory ecosystems, names and versions cost one more unit per full
256 bytes for each comparison. Versions are parsed only up to `MAX_VERSION_LEN`. The scan of
the caller's `semver_ecosystems` list is not charged.

## Error model

- `VersionError`: why a string is not SemVer.
- `Error`: invalid range data. At matcher level it becomes `IndeterminateReason::Invalid`.
- `WorkBudgetExhausted`: separate, because it says nothing about the data. In
  `match_inventory` it appears as `StopReason::WorkBudgetExhausted`.

## Dependencies and features

No runtime dependencies. `alloc` and `std` are reserved. JSON decoding is left out although
serde and serde_json (`rust-version = "1.71"`) would fit MSRV 1.81: the records borrow
nested slices, which a deserializer cannot produce without allocating, so it would need a
second, owned set of types.

## Threat model

Inventory and advisory data may be hostile: long strings, large numbers, many or
contradictory events. Lengths are capped before scanning, arithmetic is checked, loops are
bounded by the input and the budget, and invalid data becomes `Indeterminate`. An attacker
who controls the advisory records can still hide or invent matches; verify their origin
first.

## Open questions

- PEP 440 or Debian ordering as further built-in orderings.
- Owned records with JSON decoding for host tools, in a separate package.
- `introduced "0"` without an upper bound could be decided for any ecosystem without an
  ordering; it is `Indeterminate` in 0.1.0.
