# Design

## Problem

Deterministic, policy-driven evaluation of supplied GATT security metadata on
`no_std` targets. See `../../../specifications/ble-gatt-audit.md`.

## Non-goals

No GATT client/server, no connections or probing, no vendor UUID lists, no
SMP analysis, no descriptor-permission analysis.

## Evidence of gap (links, date checked)

Checked 2026-12-19:

- `trouble-host` 0.8.0 — https://docs.rs/trouble-host — server definitions with permissions; no audit.
- `btleplug` 0.13.6 — https://crates.io/crates/btleplug — desktop client exposing property flags; no audit.
- `ble-doctor` 0.3.3 — https://docs.rs/ble-doctor/latest/ble_doctor/ — host CLI ("is not a library") with active probes.
- `gatt` 0.3.0-alpha.1, `bluer` 0.17.4 — GATT server / BlueZ bindings; no audit.

Negative results are not proof of absence.

## Public API

`audit(services, characteristics, policy, &mut Findings<N>) -> AuditSummary`;
`Policy` (builder + pub fields), `Characteristic`, `Properties`,
`SecurityRequirement`, `Uuid`; `Finding`, `FindingKind`, `Severity`, `Access`.

## Input/output formats

Properties octet per Core Vol 3 Part G §3.3.1.1. UUIDs as numbers; 16-bit
aliases expand against the Base UUID for matching. Findings in input order:
service-level review findings first, then per characteristic (read checks,
write checks, property checks).

## Invariants

- `summary.emitted == recorded + summary.dropped` for the call.
- Deterministic output for identical input.
- Authentication implies encryption for policy purposes (inconsistency is
  reported as Info).

## Resource limits (estimates)

See README. `Policy` is a few slices plus flags (~40 octets on 32-bit).

## Error model

Infallible. Buffer exhaustion is reported via `dropped`. Invalid metadata
(key sizes) becomes findings.

## Dependencies and features

None. `alloc`/`std` reserved.

## Threat model

Metadata may originate from an untrusted device; evaluation is bounded and
panic-free. Findings carry no exploitation guidance. UUIDs are not personal
data, so `Debug` is derived.

## Open questions

- Separate notify/indicate requirement from read requirement?
- Evaluate CCCD / descriptor permissions when supplied?
- Should key-size-below-policy for non-sensitive characteristics be opt-in?
