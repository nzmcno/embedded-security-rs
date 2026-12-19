# Specification: embedded-sec-ble-gatt-audit

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-03 |

## Problem

During an authorized review of a BLE peripheral (own product, test unit,
supplier device under contract) an assessor has GATT metadata — service and
characteristic UUIDs, the characteristic properties octet, and the security
requirements the server enforces per attribute (from design documents, a
server definition or observed ATT error responses). The assessor needs a
deterministic, policy-driven evaluation that flags sensitive characteristics
reachable without encryption or authentication, write-without-response on
sensitive values, weak encryption key sizes and services the caller asked to
review (for example update/DFU services), with severities and a bounded
output buffer usable on a microcontroller.

## Non-goals

- No GATT client/server, no connection, no ATT requests, no probing writes.
  Input metadata is supplied by the caller.
- No built-in vendor UUID lists or vendor vulnerability claims. Which UUIDs are
  sensitive or need review is entirely caller policy.
- No pairing/SMP analysis.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | Relevant content | Missing |
|---|---|---|---|---|---|---|
| `trouble-host` | 0.8.0 | https://docs.rs/trouble-host | Apache-2.0 OR MIT | yes | GATT server definitions with per-attribute permissions | Builds servers; no policy evaluation/findings over metadata |
| `btleplug` | 0.13.6 | https://crates.io/crates/btleplug | MIT/Apache-2.0/BSD-3-Clause | no | Desktop GATT client exposing characteristic property flags | Host-only; no policy audit |
| `ble-doctor` | 0.3.3 | https://docs.rs/ble-doctor/latest/ble_doctor/ | MIT | n/a | Host CLI with SMP/pairing checks and GATT enumeration coverage | "is not a library"; host tool, active probing; not reusable no_std policy |
| `gatt` | 0.3.0-alpha.1 | https://crates.io/crates/gatt | not checked | not verified | GATT server | No audit |
| `bluer` | 0.17.4 | https://crates.io/crates/bluer | not checked | no (BlueZ/Linux) | Linux BlueZ bindings | Host-only; no audit |

crates.io queries 2026-12-19: "gatt", "gatt audit", "ble security".

Decision: **CREATE** (policy layer over caller-supplied metadata).

## Public API (sketch)

```rust,ignore
pub enum Uuid { Uuid16(u16), Uuid128(u128) }          // normalised comparison via Bluetooth Base UUID
pub struct Properties(u8);                             // Core Vol 3 Part G §3.3.1.1
pub struct SecurityRequirement { encryption, authentication, authorization, min_key_size: Option<u8> }
pub struct Characteristic { service, uuid, handle, properties, read, write }
pub struct Policy<'a> { sensitive_characteristics, sensitive_services, review_services,
                        min_key_size, require_authorization_for_sensitive,
                        flag_write_without_response_on_sensitive, flag_unencrypted_writes }
pub fn audit<const N: usize>(services: &[Uuid], characteristics: &[Characteristic],
                             policy: &Policy<'_>, out: &mut Findings<N>) -> AuditSummary;
```

## Input/output formats

- Characteristic properties octet (Core Spec Vol 3 Part G §3.3.1.1): 0x01
  Broadcast, 0x02 Read, 0x04 Write Without Response, 0x08 Write, 0x10 Notify,
  0x20 Indicate, 0x40 Authenticated Signed Writes, 0x80 Extended Properties.
- 16-bit UUIDs are aliases of the Bluetooth Base UUID
  `00000000-0000-1000-8000-00805F9B34FB` (Core Vol 3 Part B §2.5.1);
  comparisons normalise both forms.
- Encryption key size range 7..=16 octets (Core Vol 3 Part H §2.3.4); a
  value outside that range is reported as invalid metadata.
- Attribute permission concepts (encryption, authentication, authorization,
  key size): Core Vol 3 Part F §3.2.5 and Part C §10.

## Invariants

- No panics, no allocation, O(C × (S + P)) work where C = characteristics, S
  = sensitive list lengths, P = review list length; all caller-bounded slices.
- Output never exceeds `N` findings; overflow increments `dropped`.
- Findings are emitted in input order, deterministic for identical input.

## Resource limits

`Finding` estimated at ~56-64 octets (two UUIDs incl. u128); `Findings<32>`
~2 KiB (estimate).

## Error model

`audit` is infallible; capacity exhaustion is reported via `Findings::dropped()`
and `AuditSummary::dropped`. Metadata inconsistencies are findings, not errors.

## Dependencies / features

None. `alloc`/`std` reserved. Dev: `proptest`.

## Licensing rationale

Independently authored from the Core Specification (cited, paraphrased). MIT OR Apache-2.0.

## Threat model

Input is assessor-supplied but may originate from an untrusted device;
evaluation is bounded and panic-free. Findings describe configuration risk
only; they contain no exploitation steps. UUIDs are not personal data.

## Synthetic examples

Policy: sensitive characteristic `Uuid128(0x0000AA01_...)` (synthetic),
review service `Uuid16(0xFFF0)`. Characteristic with Read|Write, no
encryption → High findings for read and write exposure.

## Acceptance cases

Sensitive char with all requirements met → no findings; missing encryption →
High; encrypted but unauthenticated → Medium; WWR on sensitive → Medium;
key size 7 with policy 16 → Medium; key size 6 or 17 → invalid (Low);
authentication without encryption → Info; review service listed → Info;
16-bit vs 128-bit base-form UUID matching; empty inputs; findings buffer
capacity 0 and exhaustion; property test "never panics".

## Validation status

NOT_RUN.
