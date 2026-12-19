# Specification: embedded-sec-scope-policy

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (spec written before code; updated after review) |
| Validation | NOT_RUN |
| Owner | agent-08 |

## Problem

Defensive assessment tooling must only touch targets that are explicitly
authorized for an engagement, only within the agreed time window, only with the
agreed kinds of operation and only within agreed budgets. This crate is a
guardrail: a default-deny decision function over caller-supplied static scope
data plus bounded budget state, with explicit deny lists that win over allow lists.

## Non-goals

- No network I/O, scanning, probing or packet generation. The crate only decides.
- No clock: `now` is caller supplied (caller-defined units, e.g. milliseconds).
- No legal/contractual interpretation: the scope encodes what a human authorized.
- No wildcard pattern language, regex, or IDN processing (A-labels only).
- No persistence of budget state across reboots (caller may snapshot later; future work).

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms: `cidr`,
`ipnet`, `scope authorization`, `rate limit token bucket no_std`) and upstream
`src/lib.rs`/manifests. Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| ipnet | 2.12.3 | https://crates.io/crates/ipnet , https://github.com/krisprice/ipnet | IPv4/IPv6 network types; `#![no_std]` (lib.rs) | Only CIDR arithmetic; no scope/budget/deny semantics | MIT OR Apache-2.0 |
| cidr | 0.3.2 | https://crates.io/crates/cidr , https://github.com/stbuehler/rust-cidr | CIDR types; `no_std` when `std` disabled; `rust_version` 1.81 | Same: no policy layer | MIT |
| reliakit-ratelimit | 1.1.0 | https://crates.io/crates/reliakit-ratelimit | Clock-agnostic token bucket | `rust_version` 1.85; single bucket, no targets/scope | MIT |
| throttle-machines | 0.6.1 | https://crates.io/crates/throttle-machines | GCRA/token bucket, caller clock | crates.io reports `rust_version` 1.99; no scope | MIT |
| tenuo | 0.3.11 | https://crates.io/crates/tenuo | Signed task warrants for AI agents | Different domain (signed warrants), not network targets | not checked |

Decision CREATE: the policy layer (targets × operations × window × budgets ×
deny precedence) is the gap. CIDR prefix matching is ~20 lines over
`core::net` and integer masks, so no dependency is taken; an optional
`ipnet` bridge is possible later.

## Public API (sketch)

```rust,ignore
pub struct Ipv4Cidr; pub struct Ipv6Cidr;          // new (strict host bits), new_masked, parse("a.b.c.d/p"), contains
pub struct MacAddr([u8; 6]); pub struct MacPrefix; // prefix 0..=48 bits (OUI = 24)
pub enum BleAddrKind { Public, Random }; pub struct BleAddress;
pub struct Ssid<'a>;                               // 1..=32 octets, exact match
pub struct DnsName<'a>;                            // validated LDH(+_) labels, <=253, optional trailing dot
pub enum Target<'a> { Ipv4(Ipv4Addr), Ipv6(Ipv6Addr), Mac(MacAddr), Ble(BleAddress),
                      Bssid(MacAddr), Ssid(Ssid<'a>), Dns(DnsName<'a>) }
pub enum Operation { PassiveObserve, ActiveQuery, ServiceProbe, DiscoveryBroadcast,
                     ConfigurationRead, DataExport }
pub struct OperationSet(u16);
pub enum Matcher<'a> { Ipv4(Ipv4Cidr), Ipv6(Ipv6Cidr), Mac(MacPrefix), Ble(BleAddress),
                       Bssid(MacPrefix), Ssid(Ssid<'a>), DnsExact(DnsName<'a>), DnsSuffix(DnsName<'a>) }
pub struct TargetRule<'a> { matcher, ops: OperationSet }
pub struct RateLimit { capacity: u32, refill: u32, period: u64 }
pub struct OperationBudget { op, max_operations: u32, max_bytes: u64, rate: Option<RateLimit> }
pub struct ValidityWindow { not_before: u64, not_after: u64 }   // inclusive
pub struct AuthorizationScope<'a>;  // new(engagement, window, allow, deny, budgets) -> Result
pub enum Decision { Allowed, Denied(DenyReason) }
pub struct ScopeEnforcer<'a, const B: usize>;   // B = rate-bucket table capacity
impl ScopeEnforcer { check(&self, &Target, Operation, now) -> Decision;
                     check_with_bytes(..., bytes) -> Decision;
                     consume(&mut self, &Target, Operation, now, bytes) -> Decision }
```

## Decision procedure (in order, first failure wins)

1. `now < not_before` → `NotYetValid`; `now > not_after` → `Expired` (both bounds inclusive-valid).
2. Any deny rule matching the target and including the operation → `ExplicitlyDenied`.
3. No allow rule matches the target → `NotInScope`.
4. No matching allow rule includes the operation → `OperationNotAllowed`.
5. No `OperationBudget` for the operation → `OperationNotAllowed` (default deny).
6. Operations used ≥ `max_operations` → `OperationBudgetExhausted`.
7. Bytes used + requested > `max_bytes` (or overflow) → `ByteBudgetExhausted`.
8. Rate limit: bucket for (target fingerprint, operation); new bucket starts full;
   refill `refill` tokens per whole `period` elapsed, capped at `capacity`; zero tokens →
   `RateLimited`; table full and no reclaimable (full) bucket → `RateTableFull`;
   `now` earlier than the bucket's last refill → no refill (fail closed).
`consume` evaluates all steps before mutating anything, then charges ops, bytes, token.

## Matching semantics

- CIDR: `(addr & mask) == network`, mask from prefix with `/0` = match all, `/32`,`/128` exact.
  `new`/`parse` reject non-zero host bits; `new_masked` clears them. Parse requires explicit
  `/prefix`, decimal without sign or leading zeros, address via `core::net` parsers
  (which reject IPv4 octets with leading zeros).
- MAC prefix: top `bits` of the 48-bit big-endian address; host bits must be zero.
- DNS: ASCII case-insensitive, trailing dot ignored, label-aware suffix (`example.test`
  matches `example.test` and `a.example.test`, not `badexample.test`). Labels 1..=63 of
  `[A-Za-z0-9_-]`, not starting/ending with `-`; total ≤ 253; `*`, spaces, empty labels,
  non-ASCII rejected.
- SSID: exact octet equality (SSIDs are octet strings, case-sensitive).
- BLE: exact address and address kind.
- A target kind only matches matchers of the same kind (a BSSID is not a `Mac` target).

## Invariants

Default deny; deny wins; no interior mutability; `check` never mutates; budget counters
saturate and never wrap; duplicate operation budgets rejected at construction.

## Resource limits

`ScopeEnforcer<B>` ≈ 6 × 16 (usage) + B × 32 (buckets) + scope (~80) bytes; rules are
borrowed. Matching is O(rules) per decision, bucket lookup O(B). Estimates only.

## Error model

`ScopeError` (construction/parsing, `#[non_exhaustive]`): `InvalidPrefix`,
`HostBitsSet`, `InvalidAddress`, `InvalidDnsName`, `InvalidSsid`, `InvalidWindow`,
`InvalidEngagementId`, `DuplicateBudget`, `InvalidRateLimit`. `DenyReason` is a
value, not an error.

## Dependencies / features

Zero non-dev dependencies. `serde` feature: derives on `Operation`, `DenyReason`.

## Licensing rationale

Independently authored from RFC 4632 (CIDR), RFC 4291 §2.3 (IPv6 prefixes), RFC 1123 §2.1
/ RFC 1035 §2.3.1 (host names), IEEE 802 EUI-48 structure (OUI = first 24 bits). MIT OR Apache-2.0.

## Threat model

The guardrail protects against operator mistakes and buggy automation, not against a
malicious caller who controls the process. Parse ambiguity (leading zeros, signs,
missing prefix, wildcard, empty labels) fails closed. Fingerprint collisions (FNV-1a 64)
only merge rate buckets, making limits stricter, never looser.

## Synthetic examples

`192.0.2.0/24`, `2001:db8::/32` (documentation ranges, RFC 5737 / RFC 3849),
`02:00:00` locally administered prefix, `example.test` (RFC 2606 reserved).

## Acceptance cases

CIDR /0, /1, /31, /32, /127, /128, host bits, prefix 33/129, parse edge strings; MAC prefix
0/24/48; DNS suffix positives/negatives incl. case and trailing dot; window boundaries
(nb-1, nb, na, na+1); deny precedence; budget exhaustion; byte overflow; rate refill
timing and clock going backwards; bucket table full and reclamation; `check` purity.

## Validation status

NOT_RUN.
