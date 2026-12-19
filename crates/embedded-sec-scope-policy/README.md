# embedded-sec-scope-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

A default-deny guardrail for **authorized, defensive** assessment tooling. The caller encodes
what a human authorized for an engagement — explicit targets, explicit deny rules (which always
win), allowed operation kinds, a validity window and budgets — and asks the enforcer before every
action. The crate performs no I/O, reads no clock and has no dependencies; it only decides.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |
| `serde` | no | serde derives for `Operation`, `DenyReason`, `BleAddrKind` |

## Example

```rust,ignore
let allow = [TargetRule::new(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.0/24")?),
                             OperationSet::of(Operation::PassiveObserve).with(Operation::ServiceProbe))];
let deny = [TargetRule::all_ops(Matcher::Ipv4(Ipv4Cidr::parse("192.0.2.1/32")?))];
let budgets = [OperationBudget::new(Operation::ServiceProbe, 20, 16 * 1024)
                   .with_rate(RateLimit::new(2, 1, 1_000)?)];
let scope = AuthorizationScope::new("ENG-01", ValidityWindow::new(t0, t1)?, &allow, &deny, &budgets)?;
let mut guard: ScopeEnforcer<'_, 32> = ScopeEnforcer::new(scope);
match guard.consume(&Target::Ipv4(addr), Operation::ServiceProbe, now_ms, planned_bytes) {
    Decision::Allowed => { /* proceed */ }
    Decision::Denied(reason) => { /* do not proceed; record `reason.as_str()` */ }
}
```

See `examples/guardrail.rs` and the crate-level doc test.

## Decision procedure (first failure wins)

1. Window: `now < not_before` → `NotYetValid`; `now > not_after` → `Expired` (bounds inclusive).
2. A deny rule matching the target and covering the operation → `ExplicitlyDenied`.
3. No allow rule matches the target → `NotInScope`.
4. No matching allow rule covers the operation, or no budget for it → `OperationNotAllowed`.
5. Operations used ≥ `max_operations` → `OperationBudgetExhausted`.
6. Used + declared bytes > `max_bytes` (or overflow) → `ByteBudgetExhausted`.
7. Per-(target, operation) token bucket empty → `RateLimited`; no bucket slot → `RateTableFull`.

`check`/`check_with_bytes` never change state; `consume` evaluates everything, then charges.

## Matching

| Target | Matcher | Semantics |
|---|---|---|
| `Ipv4` | `Ipv4Cidr` | prefix match, `/0` = all, `/32` = host; strict parse (`a.b.c.d/p`, mandatory prefix, no leading zeros/signs, host bits must be zero; `new_masked` to clear) |
| `Ipv6` | `Ipv6Cidr` | same, `/128` = host; IPv4-mapped targets are evaluated as IPv4 |
| `Mac` / `Bssid` | `MacPrefix` | 0..=48-bit prefix (24 = OUI); kinds never cross-match |
| `Ble` | `BleAddress` | exact address and public/random type |
| `Ssid` | `Ssid` | exact octets (1..=32), case-sensitive |
| `Dns` | `DnsExact` / `DnsSuffix` | ASCII case-insensitive; suffix is label-aware (`a.example.test` ⊂ `example.test`, `badexample.test` ⊄); trailing dot ignored; wildcards, empty labels, non-ASCII and all-numeric last labels rejected |

## Resource use (estimates, not measurements)

- `AuthorizationScope`: ~80 bytes (rules and budgets are borrowed).
- `ScopeEnforcer<B>`: ~`B * 32 + 6 * 16 + 96` bytes; `ScopeEnforcer<32>` ≈ 1.2 KiB.
- Per decision: O(allow + deny rules) matching, O(B) bucket lookup; no heap, no recursion.

## Limitations and unsupported cases

- Budget state is in RAM only; persisting it across reboots is the caller's job (future work).
- `B == 0` (no bucket table) denies every rate-limited operation (`RateTableFull`), fail closed.
- Rate buckets are keyed by a non-cryptographic FNV-1a fingerprint; a collision shares a bucket
  (stricter, never looser).
- No DNS resolution: a `Dns` target never matches IP rules and vice versa. Callers that resolve
  names must check the resolved addresses separately.
- BLE resolvable private addresses rotate; no IRK resolution.
- Declared bytes are an up-front estimate supplied by the caller.
- This is a guardrail against operator mistakes and buggy automation, not a sandbox against a
  malicious caller in the same process.

## Reused crates vs. new code

All code is new and dependency-free. `ipnet` 2.12.3 and `cidr` 0.3.2 offer no_std CIDR types but
no scope/budget/deny semantics; CIDR matching here is a few lines over `core::net`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
