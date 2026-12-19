# embedded-sec-ble-gatt-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Policy-driven evaluation of Bluetooth LE GATT metadata supplied by the caller:
service and characteristic UUIDs (16/128-bit), the characteristic properties
octet, and the security the server enforces per access (encryption,
authentication, authorization, minimum key size). Produces typed findings with
severities in a fixed-capacity buffer. For authorized reviews of devices the
operator may assess; it performs no Bluetooth I/O and makes no vendor claims.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_ble_gatt_audit::{
    audit, Characteristic, FindingKind, Findings, Policy, Properties, Uuid,
};

let svc = Uuid::Uuid16(0xFFF0);          // synthetic
let ctrl = Uuid::Uuid16(0xFFF1);         // synthetic
let sensitive = [ctrl];
let policy = Policy::new().with_sensitive_characteristics(&sensitive);
let chars = [Characteristic::new(svc, ctrl, Properties::from_bits(Properties::WRITE_WITHOUT_RESPONSE))];
let mut findings = Findings::<8>::new();
audit(&[svc], &chars, &policy, &mut findings);
assert!(findings.contains(&FindingKind::SensitiveWriteWithoutResponse));
```

See `examples/audit_metadata.rs`.

## Checks

| Finding | Severity | When |
|---|---|---|
| `SensitiveUnencrypted` | High | sensitive read/notify/indicate or write without (effective) encryption |
| `SensitiveUnauthenticated` | Medium | encrypted but not authenticated, policy requires authentication (default) |
| `SensitiveUnauthorized` | Medium | policy requires authorization (off by default) |
| `SensitiveWriteWithoutResponse` | Medium | sensitive + Write Without Response property (policy flag, default on) |
| `SensitiveSignedWrite` | Info | sensitive + Authenticated Signed Writes property (same flag) |
| `SensitiveBroadcast` | Medium | sensitive + Broadcast property (policy flag, default on) |
| `KeySizeBelowPolicy` | Medium (sensitive) / Low | declared min key size < `policy.min_key_size` (default 16) |
| `KeySizeUnspecified` | Info | sensitive, encrypted, no key size given |
| `InvalidKeySize` | Low | declared key size outside 7..=16 |
| `AuthenticationWithoutEncryption` | Info | metadata inconsistency; treated as encrypted |
| `UnencryptedWrite` | Low | any writable characteristic without encryption (policy flag, off by default) |
| `ReviewService` | Info | a service in `policy.review_services` is present (e.g. caller-listed DFU/OTA) |

A characteristic is sensitive if its UUID is in `sensitive_characteristics` or
its service is in `sensitive_services`. 16-bit UUIDs match their Bluetooth Base
UUID 128-bit form.

## Resource use (estimates, not measurements)

- `Finding` ≈ 64-80 octets (two `Uuid` values with `u128` payloads, options,
  kind). `Findings<32>` ≈ 2-2.5 KiB.
- No heap, no recursion. Work O(services × review list + characteristics ×
  (sensitive lists)).

## Limitations and unsupported cases

- Security requirements are not discoverable over GATT; results are only as
  good as the supplied metadata.
- Notify/indicate exposure is evaluated against the `read` requirement
  (assumption: the server applies the same security to value delivery).
- Descriptor-level permissions (e.g. CCCD) and Extended Properties
  (reliable write, writable auxiliaries) are not evaluated.
- No pairing / SMP analysis; no 32-bit UUIDs (ATT uses 16/128-bit forms).

## Reused crates vs. new code

No runtime dependencies. GATT stacks (`trouble-host`, `btleplug`, `bluer`)
define or enumerate GATT databases but provide no policy evaluation; see
`docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
