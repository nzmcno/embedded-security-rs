# embedded-sec-can-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, receive-only statistics for CAN and CAN FD traffic that an operator is authorized
to monitor. You pass in per-frame metadata (identifier, DLC, payload length, FD flags, your own
timestamp). The crate keeps per-identifier statistics in a fixed table: count, first/last seen,
min/max/mean inter-arrival time, DLC changes, payload changes via a digest (payloads are never
stored), period deviations. It also estimates bus load from a documented bit-length formula,
flags identifiers outside an allowlist, and tracks controller error frames and
fault-confinement state. It never transmits.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (metadata only). A real bus needs EXTERNAL_HARDWARE: CAN controller + transceiver |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**Hardware note.** The ESP32-S3 TWAI controller handles classic CAN only (no CAN FD) and needs
an external 3.3 V CAN transceiver to reach a bus. Receive-only monitoring should use the
controller's listen-only mode, which a driver/adapter package must configure. This crate
contains no driver.

## Features

| Feature | Default | Effect |
|---|---|---|
| `embedded-can` | no | `From<embedded_can::Id> for CanId`, `From<embedded_can::ErrorKind> for BusErrorKind`, `FrameMeta::from_embedded_can(&impl embedded_can::Frame, ts)` |
| `alloc` | no | reserved |
| `std` | no | reserved; implies `alloc` |

## Example

```rust,ignore
use embedded_sec_can_observation::*;

let id = CanId::standard(0x123).unwrap();
let rules = [IdRule::new(id).with_period(10_000, 500).with_dlc(8)];
let mut policy = CanPolicy::new(&rules);              // allowlist => unknown IDs flagged
policy.timing = BusTiming::classic(500_000).ok();     // enables bus-load estimate
let mut obs: CanObserver<'_, 64> = CanObserver::new(policy);

let meta = FrameMeta::classic(id, 8, &payload, now_us)?;
for f in obs.observe_frame(&meta).iter() { /* f.code(), f.severity(), Display */ }
obs.observe_error_frame(BusErrorKind::Stuff, now_us);
obs.observe_status(ControllerStatus::from_counters(tec, rec));
let load = obs.bus_load_permille(now_us);
```

See `examples/bus_stats.rs`.

## Findings

| Code | Class | Severity |
|---|---|---|
| `CAN-UNKNOWN-ID` | policy | medium |
| `CAN-UNEXPECTED-DLC` | policy | medium |
| `CAN-DLC-CHANGED` | anomaly | low |
| `CAN-PERIOD-DEVIATION` | anomaly | low |
| `CAN-NON-MONOTONIC-TIMESTAMP` | anomaly | low |
| `CAN-ID-TABLE-FULL` | capacity | medium |
| `CAN-ERROR-BURST` | bus health | medium |
| `CAN-ERROR-WARNING` / `-PASSIVE` / `CAN-BUS-OFF` / `CAN-RECOVERED` | bus health | low / medium / high / info |

## Bus-load formula (approximation)

Classic frames use `g + 8n + 13` bits, with `g` = 34 for 11-bit and 54 for 29-bit IDs. Worst-case
stuffing adds `floor((g + 8n − 1)/4)` bits (Davis et al., Real-Time Systems 2007). CAN FD
frames split bits between the nominal and data rates, and dynamic stuff bits are charged at the
nominal rate, which is conservative. See `src/timing.rs`. The load in ‰ is the sum of estimated
frame nanoseconds divided by the elapsed microseconds of the window. It is an estimate, not a
measurement.

## Resource use (estimates, not measurements)

- `IdStats` ≈ 88–96 B, so `CanObserver<'_, N>` ≈ `96·N + 128` B (`N = 64` gives about 6.3 KiB).
- `Findings`: 8 slots of about 32 B. Returned by value.
- No heap. Per frame: O(N) ID lookup + O(rules) rule lookup.

## Limitations and unsupported cases

- Linear lookups: keep `N` and the rule list small (tens to low hundreds).
- No signal decoding (DBC), no J1939/CANopen/ISO-TP semantics.
- Timestamps come from the caller and their meaning (start or end of frame) is not
  interpreted. Coarse timestamps distort interval and load statistics.
- Payload change detection uses a 32-bit FNV-1a digest (non-cryptographic), so collisions can
  hide a change.
- The error-warning level is controller-specific. It is only reported when the caller supplies
  `ErrorState::Warning`.
- Unknown-ID findings for tracked IDs fire on first sighting only. For IDs that do not fit in
  the table they fire on every frame.

## Reused crates vs. new code

| Crate | Use |
|---|---|
| `embedded-can` 0.4 (MIT OR Apache-2.0) | Optional adapter only (feature `embedded-can`) |

### Dependency MSRV note (standards/embedded.md, MSRV 1.81)

Checked 2026-12-19 against the crates.io API (`/api/v1/crates/embedded-can/versions` and
`/api/v1/crates/nb/versions`, field `rust_version`):

| Crate | Versions in range | Declared `rust-version` | Edition |
|---|---|---|---|
| `embedded-can` `0.4` | 0.4.0, 0.4.1 (latest, 2022-09-28) | none declared | 2018 |
| `nb` `^1` (transitive) | 1.0.0 (none declared), 1.1.0 (latest) | 1.1.0 declares 1.60 | 2018 |

No version in either range declares a `rust-version` above 1.81, so the requirement
`embedded-can = "0.4"` is left as is (no tighter pin needed). "None declared" only means the
manifest does not state a floor. Building with `cargo +1.81 check --features embedded-can` is
still the real check (NOT_RUN). `nb`'s optional `defmt` feature is not enabled by
`embedded-can`.

Statistics, policy, bit-length estimation and findings are new code. The design follows ISO
11898-1 / Bosch CAN 2.0 and CAN FD 1.0 (cited, paraphrased) and Davis et al. (2007) for the
bit-length bound.

## License

Licensed under either of MIT or Apache-2.0 at your option.
