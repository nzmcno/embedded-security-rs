# Design

Authoritative specification: `../../../specifications/i2c-inventory.md`.

## Problem

Record which I2C addresses on which bus of an authorized board responded and
whether caller-read identification values match the expected parts; offer a
presence check that cannot accidentally sweep a bus, never touches reserved
addresses and bounds bus traffic.

## Non-goals

Register access beyond the presence probe, bus recovery, timing/delays,
10-bit probing, async adapter, ESP-specific code, electrical diagnostics.

## Evidence of gap (links, date checked)

Checked 2026-12-19 (details in the specification):
- embedded-hal 1.0.0 `i2c` module (trait only) —
  https://github.com/rust-embedded/embedded-hal/blob/embedded-hal-v1.0.0/embedded-hal/src/i2c.rs
- embedded-hal-mock 0.11.1 —
  https://github.com/dbrgn/embedded-hal-mock/blob/v0.11.1/src/eh1/i2c.rs
- dvcdbg 0.3.0 scanner — https://docs.rs/dvcdbg/0.3.0/dvcdbg/scanner/
  (range sweep writing a control byte; no allowlist/budget/reserved policy/records)
- embedded-hal-bus 0.3.0, shared-bus 0.3.1 (sharing only)
Negative search results are not proof of absence.

## Public API

Always available: `BusId`, `Address7` (`new`, `new_device`, `get`,
`reserved_class`, `is_reserved`), `Address10`, `DeviceAddress`,
`ReservedClass`, `IdBytes`, `Identification`, `IdStatus`, `DeviceRecord`,
`Inventory<N>` (`record_presence`, `set_identification`, `get`, `contains`,
`remove`, `iter`, `on_bus`, `responders`, `mismatches`), `RecordOutcome`,
`Error`, `BusFault`, constants `FIRST_DEVICE_ADDRESS`, `LAST_DEVICE_ADDRESS`,
`DEVICE_ADDRESS_COUNT`, `MAX_ID_LEN`.

Feature `embedded-hal` (`probe` module): `ProbeMethod`, `ProbeOutcome`,
`ScanPolicy`, `BusRiskAcknowledgement`, `ScanConfig`, `ScanReport`,
`classify`, `probe`, `validate_allowlist`, `scan`.

Design choices:
- The adapter is a pair of generic functions, not a new trait: the seam is the
  existing `embedded_hal::i2c::I2c` trait (dependency inversion without a
  crate-specific abstraction). `&mut I` is accepted, so bus-sharing wrappers
  and the blanket `impl I2c for &mut T` both work.
- `BusFault` mirrors the non-NACK `ErrorKind` variants so `Error` does not
  depend on the optional `embedded-hal` crate.
- `NoAcknowledge(Data)` is mapped to *present* (`DataNotAcknowledged`): the
  address phase was acknowledged, so a device answered. Neither probe method
  sends a data byte, so this is not expected from conforming HALs; it is
  handled explicitly rather than treated as absent. This deviates from a
  naive "any NACK = absent" mapping on purpose.
- `BusRiskAcknowledgement` has a private field: the only way to obtain one is
  the explicitly named constructor `accept_bus_side_effect_risk()`, which
  keeps full sweeps visible in code review.
- Allowlist duplicate detection uses a `u128` bit set (one bit per 7-bit
  address), O(n) without allocation.
- Absent devices are recorded for allowlist scans (the caller expected them)
  but not for sweeps (would fill the inventory with 111 empty records), except
  when the address is already in the inventory (disappearance is recorded).

## Input/output formats

Bus transactions: `write(addr, &[])` or `read(addr, &mut [u8; 1])`. No other
I/O. Records are plain Rust values (no export format; add one in a reporting
package if needed).

## Invariants

Reserved addresses never probed or recorded; allowlist validated before bus
traffic; ≤ `max_operations` and ≤ 112 transactions per scan; records sorted by
(bus, address) and unique; `first_seen <= last_seen`; `responses <= observations`.

## Resource limits (estimates)

≈ 48–56 bytes per slot; `scan` constant extra stack; no heap, no recursion.

## Error model

`Error`: `InvalidAddress(u16)`, `ReservedAddress(u8)`, `InvalidIdLength`,
`CapacityExhausted`, `NotFound`, `DuplicateAddress(u8)`, `AllowlistTooLong`,
`Bus { address, fault: BusFault }`. On `Bus`/`CapacityExhausted` during a scan
the inventory keeps the results recorded before the failure; the
`ScanReport` for the partial scan is not returned (counts can be derived from
the inventory).

## Dependencies and features

`embedded-hal` 1.0 (optional). Dev: `embedded-hal-mock` 0.11 (`eh1` only),
`proptest` 1. No dependency on other packages in this repository.

## Threat model

- Misuse as an indiscriminate scanner: default allowlist, explicit
  acknowledgement for sweeps, budget, reserved-address exclusion.
- Device side effects / bus lockup: documented; caller chooses the method;
  scan stops on first fault.
- Spoofed or swapped parts: identification `Mismatch` and `mismatches()`
  surface unexpected devices (a matching ID is not proof of authenticity).

## Open questions

- Async variant over `embedded_hal_async::i2c::I2c`.
- Optional inter-probe delay via `embedded_hal::delay::DelayNs`.
- Should a partial `ScanReport` be returned together with `Error::Bus`?
