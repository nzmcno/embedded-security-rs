# embedded-sec-i2c-inventory

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Inventory records for I2C peripherals on boards the operator is **authorized**
to examine, plus an optional, deliberately conservative presence check over
the `embedded-hal` 1.0 `I2c` trait. Use it to confirm that an authorized
board carries the expected parts at the expected addresses (and, with a
caller-read `WHO_AM_I`-style value, the expected part identity), and to
notice unexpected or missing devices.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (records); EXTERNAL_HARDWARE-capable adapter behind `embedded-hal` |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

No ESP types are named; any HAL (esp-hal, embassy, rp-hal, stm32 HALs, Linux
`linux-embedded-hal`, ...) or bus-sharing wrapper (`embedded-hal-bus`
`RefCellDevice`/`CriticalSectionDevice`/`MutexDevice`, legacy `shared-bus`
proxies) that implements `embedded_hal::i2c::I2c` works.

## Features

| Feature | Default | Effect |
|---|---|---|
| `embedded-hal` | no | enables `probe` module (`probe`, `scan`, `ScanPolicy`, ...); adds `embedded-hal = "1.0"` |
| `alloc` | no | reserved |
| `std` | no | implies `alloc` |

## Example

```rust,ignore
use embedded_sec_i2c_inventory::probe::{scan, ProbeMethod, ScanConfig, ScanPolicy};
use embedded_sec_i2c_inventory::{Address7, BusId, Inventory};

// Only the addresses on the authorized bill of materials.
let allow = [Address7::new_device(0x48)?, Address7::new_device(0x68)?];
let cfg = ScanConfig::new(BusId(0), ScanPolicy::Allowlist(&allow), ProbeMethod::ZeroLengthWrite, 8, now_ms);
let mut inv: Inventory<16> = Inventory::new();
let report = scan(&mut i2c, &cfg, &mut inv)?; // stops at the first non-NACK error
```

See `examples/allowlist_scan.rs` (simulated bus, no hardware).

## Safety model of the presence check

| Rule | Mechanism |
|---|---|
| Never a full sweep by default | `ScanPolicy::Allowlist(&[Address7])`; a sweep needs `ScanPolicy::AllowFullSweep(BusRiskAcknowledgement::accept_bus_side_effect_risk())` |
| Never probe reserved addresses | 0x00–0x07 and 0x78–0x7F rejected (UM10204 Rev. 7.0 §3.1.12) before any bus traffic; sweeps cover 0x08–0x77 only |
| Validate before touching the bus | allowlist range, reserved entries, duplicates and length (≤ 112) are checked first |
| Bounded traffic | `max_operations` transactions per scan; the rest is reported as `skipped_budget` |
| Minimal transfer | caller picks `ZeroLengthWrite` (address + W, no data) or `OneByteRead` (address + R, one byte discarded) |
| Stop on trouble | `NoAcknowledge(Address/Unknown)` = absent; `NoAcknowledge(Data)` = present (address phase was acknowledged); `Bus`, `ArbitrationLoss`, `Overrun`, `Other` and unknown kinds → `Error::Bus { address, fault }`, scan stops |

## Electrical and bus-risk caveats (read before use on hardware)

- **Authorization first.** Only probe buses on hardware you own or are
  explicitly authorized to examine.
- **Side effects on read.** Some devices clear interrupt/status flags, pop
  FIFOs or advance internal pointers on any read. `OneByteRead` can change
  device state.
- **Side effects on write.** Some devices treat an addressed write (even
  without data) as a command or reset an internal state machine; some
  controllers/HALs cannot issue zero-length writes at all (they may return an
  error or silently send a byte). Check your HAL.
- **Bus lockup.** A device interrupted mid-transfer, or a marginal pull-up /
  capacitance / level-shifter setup, can leave SDA held low. The scan stops on
  the first non-NACK error so you can run your HAL's bus recovery (e.g. clock
  pulses) — this crate does not.
- **Shared and multi-controller buses.** Arbitration loss is reported, not
  retried. Do not probe a bus another controller is actively using.
- **Mux channels / power domains.** Unpowered devices can load the bus;
  identify mux channels with distinct `BusId`s.
- **Electrical limits.** This crate cannot detect wrong voltage levels, missing
  pull-ups or excessive bus capacitance (UM10204 specifies bus capacitance and
  rise-time limits per speed mode). Verify wiring before probing.
- **Timing.** No delay between probes and no timeout handling: those belong to
  the HAL. 10-bit addresses can be recorded but are never probed.

## Resource use (estimates, not measurements)

- `Option<DeviceRecord>` slot ≈ 48–56 bytes (two `u64` times, two `u32`
  counters, address, optional identification, alignment); `Inventory<N>` ≈
  56 × N + 8 bytes (`Inventory<32>` ≈ 1.8 KiB).
- `scan`: constant extra stack (a `u128` duplicate mask, a 1-byte read
  buffer); ≤ `max_operations` (and ≤ 112) bus transactions; O(log N + N) per
  recorded result.

## Limitations and unsupported cases

- No register access beyond the presence probe; identification values are
  read by the caller.
- No async (`embedded-hal-async`) adapter yet; no 10-bit probing; no bus
  recovery; no inter-probe delay.
- `NoAcknowledgeSource::Unknown` is treated as absent; HALs that report other
  kinds for a missing device will stop the scan with `Error::Bus`.
- The mock tests model the HAL contract, not electrical behaviour.

## Reused crates vs. new code

- Reused: `embedded-hal` 1.0 (`I2c`, `ErrorKind`, `NoAcknowledgeSource`) as
  the adapter seam; `embedded-hal-mock` 0.11 (dev only) for mock-hardware tests.
- Not needed: `embedded-hal-bus` / `shared-bus` (any wrapper implementing `I2c`
  works without a dependency).
- Considered: `dvcdbg` 0.3.0 `scan_i2c` (sweeps by writing a control byte to
  each address; no allowlist, reserved policy, budget or records).
- New: address validation/classification, records, inventory, policy-gated
  budgeted scan.

## License

Licensed under either of MIT or Apache-2.0 at your option.
