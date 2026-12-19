# Specification: embedded-sec-i2c-inventory

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD (core records); optional `embedded-hal` adapter usable on EXTERNAL_HARDWARE buses |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-21 |

## Problem

Hardware assessments of a board the operator is authorized to examine need an
inventory of I2C peripherals: which addresses on which bus responded, when, and
whether a caller-read identification value (e.g. a `WHO_AM_I` register) matched
the expected part. Existing "I2C scanner" snippets sweep the whole address
range by default, ignore reserved addresses and have no operation budget. Some
devices react to reads or writes (FIFO pops, interrupt clears, state machines),
and a sweep can lock up a marginal bus. This crate records inventory data and
offers a deliberately conservative presence check that only touches an
explicit allowlist unless the caller explicitly acknowledges full-sweep risk.

## Non-goals

- No register reads/writes beyond the presence probe (identification values are
  caller supplied).
- No bus recovery (clock pulsing), no clock-stretching control, no timing/delay
  handling, no 10-bit probing (10-bit records are caller supplied only).
- No ESP-specific types; the adapter is generic over `embedded_hal::i2c::I2c`.
- No async adapter yet (`embedded-hal-async` is future work).

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` with terms
`i2c scan`, `i2c scanner`, `i2c detect`, `i2c inventory`, `i2c bus scan no_std`,
and upstream sources.

| Crate | Version | URL | What it does | Missing | License |
|---|---|---|---|---|---|
| embedded-hal | 1.0.0 | https://docs.rs/embedded-hal/1.0.0/embedded_hal/i2c/ | `I2c` trait, `ErrorKind`, `NoAcknowledgeSource`, `SevenBitAddress` | Trait only; no inventory or probe policy (REUSE as adapter seam) | MIT OR Apache-2.0 |
| embedded-hal-mock | 0.11.1 | https://docs.rs/embedded-hal-mock/0.11.1/ | `eh1::i2c::{Mock, Transaction}` mock with `.done()` | Test tool only (REUSE as dev-dependency) | MIT OR Apache-2.0 |
| embedded-hal-bus | 0.3.0 | https://crates.io/crates/embedded-hal-bus | Bus sharing (`I2c` device wrappers) | Not needed: any wrapper implementing `I2c` works with the adapter | MIT OR Apache-2.0 |
| shared-bus | 0.3.1 | https://crates.io/crates/shared-bus | Legacy bus sharing (last update 2023-10-31) | Same as above | MIT OR Apache-2.0 |
| dvcdbg | 0.3.0 | https://docs.rs/dvcdbg/0.3.0/dvcdbg/scanner/ | `scan_i2c` "attempting to write a single control byte to each address" | Sweeps a range by writing data bytes; no allowlist, no reserved-address policy, no operation budget, no inventory records | MIT OR Apache-2.0 |

Source verification (2026-12-19):
- embedded-hal 1.0.0 `src/i2c.rs` at tag `embedded-hal-v1.0.0`
  (https://github.com/rust-embedded/embedded-hal/blob/embedded-hal-v1.0.0/embedded-hal/src/i2c.rs):
  `pub trait I2c<A: AddressMode = SevenBitAddress>: ErrorType` with
  `read(&mut self, address: A, read: &mut [u8])`, `write(&mut self, address: A, write: &[u8])`,
  `write_read`, `transaction`; `ErrorKind` is `#[non_exhaustive]` with
  `Bus, ArbitrationLoss, NoAcknowledge(NoAcknowledgeSource), Overrun, Other`;
  `NoAcknowledgeSource` is exhaustive `Address, Data, Unknown`; `Error::kind()`.
  `rust-version = "1.60"`.
- embedded-hal-mock 0.11.1 `src/eh1/i2c.rs` at tag `v0.11.1`
  (https://github.com/dbrgn/embedded-hal-mock/blob/v0.11.1/src/eh1/i2c.rs):
  `Transaction::write(addr: u8, expected: Vec<u8>)`, `Transaction::read(addr: u8, response: Vec<u8>)`,
  `.with_error(ErrorKind)`; `Mock = Generic<Transaction>`, `Mock::new(&expectations)`,
  `Mock::done(&mut self)`; `type Error = ErrorKind`. `read` asserts
  `buffer.len() == response.len()` even when an error is attached. Features
  `eh0`, `eh1` (default includes `eh0`, `eh1`, `embedded-time`).

Decision: **CREATE** (records + policy-gated adapter), **REUSE** embedded-hal
1.0 trait (optional) and embedded-hal-mock 0.11 (dev only).

## Public API (sketch)

```rust,ignore
pub struct BusId(pub u8);
pub struct Address7;   // 0x00..=0x7F; reserved_class(); is_reserved()
pub struct Address10;  // 0x000..=0x3FF
pub enum DeviceAddress { Seven(Address7), Ten(Address10) }
pub enum ReservedClass { GeneralCallOrStartByte, Cbus, DifferentBusFormat, FutureUse, HsModeControllerCode, TenBitAddressing, DeviceId }
pub struct IdBytes;    // 1..=4 bytes
pub struct Identification { register, observed, expected }  // status(): Match | Mismatch | NotChecked
pub struct DeviceRecord; // bus, address, responded, identification, first/last seen, counters
pub enum RecordOutcome { Inserted, Changed, Refreshed, Stale }
pub struct Inventory<const N: usize>;
impl<const N: usize> Inventory<N> {
    pub fn record_presence(&mut self, bus: BusId, addr: DeviceAddress, responded: bool, now: u64) -> Result<RecordOutcome, Error>;
    pub fn set_identification(&mut self, bus: BusId, addr: DeviceAddress, id: Identification) -> Result<IdStatus, Error>;
    pub fn get / contains / remove / iter / on_bus / mismatches / len / capacity;
}
// feature "embedded-hal"
pub enum ProbeMethod { ZeroLengthWrite, OneByteRead }
pub enum ScanPolicy<'a> { Allowlist(&'a [Address7]), AllowFullSweep(BusRiskAcknowledgement) }
pub struct ScanConfig<'a> { bus, policy, method, max_operations: u16, now: u64 }
pub fn probe<I: I2c>(i2c: &mut I, addr: Address7, method: ProbeMethod) -> Result<ProbeOutcome, Error>;
pub fn scan<I: I2c, const N: usize>(i2c: &mut I, cfg: &ScanConfig<'_>, inv: &mut Inventory<N>) -> Result<ScanReport, Error>;
```

## Input/output formats

- Probe `ZeroLengthWrite`: `I2c::write(addr, &[])` (START, address+W, STOP).
- Probe `OneByteRead`: `I2c::read(addr, &mut [0u8; 1])`; the byte is discarded.
- Error mapping: `NoAcknowledge(Address | Unknown)` → `NotAcknowledged` (absent);
  `NoAcknowledge(Data)` → `DataNotAcknowledged` (address was acknowledged, so
  counted as present); `Bus`, `ArbitrationLoss`, `Overrun`, `Other` and future
  kinds → `Error::Bus { address, fault }`, scan stops immediately.

## Invariants

- Reserved 7-bit addresses (I2C-bus specification UM10204 Rev. 7.0, §3.1.12
  "Reserved addresses", paraphrased: `0000 XXX` = general call/START byte, CBUS,
  different bus format, future use, Hs-mode controller code; `1111 XXX` =
  10-bit target addressing and device ID) — i.e. 0x00–0x07 and 0x78–0x7F — are
  never probed and never recorded.
- Allowlists are fully validated (range, reserved, duplicates, length ≤ 112)
  before the first bus operation.
- Full sweep covers only 0x08..=0x77 (112 addresses) and requires a
  `BusRiskAcknowledgement` value.
- At most `max_operations` probes per scan; remaining targets are counted as skipped.
- Records sorted by (bus, address); `first_seen <= last_seen`.

## Resource limits

- `Inventory<N>`: about 48–56 bytes per slot (estimate) → `Inventory<32>` ≈ 1.8 KiB.
- `scan` uses O(1) stack beyond the inventory (a `u128` duplicate mask, a 1-byte buffer).
- Bus time: ≤ `max_operations` transactions; each is one address phase (+1 byte for reads).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `InvalidAddress(u16)`, `ReservedAddress(u8)`,
`InvalidIdLength`, `CapacityExhausted`, `NotFound`, `DuplicateAddress(u8)`,
`AllowlistTooLong`, `Bus { address: u8, fault: BusFault }`.
`BusFault`: `Bus`, `ArbitrationLoss`, `Overrun`, `Other`.

## Dependencies / features

| Feature | Effect |
|---|---|
| `embedded-hal` | enables `probe` module; `embedded-hal = "1.0"` (MIT OR Apache-2.0) |
| `alloc` / `std` | reserved |

Dev: `embedded-hal-mock = { version = "0.11", default-features = false, features = ["eh1"] }`, `proptest = "1"`.

## Licensing rationale

All dependencies MIT OR Apache-2.0. UM10204 cited by section and paraphrased; no
text reproduced. No code copied from Linux `i2cdetect` (GPL).

## Threat model / bus risk

- Reads can have side effects (clear-on-read status, FIFO pops); writes of
  zero length can be interpreted by some devices; some controllers do not
  support zero-length writes. Method choice is the caller's responsibility.
- A probe can leave a bus stuck (SDA held low) if a device misbehaves; the scan
  stops at the first non-NACK error so the caller can run recovery.
- Probing a bus on someone else's product without authorization is out of scope.

## Synthetic examples

Bus 0, allowlist `[0x48, 0x68]`; 0x68 acknowledges, 0x48 does not; caller-read
identification register 0x75 value 0x68 vs expected 0x68 → `Match`.

## Acceptance cases

1. `Address7::new(0x80)` → `InvalidAddress`; reserved classes at 0x00, 0x01, 0x02, 0x03, 0x04, 0x07, 0x78, 0x7B, 0x7C, 0x7F; 0x08 and 0x77 not reserved.
2. Allowlist with reserved / duplicate entry → error and zero bus transactions (mock with no expectations, `.done()`).
3. Allowlist probing records ACK and NACK results; budget stops early with skipped count.
4. Bus fault on second address → `Error::Bus` with address; first result retained.
5. Full sweep issues exactly 112 zero-length writes in ascending order and records only responders.
6. Identification match/mismatch/not-checked; `mismatches()` lists mismatches.
7. Capacity exhaustion during scan → `CapacityExhausted`.
8. Property: arbitrary `record_presence` sequences never panic and keep ordering.

## Validation status

NOT_RUN.
