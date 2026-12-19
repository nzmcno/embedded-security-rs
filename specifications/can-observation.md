# Specification: embedded-sec-can-observation

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD (portable metadata analysis); a real bus needs EXTERNAL_HARDWARE (transceiver) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-13 |

## Problem

When a CAN (or CAN FD) bus is monitored with authorization, defenders want bounded statistics
from received frames: which identifiers appear, how often, whether periodic messages keep their
period, whether DLCs change, whether unknown identifiers show up, how loaded the bus is and how
the controller's fault-confinement state evolves. On a microcontroller this has to run in fixed
memory without storing payloads. The Rust ecosystem provides frame traits (`embedded-can`) and
protocol stacks (J1939, CANopen, DBC decoding), but no small no_std crate for bounded per-ID
statistics and anomaly findings.

## Non-goals

- Transmitting frames, error-frame injection, bus-off attacks, fuzzing a live bus.
- Driving a controller. ESP32-S3 TWAI needs an external transceiver, and a driver belongs in an
  ESP32 adapter package.
- Signal decoding (DBC), J1939/CANopen semantics, ISO-TP reassembly.
- Exact bus-load measurement. The estimate is approximate (see formulas).

## Evidence of gap

Checked 2026-12-19 through the crates.io API (`q=embedded-can`, `q=can bus statistics`) and upstream
source. Negative search results are not proof that no such crate exists.

| Crate | Version | URL | no_std | License (verified from) | What it does | Missing |
|---|---|---|---|---|---|---|
| embedded-can | 0.4.1 | https://docs.rs/embedded-can/0.4.1, source tag `embedded-can-v0.4.1` in rust-embedded/embedded-hal | yes (`#![no_std]`) | MIT OR Apache-2.0 (Cargo.toml at tag) | `Frame` trait (`new`, `new_remote`, `is_extended`, `is_remote_frame`, `id() -> Id`, `dlc() -> usize`, `data() -> &[u8]`), `Id::{Standard(StandardId), Extended(ExtendedId)}`, `ErrorKind` (non_exhaustive) | Traits only, classic CAN only, no statistics. **Reused** behind optional feature `embedded-can` as an adapter. |
| sae-j1939-rs / canopen-rs | 0.4.0 / 0.6.1 | crates.io | stated no_std-first (not verified) | not checked | Protocol stacks | Higher-layer stacks; no generic per-ID statistics. |
| dbc-rs | 0.10.0 | crates.io | not checked | not checked | DBC parsing | Signal database, not traffic statistics. |
| canbus-core | 0.2.0 | https://github.com/noahridge/canbus-rs | not checked | not checked | Vendor-neutral types/traits | No statistics/finding layer according to its description (not inspected in depth). |
| busperf, kcan-analytics | 0.1.0 | crates.io | not checked | not checked | Unrelated bus performance / telemetry tools | Not CAN frame statistics for embedded use. |

Decision: **CREATE** a portable statistics/policy crate, and **REUSE** `embedded-can` 0.4 only as
an optional adapter.

## Public API (sketch)

```rust
pub struct CanId;                       // standard(u16)/extended(u32) -> Option, raw(), is_extended()
pub struct FdFlags { pub brs: bool, pub esi: bool }
pub const fn dlc_to_len(dlc: u8, fd: bool) -> Option<u8>;
pub struct FrameMeta;                   // classic(id, dlc, data, ts), classic_remote(id, dlc, ts), fd(id, dlc, data, flags, ts)
pub struct BusTiming;                   // new(nominal_bps, data_bps) -> Result
pub enum StuffingAssumption { None, WorstCase }
pub fn frame_bits(&FrameMeta, StuffingAssumption) -> FrameBits;   // nominal-rate and data-rate bit counts
pub struct IdRule;                      // new(id).with_period(expected_us, tolerance_us).with_dlc(dlc)
pub struct CanPolicy<'a> { rules: &'a [IdRule], flag_unknown_ids, timing: Option<BusTiming>, stuffing,
                           error_burst_threshold, error_window_us }
pub struct CanObserver<'a, const N: usize>;  // observe_frame(&FrameMeta) -> Findings,
                                             // observe_error_frame(BusErrorKind, now_us), observe_status(ControllerStatus, now_us),
                                             // stats_for(CanId) -> Option<&IdStats>, iter_stats(), bus_load_permille(), reset_bus_load()
pub struct IdStats;                     // count, first/last seen, min/max/mean interval, dlc_changes, payload_changes, period_deviations
pub enum BusErrorKind { Bit, Stuff, Crc, Form, Acknowledge, Overrun, Other }
pub enum ErrorState { Active, Warning, Passive, BusOff };  ErrorState::from_counters(tec, rec)
pub struct ControllerStatus { state, tec, rec }
pub enum CanFinding { UnknownId, UnexpectedDlc, DlcChanged, PeriodDeviation, NonMonotonicTimestamp,
                      IdTableFull, ErrorBurst, ErrorWarning, ErrorPassive, BusOff, Recovered }
#[cfg(feature = "embedded-can")] FrameMeta::from_embedded_can(&F, ts), From<embedded_can::Id>, From<embedded_can::ErrorKind>
```

## Input/output formats

- Identifier: 11-bit (0..=0x7FF) or 29-bit (0..=0x1FFF_FFFF) (ISO 11898-1; Bosch CAN 2.0 A/B).
- Classic DLC 0..=15: data length = min(DLC, 8). Remote frames carry no data, and their DLC is kept as
  metadata.
- CAN FD (ISO 11898-1:2015; Bosch CAN FD Specification 1.0): DLC 0..=8 maps to 0..=8 bytes, then
  9→12, 10→16, 11→20, 12→24, 13→32, 14→48, 15→64. FD has no remote frames. BRS/ESI flags exist
  only in FD frames.
- Payload change detection stores a 32-bit FNV-1a digest of the payload (non-cryptographic,
  collision-prone; used only as a change hint) and never the payload.
- Bit-length approximation, classic frames (Davis, Burns, Bril, Lukkien, "Controller Area Network
  (CAN) schedulability analysis: Refuted, revisited and revised", Real-Time Systems 35, 2007, §3):
  unstuffed bits = g + 8n + 13, where g = 34 (11-bit) or 54 (29-bit), n = data bytes (0 for remote).
  The 13 covers CRC delimiter, ACK slot and delimiter, 7-bit EOF and 3-bit intermission.
  Worst-case stuff bits = floor((g + 8n − 1) / 4).
- CAN FD approximation (field sizes per ISO 11898-1:2015, paraphrased): nominal-rate bits =
  arbitration (17 for 11-bit: SOF, ID, RRS, IDE, FDF, res, BRS; 36 for 29-bit) + 13 trailing (CRC
  delimiter, ACK, ACK delimiter, EOF 7, intermission 3). Data-phase bits = ESI 1 + DLC 4 + 8n +
  stuff count 4 + CRC (17 if n ≤ 16 else 21) + fixed stuff bits (6 for CRC-17, 7 for CRC-21).
  Worst-case dynamic stuff bits = floor((arbitration + 5 + 8n − 1) / 4) and are charged at the
  **nominal** rate, which overestimates the time when BRS is set (conservative). Without BRS, all
  bits use the nominal rate. Controller-specific delays such as the transceiver loop delay are
  ignored.
- Bus load (‰) = Σ estimated frame time (ns) / elapsed caller time (µs) between the first and
  last observed frame since the last reset. It is an approximation and can exceed 1000 when
  timestamps are coarse.
- Fault confinement (ISO 11898-1): error passive when TEC > 127 or REC > 127, bus-off when
  TEC > 255. "Warning" (commonly 96) is controller-specific and only accepted when the caller
  supplies it.

## Invariants

- No panic on any input. All counters saturate, and intervals use `checked_sub`. Non-monotonic
  timestamps are reported and excluded from interval statistics.
- Fixed `N` per-ID entries. When the table is full, new IDs are not tracked: `IdTableFull` is
  reported once and later frames are counted in `untracked_frames`.
- At most 8 findings per call.

## Resource limits

`IdStats` is about 96 bytes (estimate), so `CanObserver<64>` is about 6.3 KiB plus about 100 B of
fixed state. Per-frame work is O(N) for the linear ID lookup plus O(rules). No heap.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`): `InvalidId { raw }`, `InvalidDlc(u8)`,
`DataLengthMismatch { dlc, len }`, `ZeroBitrate`.

## Dependencies / features

- `embedded-can` (optional, `^0.4`, MIT OR Apache-2.0) with transitive `nb ^1` (MIT OR Apache-2.0).
- `alloc`, `std` reserved and empty. Dev-dependency `proptest`.

## Licensing rationale

Independently authored from ISO 11898-1 / Bosch specifications (cited, paraphrased) and a
peer-reviewed paper for the bit-length formula. MIT OR Apache-2.0.

## Threat model

Frames on a bus are attacker-influenced. Bounded tables prevent memory exhaustion, and a flood
of distinct IDs is reported (`IdTableFull`, `UnknownId` for untracked unknown IDs). No payload is
stored. The FNV digest of a very short payload could be inverted by brute force, so the manual
`Debug` impls hide it. Period checks are heuristics because benign jitter exists. The caller sets
tolerances.

## Synthetic examples

- Classic 11-bit ID 0x123, DLC 2, data `01 02`, at t = 0, 10 000, 20 000 µs with expected period
  10 000 ± 500 µs: no findings. A fourth frame at 35 000 µs gives `PeriodDeviation`.
- Unknown ID 0x7FF with allowlist {0x123} gives `UnknownId`.
- Status TEC 128 / REC 0 gives `ErrorPassive`. TEC 256 gives `BusOff`.

## Acceptance cases

ID bounds (0x7FF ok, 0x800 rejected; 0x1FFF_FFFF ok, 0x2000_0000 rejected). DLC→length table for
all 16 FD codes. Classic DLC 9..=15 means 8 bytes. Data-length mismatch rejected. Bit-length
hand-derived values (standard 0-byte = 47, 8-byte = 111, worst-case stuffing 8-byte standard
= 111 + 24 = 135; extended 8-byte = 131 + 29 = 160). Interval min/max/mean. DLC change,
payload change, non-monotonic timestamp, table exhaustion. Error burst at the threshold, state
transitions and recovery. Proptest: no panic for arbitrary frame sequences.

## Validation status

NOT_RUN. Hardware note: ESP32-S3 TWAI is classic CAN only (no FD) and needs an external
transceiver (for example a 3.3 V SN65HVD23x-class part) for a real bus. This crate only processes metadata.
