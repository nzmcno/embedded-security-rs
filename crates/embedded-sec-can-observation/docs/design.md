# Design

## Problem

Bounded, no_std statistics and anomaly findings over received CAN / CAN FD frame metadata,
for authorized defensive monitoring. See `../../../specifications/can-observation.md`.

## Non-goals

No transmission, error-frame injection, bus-off provocation or live-bus fuzzing. No
controller driver. No DBC/J1939/CANopen/ISO-TP decoding. No exact load measurement.

## Evidence of gap (links, date checked)

2026-12-19: `embedded-can` 0.4.1 (traits only, https://docs.rs/embedded-can/0.4.1),
protocol stacks (`sae-j1939-rs`, `canopen-rs`), DBC tools (`dbc-rs`). No crate was found that
offers bounded per-ID statistics plus policy findings. Negative search results are not proof
that nothing exists.

## Public API

`CanId`, `FrameMeta` (`classic`, `classic_remote`, `fd`, `from_embedded_can` with feature),
`FrameKind`, `FdFlags`, `dlc_to_len`; `BusTiming`, `StuffingAssumption`, `FrameBits`,
`frame_bits`, `frame_duration_ns`; `IdRule`, `PeriodRule`, `CanPolicy`; `CanObserver`
(`observe_frame`, `observe_error_frame`, `observe_status`, `stats_for`, `iter_stats`,
`tracked_ids`, `bus_load_permille`, `reset_bus_load`, `clear_ids`, counters); `IdStats`;
`BusErrorKind`, `ErrorState`, `ControllerStatus`, `ErrorCounters`; `CanFinding`, `Findings`,
`Severity`, `FindingClass`; `Error`.

## Input/output formats

Inputs are structured metadata, not bytes. `FrameMeta` constructors reject IDs out of range
(by construction of `CanId`), DLC > 15 and payload lengths that disagree with the DLC
(classic: min(DLC, 8); FD: the 0..8, 12, 16, 20, 24, 32, 48, 64 table). Outputs: `Findings`
(≤ 8 per call) and queryable `IdStats`.

Evaluation per frame: bus-load accounting, then rule lookup (`UnexpectedDlc`), then
per-ID update. An existing entry gets interval/period/DLC/payload updates
(`PeriodDeviation`, `NonMonotonicTimestamp`, `DlcChanged`). A new entry gets `UnknownId` if
an allowlist is active. When the table is full, the frame is counted as untracked and produces
`IdTableFull` (once) plus `UnknownId` (every frame).

## Invariants

- No panics. Counters saturate, intervals use `checked_sub`, bounded tables, no recursion.
- No payload bytes are stored. The digest is hidden from `Debug`.
- Out-of-order timestamps never move `last_seen_us` backwards and never contribute intervals.

## Resource limits (estimates)

`CanObserver<'_, N>` ≈ `96·N + 128` bytes. `Findings` ≈ 8 × 32 bytes. No heap.

## Error model

`Error::{InvalidId, InvalidDlc, DataLengthMismatch, ZeroBitrate}`: `Copy`, no strings,
`core::error::Error`.

## Dependencies and features

Optional `embedded-can ^0.4` (adapter only, transitive `nb ^1`). Dev: `proptest`. No other
repository package is used.

MSRV check of the optional dependency (followup-02, 2026-12-19, crates.io API
`/api/v1/crates/<name>/versions`, field `rust_version`): `embedded-can` 0.4.0 and 0.4.1 declare
no `rust-version` (edition 2018). `nb` 1.0.0 declares none and `nb` 1.1.0 declares `1.60`
(edition 2018). Nothing in the allowed ranges declares more than 1.81, so the version
requirement stays `0.4` with no extra pin. A missing `rust-version` is not proof of building on
1.81. `cargo +1.81 check --features embedded-can` must confirm it (NOT_RUN). Dev-dependency
`proptest` 1.12 declares 1.88. It is host-only and never reaches the target.

## Threat model

An adversary on the bus can flood distinct IDs (table exhaustion is reported, unknown IDs keep
being reported), spoof periodic IDs (period/DLC/payload-change statistics may reveal
injection, as heuristics only), and provoke errors (error burst / state findings). Benign
jitter and gateway behaviour cause false positives, so the caller tunes tolerances.

## Open questions

- Per-ID payload-change rate findings (for example a "counter frozen" heuristic)?
- Hash-indexed table for large `N`.
- An ESP32-S3 TWAI adapter package (listen-only mode, timestamps from a hardware timer).
