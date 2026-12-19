---
name: embedded-no-std
description: Rules for authoring bounded, allocation-free, panic-free no_std Rust library code for microcontrollers. Use when writing or reviewing any crate under crates/.
---

# Embedded no_std authoring

## Inputs
- Package specification; `standards/embedded.md`, `standards/api.md`.

## Procedure
1. Start from `templates/crate/`. Keep `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`; gate `alloc`/`std` behind features; `extern crate std` only for `cfg(any(test, feature = "std"))`.
2. Inputs are `&[u8]`/`&str`; outputs are borrowed views, fixed-capacity values (const generics), or writes into `&mut [u8]` returning the used length.
3. Use `get`, `split_at_checked` (1.80), `first_chunk` (1.77), `checked_*`/`saturating_*`; never index with input-derived offsets.
4. Bound every loop (input length, max records, nesting depth, work budget). No input-driven recursion without a depth constant.
5. Time and randomness are supplied by the caller. No global state.
6. Typed `#[non_exhaustive]` errors with `Display` + `core::error::Error`; protocol enums carry `Unknown(_)`.
7. Document RAM per instance as an estimate (`size_of` reasoning), never as a measurement.
8. MSRV 1.81 / edition 2021: no let-chains, no `Option::is_none_or`, no `use<..>` capture syntax.

## Outputs
- Library code that is target-neutral, bounded and panic-free on all inputs by construction.

## Stop conditions
- If a design needs heap allocation on the hot path, stop and either redesign with caller buffers or gate it behind `alloc` with a documented reason.
