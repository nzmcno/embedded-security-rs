# Architecture standard

Status: normative for every package in this repository. Experimental phase.

## Layers (dependencies point inward)

1. **Data / protocol logic** — pure parsing, validation and encoding over borrowed byte slices. No I/O, no clocks, no global state.
2. **Analysis / policy** — evaluates parsed metadata against explicit, caller-supplied policy and produces typed findings.
3. **Adapters** — hardware (ESP32 radio, UART, USB), transport (embedded-io, embedded-nal) or parser-crate bridges (e.g. `etherparse`, `x509-cert`). Always behind a Cargo feature or in a separate package.
4. **Private firmware composition** — out of scope; never referenced from public code.

A public package never imports private/product code. Packages in `crates/` are independent: a package may depend on another package in this repository only when a stable, repeated contract justifies it, and that dependency must be documented in the package's `docs/design.md`.

## Repository model

The user-authorized namespace is the single repository `github.com/nzmcno/embedded-security-rs`. The master plan's "one repository per package" model is realised as **one self-contained directory per package** under `crates/embedded-sec-<capability>/`. Every package carries its own `Cargo.toml` (no workspace inheritance), licenses, notices, docs and tests, so it can be split into its own repository without edits. The root `Cargo.toml` is a convenience workspace only.

## Design rules

- Keep public APIs small; expose types and functions that serve the documented use case (YAGNI).
- Do not create a trait for every struct. Introduce a trait only at an adapter seam (dependency inversion) or when two real implementations exist.
- Composition over inheritance-like layering; no "manager" god objects.
- No shared "core" crate unless repeated stable contracts justify it. Small duplicated value types (e.g. a 6-byte MAC newtype) are acceptable to preserve independence.
- No hidden global state, no `static mut`, no lazy statics in libraries.
- Async adapters must document cancellation (what state survives a dropped future) and timeout behaviour (who owns the clock).
