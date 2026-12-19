# Testing standard (authoring-only phase)

**Tests are written but NOT executed in this phase.** Do not run `cargo build/check/test/clippy/bench/fuzz`, `rustc`, examples or generated scripts. Do not claim tests pass.

## What to author

- Unit tests next to code (`#[cfg(test)] mod tests`) for every public function.
- Integration tests in `tests/` exercising the public API only.
- Known-answer vectors only from redistributable public specifications (cite section), or values derived by hand in a comment showing the derivation. Never invent "expected" outputs that cannot be justified from the spec or the code's documented semantics.
- Malformed/truncated input, boundary lengths (0, 1, max-1, max, max+1), integer overflow, unknown enum values, invalid encodings, capacity exhaustion, deterministic round trips.
- Property tests (`proptest`, dev-dependency only) for "never panics" and round-trip invariants where meaningful.
- Fuzz harness for byte parsers only: `fuzz/Cargo.toml` (package `<crate>-fuzz`, `publish = false`, `[package.metadata] cargo-fuzz = true`, an empty `[workspace]` table so it stays outside the root workspace, dependency `libfuzzer-sys`) plus `fuzz/fuzz_targets/<target>.rs`. The harness asserts "no panic" and any cheap invariants.
- Mock-hardware tests via traits for adapters.

## Rules

- Dev-dependencies are host-only and must not leak into library features.
- Tests use `std` (crate root has `#[cfg(any(test, feature = "std"))] extern crate std;`).
- No real network targets, no live hardware side effects.
- `docs/validation.md` in each package lists the exact commands to run later and states `Validation: NOT_RUN`.
