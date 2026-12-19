# API standard

- Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/) and `.agents/skills/rust-skills/` (categories `api-`, `err-`, `name-`, `own-`, `type-`).
- Inputs are borrowed: `&[u8]`, `&str`, `&T`. Outputs are either borrowed views with lifetimes tied to the input, fixed-capacity owned values, or written into caller-provided buffers (`&mut [u8]` returning the used length).
- Fallible operations return `Result<T, Error>` with a crate-local, `#[non_exhaustive]` error enum that is `Debug + Clone + Copy + PartialEq + Eq` where possible, implements `core::fmt::Display`, and implements `core::error::Error` (Rust 1.81+). No `String` payloads in errors.
- Never panic on malformed or adversarial input. No `unwrap`/`expect`/indexing that can go out of bounds in library code paths reachable from input; use `get`, `split_at_checked`, `checked_*` arithmetic. `debug_assert!` only for internal invariants.
- Public enums that mirror protocol code points carry an `Unknown(u8)`/`Other(u16)` variant (or equivalent) instead of failing on unassigned values, unless the spec makes the value invalid.
- Mark public enums and structs that may grow `#[non_exhaustive]`. Provide constructors for non-exhaustive structs that callers must build.
- Derive `Debug, Clone, Copy, PartialEq, Eq, Hash` on plain value types where cheap. Implement `Debug` manually for anything that could carry sensitive bytes, redacting content.
- Iterators over input are lazy, bounded and yield `Result<Item, Error>` or stop at the first error with the error retrievable.
- Feature-gated `serde` derives only (`serde` feature, `default-features = false`). No serde by default.
- Naming: `parse_*` for byte decoding, `validate_*` for checks without allocation, `evaluate`/`assess` for policy that yields findings, `*Policy` for caller configuration, `*Finding`/`*Issue` for results.
